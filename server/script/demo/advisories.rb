module FleetDemo
  # The demo's advisory data (data/advisories.yml: invented, see its first lines), as the files the real imports read: OSV records for each
  # distribution, each distribution's own triage, the known exploited list and EPSS scores, all as they stood on a day of the demo.
  module Advisories
    ECOSYSTEMS = { debian: "Debian:13", ubuntu: "Ubuntu:26.04:LTS" }.freeze
    PRO = "Ubuntu:Pro:26.04:LTS".freeze
    PREFIXES = { debian: "DEBIAN", ubuntu: "UBUNTU" }.freeze
    SOURCE = "demo data (invented)".freeze
    NOTE = "Invented for the Fleet Security demo. It describes no real vulnerability.".freeze
    # Other entries of the known exploited list, so it is not only what the fleet has: its import refuses an empty one.
    OTHER_KEV = 3

    Kernel = Data.define(:release, :version, :day)
    # day, fix_day, pro_day, kev: in days ago, nil when it never happened.
    Entry = Data.define(:n, :day, :source, :distributions, :vector, :fix_day, :pro_day, :epss, :kev, :triage, :summary) do
      def cve = format("CVE-2026-99%05d", n)
      def id(distribution) = "#{PREFIXES.fetch(distribution)}-#{cve}"
    end

    module_function

    def data = @data ||= YAML.safe_load_file(DATA.join("advisories.yml"))

    def all
      @all ||= data.fetch("advisories").map do |row|
        distributions = (row["only"] ? [ row["only"] ] : %w[debian ubuntu]).map(&:to_sym)
        Entry.new(n: row.fetch("n"), day: row.fetch("day"), source: row.fetch("source"), distributions:, vector: row["cvss"] && data.fetch("vectors").fetch(row["cvss"]),
                  fix_day: row["fix"] && row["day"] - row["fix"], pro_day: row["pro"] && row["day"] - row["pro"], epss: row["epss"], kev: row["kev"],
                  triage: row.slice("debian", "ubuntu"), summary: row.fetch("summary"))
      end
    end

    # The days on which something the imports read changed.
    def days = @days ||= all.flat_map { |entry| [ entry.day, entry.fix_day, entry.pro_day, entry.kev ] }.compact.uniq

    def kernels(distribution) = (@kernels ||= {})[distribution] ||= data.fetch("kernels").fetch(distribution.to_s).map { |row| Kernel.new(**row.symbolize_keys) }

    # How many of a source's fixes were out `day` days ago.
    def fixes(distribution, source, day) = fixed_entries(distribution, source).count { |entry| entry.fix_day >= day }

    def pro_fix?(source, day) = all.any? { |entry| entry.source == source && entry.pro_day && entry.pro_day >= day }

    # The version that fixes an entry on a distribution, once it is out: the kernel's is the first release after that day.
    def fixed_version(entry, distribution, day)
      return nil unless entry.fix_day && entry.fix_day >= day
      return kernels(distribution).find { |kernel| kernel.day <= entry.day }&.version if entry.source == "linux"

      Packages.for(distribution).fixed(entry.source, fixed_entries(distribution, entry.source).index(entry) + 1)
    end

    # { "debian" => [OSV record], "ubuntu" => [...] } of what was published `day` days ago. at: a day's time (days ago => Time).
    def osv(day, at:)
      ECOSYSTEMS.to_h do |distribution, ecosystem|
        records = published(day).select { |entry| entry.distributions.include?(distribution) }.map do |entry|
          affected = [ package(distribution, ecosystem, entry.source, fixed_version(entry, distribution, day)) ]
          affected = [ pro_package(entry) ] if entry.pro_day && entry.pro_day >= day
          changed = [ entry.day, entry.fix_day, entry.pro_day ].compact.select { |other| other >= day }.min
          { "id" => entry.id(distribution), "upstream" => [ entry.cve ], "published" => at.(entry.day).iso8601, "modified" => at.(changed).iso8601,
            "summary" => entry.summary, "details" => NOTE, "severity" => entry.vector ? [ { "type" => "CVSS_V3", "score" => entry.vector } ] : [],
            "affected" => affected }
        end
        [ distribution.to_s, records ]
      end
    end

    # Debian's tracker document: each entry open, or resolved once fixed, with what data/advisories.yml says besides.
    def debian_tracker(day)
      published(day).select { |entry| entry.distributions.include?(:debian) }.each_with_object({}) do |entry, document|
        said = entry.triage.fetch("debian", {})
        fixed = said["fixed"] || fixed_version(entry, :debian, day)
        release = { "status" => fixed ? "resolved" : "open", "repositories" => { "trixie" => fixed || "0" }, "urgency" => said["unimportant"] ? "unimportant" : "not yet assigned" }
        release["fixed_version"] = fixed if fixed
        release.merge!("nodsa" => "Minor issue", "nodsa_reason" => said["no_dsa"]) if said["no_dsa"]
        (document[entry.source] ||= {})[entry.cve] = { "description" => NOTE, "scope" => said["scope"], "releases" => { "trixie" => release } }.compact
      end
    end

    # Ubuntu's VEX documents, as an archive reader yields them.
    def ubuntu_vex(day)
      published(day).select { |entry| entry.distributions.include?(:ubuntu) }.map do |entry|
        document = { "@context" => "https://openvex.dev/ns/v0.2.0", "author" => "Demo", "statements" => [ statement(entry, day) ] }
        ::Advisories::Reader::Entry.new(location: "vex/cve/2026/#{entry.cve}.json", bytes: JSON.generate(document), problem: nil)
      end
    end

    # The known exploited list of that day, in CISA's file format.
    def kev(day, at:)
      listed = published(day).select { |entry| entry.kev && entry.kev >= day }.map { |entry| kev_entry(entry.cve, at.(entry.kev), entry.source) }
      others = Array.new(OTHER_KEV) { |i| kev_entry(format("CVE-2026-99%05d", 90_001 + i), at.(DAYS), "another product") }
      JSON.generate("title" => "Demo", "catalogVersion" => at.(day).strftime("%Y.%m.%d"), "dateReleased" => at.(day).iso8601, "count" => listed.size + OTHER_KEV,
                    "vulnerabilities" => listed + others)
    end

    # The EPSS file of that day.
    def epss(day, at:)
      rows = published(day).select(&:epss).map { |entry| [ entry.cve, entry.epss, (1 - (0.5 / (1 + (entry.epss * 100)))).round(4) ].join(",") }
      [ "#model_version:v2025.03.14,score_date:#{at.(day).utc.strftime('%Y-%m-%dT12:55:00Z')}", "cve,epss,percentile", *rows ].join("\n") << "\n"
    end

    def published(day) = all.select { |entry| entry.day >= day }

    def fixed_entries(distribution, source)
      (@fixed ||= {})[[ distribution, source ]] ||= all.select { |entry| entry.source == source && entry.fix_day && entry.distributions.include?(distribution) }.sort_by { |entry| -entry.fix_day }
    end

    def package(distribution, ecosystem, source, fixed)
      package = { "ecosystem" => ecosystem, "name" => source }
      package["purl"] = "pkg:deb/ubuntu/#{source}?arch=source&distro=resolute" if distribution == :ubuntu
      { "package" => package, "ranges" => [ { "type" => "ECOSYSTEM", "events" => [ { "introduced" => "0" }, ({ "fixed" => fixed } if fixed) ].compact } ] }
    end

    # A fix published only for Ubuntu Pro has an entry of its own ecosystem and no standard one, as Canonical publishes nearly all of them.
    def pro_package(entry)
      fixed = "#{Packages.for(:ubuntu).first_version(entry.source)}+esm1"
      package(:ubuntu, PRO, entry.source, fixed).tap { |affected| affected["package"]["purl"] = "pkg:deb/ubuntu/#{entry.source}?arch=source&distro=esm-apps/resolute" }
    end

    def statement(entry, day)
      said = entry.triage.fetch("ubuntu", {})
      fixed = fixed_version(entry, :ubuntu, day)
      # The words UbuntuTriage::Document reads a status and a priority from.
      status, words = if fixed then [ "fixed", nil ]
      else
        { "not_affected" => [ "not_affected", nil ], "deferred" => [ "under_investigation", "This is currently deferred." ],
          "needs_triage" => [ "under_investigation", "This is being investigated." ] }.fetch(said["status"], [ "affected", "This package is affected." ])
      end
      words = "#{words} Ubuntu classified this CVE as of #{said.fetch('priority', 'Medium')} priority." if words
      version = fixed || (entry.source == "linux" ? kernels(:ubuntu).first.version : Packages.for(:ubuntu).first_version(entry.source))
      { "vulnerability" => { "name" => entry.cve }, "products" => [ { "@id" => "pkg:deb/ubuntu/#{entry.source}@#{version}?arch=source&distro=resolute" } ],
        "status" => status, "justification" => ("vulnerable_code_not_present" if status == "not_affected"), "status_notes" => words }.compact
    end

    # Some with known use in ransomware, by the id's last digit.
    def kev_entry(cve, added, product)
      { "cveID" => cve, "vendorProject" => "Demo", "product" => product, "vulnerabilityName" => "Demo", "dateAdded" => added.to_date.iso8601,
        "shortDescription" => NOTE, "requiredAction" => "Apply updates.", "dueDate" => (added.to_date + 21).iso8601, "knownRansomwareCampaignUse" => (cve[-1].to_i.odd? ? "Known" : "Unknown"), "notes" => "", "cwes" => [] }
    end

    private_class_method :data, :fixed_entries, :package, :pro_package, :statement, :kev_entry
  end
end
