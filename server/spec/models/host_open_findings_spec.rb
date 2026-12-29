require "rails_helper"

# The counts of a host's Vulnerabilities tab, read in one statement (HostOpenFindings): on random hosts, each is what a
# statement of its own over the findings gives, as each had before; and the statement's cost does not follow the findings.
RSpec.describe HostOpenFindings do
  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    allow(CisEvaluationJob).to receive(:perform_later)
  end

  let(:sources) { %w[bash curl nginx linux] }

  # A host with packages of every kind of version, its findings and what is stored of them random (as no import gives them,
  # but as the schema allows), and triage entries for some of its sources' CVEs.
  def random_host(random, tracker:, release:, versions:, **inventory)
    host = debian_host(packages: Array.new(8) { |i| [ "package#{i}", versions.sample(random:), sources.sample(random:) ] }, name: "vm-#{random.seed}", hostname: "vm-#{random.seed}.example.lan", **inventory)
    entries = PackageStore.entries(PackageStore.chunk_ids_of(HostPackageSet.find_by!(host_id: host.id).package_set_id), names: Array.new(8) { |i| "package#{i}" })
    rules = VulnerabilityTriage::RULES.to_h { |rule, bucket| [ VulnerabilityTriage::RULE_IDS.fetch(rule), VulnerabilityTriage::BUCKETS.fetch(bucket) ] }
    advisories = Array.new(25) do |i|
      cves = Array.new(random.rand(1..3)) { |j| "CVE-2026-#{(random.seed % 1000 * 1000) + 10_000 + (i * 10) + j}" }
      own = random.rand < 0.5
      Advisory.create!(advisory_id: own ? "#{tracker.upcase}-#{cves.first}" : "DSA-#{random.seed}-#{i}", source: "test", severity: Advisory::SEVERITIES.sample(random:), modified_at: Time.current,
                       aliases: (own ? cves.drop(1) : cves).map { |cve| random.rand < 0.3 ? "UBUNTU-#{cve}" : cve })
    end
    rows = advisories.flat_map do |advisory|
      usual = rules.keys.sample(random:) # most packages of an advisory have one rule, with listeners of their own
      entries.sample(random.rand(1..5), random:).map do |entry|
        state = %w[open open open reopened resolved].sample(random:)
        rule = (random.rand < 0.7 ? usual : rules.keys.sample(random:)) unless state == "resolved" || random.rand < 0.1
        { host_id: host.id, advisory_id: advisory.id, package: entry.name, architecture: entry.architecture, state:, first_seen_at: Time.current, resolution: ("fixed" if state == "resolved"),
          last_source: entry.source || entry.name, last_installed_version: entry.version, last_ecosystem: inventory[:os] ? "Ubuntu:26.04:LTS+pro" : "Debian:13",
          bucket: rules[rule], bucket_rule: rule, kev: (random.rand < 0.2 if rule), listener: (rule && [ nil, 1, 2 ].sample(random:)) }
      end
    end
    VulnerabilityFinding.insert_all!(rows)
    cves = advisories.flat_map { |advisory| AdvisoryCves.of(advisory.advisory_id, advisory.aliases) }.uniq
    EpssScore.insert_all!(cves.select { random.rand < 0.4 }.map { |cve_id| { cve_id:, score: 0.2, percentile: 0.5, band: random.rand < 0.5 ? "high" : "normal", score_date: Date.current } })
    noted = cves.product(sources, release).select { random.rand < 0.5 }
    TriageEntry.insert_all!(noted.map do |cve_id, package, pocket|
      status = (tracker == "ubuntu" ? TriageEntry::UBUNTU_STATUSES : %w[open resolved undetermined]).sample(random:)
      { tracker:, release: pocket, package:, cve_id:, status:, no_dsa: tracker == "debian" && random.rand < 0.5, triage_import_id: triage_import(tracker).id }.slice(*TriageEntry.column_names.map(&:to_sym))
    end)
    host
  end

  def triage_import(tracker) = @triage_import ||= TriageImport.create!(tracker:, origin: "file", source: "json", state: "succeeded", started_at: Time.current, finished_at: Time.current)

  # What the tab read with a statement each, before it read them once.
  def one_by_one(host, chip)
    open = VulnerabilityFinding.active.where(host_id: host.id)
    exposed = open.where.not(bucket: nil).joins(:advisory).group(:advisory_id, "advisories.severity").pluck(
      "advisories.severity", Arel.sql("max(CASE WHEN bucket = 2 THEN 5 WHEN bucket = 1 THEN 4 WHEN bucket_rule = 9 THEN 3 WHEN bucket = 3 THEN 2 ELSE 1 END)"), Arel.sql("bool_or(kev)"),
      Arel.sql("bool_or(bucket = 1 AND bucket_rule IN (3, 4))"), Arel.sql("max(listener) FILTER (WHERE bucket <> 4)")
    )
    details = VulnerabilityFinding.with_host_details(host.id).active
    {
      severity: open.joins(:advisory).group("advisories.severity", :bucket).count.transform_keys { |severity, bucket| [ severity, bucket ] },
      rule: open.where.not(bucket_rule: nil).group(:bucket_rule).pluck(:bucket_rule, Arel.sql("count(*)"), Arel.sql("count(*) FILTER (WHERE kev)")).to_h { |id, *counts| [ id, counts ] },
      fix: details.where(bucket: 1).group(:bucket_rule, :source).pluck(:bucket_rule, :source, Arel.sql("count(*)"), Arel.sql("count(DISTINCT advisory_id)"), Arel.sql("array_agg(DISTINCT package)"))
                  .map { |*row, packages| [ *row, packages.sort ] }.sort,
      attention: open.where(bucket: 2).distinct.pluck(:advisory_id).sort,
      to_act_on: open.where(bucket: [ 1, 2 ]).pluck(:id).sort,
      exposure: exposed.tally,
      high: open.joins(:advisory).where("EXISTS (SELECT 1 FROM epss_scores e WHERE e.band = 'high' AND e.cve_id = ANY (#{AdvisoryCves::ADVISORIES_SQL}))").distinct.pluck(:advisory_id).sort,
      chip: chip.call(details.joins(:advisory)).count,
      chip_ids: chip.call(details.joins(:advisory)).pluck("vulnerability_findings.id").sort
    }
  end

  def at_once(host, chip)
    read = described_class.new(host.id, chip:, chip_ids: true)
    { severity: read.by_severity_and_bucket, rule: read.by_rule, fix: read.fixes.map { |fix| fix.deconstruct_keys(nil).values }.sort, attention: read.attention_ids.sort, to_act_on: read.to_act_on.sort,
      exposure: read.exposed.to_h { |x| [ [ x.severity, x.worst, x.kev, x.kernel, x.listener ], x.advisories ] }, high: read.high_ids.sort, chip: read.chip_count, chip_ids: read.chip_ids.sort }
  end

  def expect_same(host, chip, alone)
    found = at_once(host, chip)
    expect(found).to eq(one_by_one(host, alone)), "seed #{host.name}"
    expect(described_class.new(host.id, high: false).high_ids).to be_nil # not read, so not "none"
    unfiltered = described_class.new(host.id, chip:) # as the page reads them while no chip filters
    expect([ unfiltered.to_act_on.sort, unfiltered.chip_count, unfiltered.chip_ids ]).to eq([ found[:to_act_on], found[:chip], nil ])
    counted = described_class.new(host.id, high: false, acting: false) # as the host's Overview reads them
    expect([ counted.to_act_on, counted.by_severity_and_bucket, counted.by_rule, counted.attention_ids.sort, counted.exposed.sum(&:advisories) ]).to eq([ nil, *found.values_at(:severity, :rule), found[:attention], found[:exposure].values.sum ])
    expect(counted.fixes.map { |fix| fix.deconstruct_keys(nil).values }.sort).to eq(found[:fix])
    found
  end

  it "gives a Debian host's counts as a statement each did, backports left out of the chip" do
    status = DebianTriage::Freshness::Status.new(tracker: "debian", release: "trixie", updated_at: Time.current, stale: false)
    chips = Array.new(8) do |seed|
      host = random_host(Random.new(seed + 1), tracker: "debian", release: %w[trixie forky], versions: [ "1.0-1", "1.0-1+deb13u1", "1.2-1~bpo13+1" ])
      expect_same(host, FindingTriage.chip(release: "trixie", status:, profile: "Debian:13"), ->(scope) { FindingTriage.no_dsa(scope, release: "trixie", status:) })[:chip]
    end
    expect(chips.uniq.size).to be > 3 # not all nothing
  end

  %w[Ubuntu:26.04:LTS Ubuntu:26.04:LTS+pro Ubuntu:26.04:LTS+pro-apps].each do |profile|
    it "gives a Ubuntu host's counts as a statement each did, each finding's own pocket deciding for the chip (#{profile})" do
      status = DebianTriage::Freshness::Status.new(tracker: "ubuntu", release: "resolute", updated_at: Time.current, stale: false)
      chips = Array.new(8) do |seed|
        host = random_host(Random.new(seed + 1), tracker: "ubuntu", release: %w[resolute esm-infra/resolute esm-apps/resolute], versions: [ "1.0-1ubuntu1", "1.0-1ubuntu1~esm1", "1.0-1ubuntu1+esm2" ],
                                                 os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" })
        expect_same(host, FindingTriage.chip(release: "resolute", status:, profile:), ->(scope) { FindingTriage.deferred_or_ignored(scope, release: "resolute", status:, profile:) })[:chip]
      end
      expect(chips.uniq.size).to be > 3
    end
  end

  it "counts nothing for a chip that is not shown, and is empty for a host with no finding" do
    host = debian_host
    fresh = DebianTriage::Freshness::Status.new(tracker: "debian", release: "trixie", updated_at: Time.current, stale: false)
    [ { release: nil, status: fresh }, { release: "trixie", status: nil }, { release: "trixie", status: fresh.with(stale: true) }, { release: "trixie", status: fresh.with(updated_at: nil) },
      { release: "trixie", status: fresh.with(tracker: "other") } ].each { |values| expect(FindingTriage.chip(**values, profile: "Debian:13")).to eq(described_class::NONE) }
    read = described_class.new(host.id)
    expect([ read.by_severity_and_bucket, read.by_bucket, read.by_rule, read.fixes, read.attention_ids, read.exposed, read.high_ids, read.to_act_on, read.chip_count, read.chip_ids ]).to eq([ {}, {}, {}, [], [], [], [], [], 0, nil ])
  end

  it "looks an advisory's scores and entries up once, whatever its packages, and brings back rows by kind, not by finding" do
    random_host(Random.new(1), tracker: "debian", release: %w[trixie], versions: [ "1.0-1" ])
    host = Host.last
    advisories = Array.new(30) { |i| Advisory.create!(advisory_id: "DEBIAN-CVE-2026-#{70_000 + i}", source: "test", severity: "high", aliases: [], modified_at: Time.current) }
    VulnerabilityFinding.insert_all!(advisories.product((1..40).to_a).map do |advisory, i|
      { host_id: host.id, advisory_id: advisory.id, package: "linux-#{i}", architecture: "amd64", state: "open", first_seen_at: Time.current, last_source: "linux", last_installed_version: "1",
        last_ecosystem: "Debian:13", bucket: 4, bucket_rule: 2, kev: false }
    end)
    status = DebianTriage::Freshness::Status.new(tracker: "debian", release: "trixie", updated_at: Time.current, stale: false)
    sql, rows = nil
    ActiveSupport::Notifications.subscribed(->(*, payload) { sql, rows = payload.values_at(:sql, :row_count) if payload[:name] == "HostOpenFindings" }, "sql.active_record") do
      described_class.new(host.id, chip: FindingTriage.chip(release: "trixie", status:, profile: "Debian:13"))
    end
    expect(rows).to be < 120
    plan = JSON.parse(ApplicationRecord.connection.select_value("EXPLAIN (ANALYZE, FORMAT JSON) #{sql}")).first["Plan"]
    nodes = ->(node) { [ node, *node["Plans"].to_a.flat_map(&nodes) ] }
    all = nodes.call(plan)
    expect(all.select { |node| node["Relation Name"] == "vulnerability_findings" }.sum { |node| node["Actual Loops"] }).to eq(1) # the findings, once
    lookups = all.select { |node| node["Relation Name"] == "triage_entries" }.sum { |node| node["Actual Loops"] }
    expect(lookups).to be_between(30, 30 + (25 * 3 * 4)) # one for each CVE of an advisory and source, not for each of 1,200 findings
  end

  it "sets JIT off for each read and leaves the request's query cache as it was" do
    host = debian_host
    sent = []
    listener = ->(*, payload) { sent << payload[:sql] unless payload[:cached] }
    VulnerabilityFinding.cache do
      Host.find(host.id)
      ActiveSupport::Notifications.subscribed(listener, "sql.active_record") do
        2.times { described_class.new(host.id) }
        Host.find(host.id)
      end
    end
    expect(sent.grep(/set_config\('jit', 'off', true\)/).size).to eq(2)
    expect(sent.grep(/FROM "hosts"/)).to be_empty
    expect(sent.grep(/WITH grouped/).size).to eq(1)
  end
end
