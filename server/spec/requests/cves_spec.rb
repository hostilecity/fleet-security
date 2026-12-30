require "rails_helper"

# The CVE search and a CVE's page (CVE-SEARCH #554, FR-6.4): three answers, never two, in words an operator can act on. The
# rules behind them are FleetCve's (spec/requests/api/operator/cves_spec.rb).
RSpec.describe "CVEs", :signed_in, type: :request do
  include ActiveJob::TestHelper
  include OperatorReads # statements

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  let(:cve) { "CVE-2099-0001" }
  let(:fixed) { "3.5.1-1+deb13u1" }
  let(:ubuntu) { { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" } }

  def import!(*records)
    import_advisories(*records, full: true)
    perform_evaluation_jobs
    VulnerabilityMatcher.match!(Host.in_fleet.ids)
  end

  def record(id = "DEBIAN-#{cve}", **options) = osv_record(id:, fixed:, **options)
  def vm!(name, version: "3.5.0-1", **options) = debian_host(name:, hostname: "#{name.parameterize}.example.lan", packages: [ [ "openssl", version, "openssl" ] ], **options)
  # Its config report says that it has nothing but the distribution's packages, or facts on top of that.
  def only_distribution!(*hosts, **facts) = hosts.each { |host| record_config(host, baseline_facts(**facts.stringify_keys), Time.current) }
  def triage!(package, rule, **attributes)
    VulnerabilityFinding.where(package:).update_all(bucket: VulnerabilityTriage::BUCKETS.fetch(VulnerabilityTriage::RULES.fetch(rule)), bucket_rule: VulnerabilityTriage::RULE_IDS.fetch(rule), **attributes)
  end
  # Not heard from since.
  def silent!(host, since)
    HostLiveness.find_or_initialize_by(host_id: host.id).update!(liveness_status: "offline", last_seen_at: since)
    HostPackageSet.where(host:).update_all(received_at: since)
  end

  def words(node) = node.text.squish
  def open_page(id = cve, **params)
    get "/cves/#{id}", params: params
    expect(response).to have_http_status(:ok)
    page
  end

  # { box => [figure, words] } of the three answers, always all of them.
  def answers = page.css("#answer > div").to_h { |box| [ box["id"], [ box.at_css(".figure").text, words(box.css("dd").last) ] ] }
  def rows = page.css("#affected_hosts tbody tr").map { |row| row.css("th, td").map { |cell| words(cell) } }

  def answer_rows = page.css("#answers tbody tr").map { |row| row.css("th, td").map { |cell| words(cell) } }

  describe "the search" do
    it "goes to the page of a single CVE, whatever its case and what is around it" do
      [ cve, " cve-2099-0001\n", "(CVE-2099-0001),", "CVE\u20112099\u20110001" ].each do |ids|
        get "/cves", params: { ids: }
        expect(response).to redirect_to("/cves/#{cve}"), ids
      end
      get "/cves/cve-2099-0001"
      expect(response).to redirect_to("/cves/#{cve}")
    end

    it "answers a pasted list, each with its three counts, and says what is no CVE id" do
      vm!("Web 1")
      vm!("Web 2", version: fixed)
      vm!("Web 3", os: ubuntu.merge("version_id" => "26.10"))
      import!(record, record("DEBIAN-CVE-2099-0002", package: "nginx"))
      silent!(Host.find_by!(name: "Web 2"), 2.days.ago)
      get "/cves", params: { ids: "CVE-2099-0001, cve-2099-0002\nCVE-2099-0404;CVE-2099-0001 DSA-9001-1" }
      expect(words(page.at_css("#answers h2"))).to eq("3 answers")
      expect(answer_rows).to eq([ [ "CVE-2099-0001", "openssl", "Affected", "1", "11 as last known", "1" ], [ "CVE-2099-0002", "nginx", "None of 2 affected1 not known", "0", "21 as last known", "1" ],
                                  [ "CVE-2099-0404", "Not named", "Not known", "Not known", "Not known", "3" ] ])
      expect(words(page.at_css("#ids_error"))).to eq("Not a CVE id: DSA-9001-1. An id reads CVE-2026-1234.")
      expect(page.at_css("textarea#ids").text).to include("DSA-9001-1") # to be corrected, not typed again
      expect(page.css("turbo-cable-stream-source")).to be_empty # an answer is of when it was asked
      expect(page.css("#answers .verdict").map { |verdict| verdict["class"] }).to eq([ "verdict is", "verdict open", "verdict unknown" ])
      HostPackageSet.update_all(received_at: 4.days.ago)
      get "/cves", params: { ids: "CVE-2099-0001 CVE-2099-0002" }
      expect(answer_rows.last).to eq([ "CVE-2099-0002", "nginx", "Not known", "0", "0", "3" ]) # none was checked, so none is said to be unaffected
    end

    it "has the mark of a clear answer only while no host is not known" do
      vm!("Web 1")
      import!(record("DEBIAN-CVE-2099-0002", package: "nginx"))
      get "/cves", params: { ids: "CVE-2099-0002 CVE-2099-0404" }
      expect(page.css("#answers tbody tr").first.css("td")[1].inner_html).to eq('<span class="verdict clear">None of 1 affected</span>')
    end

    it "finds every id, whatever joins them, and names what else their words say" do
      { "CVE-2099-0404/cve-2099-0405|CVE-2099-0406:DSA-9001-1" => [ 3, "DSA-9001-1" ], "https://example.org/vuln/CVE-2099-0404?a=1 example.org/CVE-2099-0405" => [ 2, nil ],
        "DEBIAN-CVE-2099-0404 CVE-2099-0405-openssl" => [ 2, "openssl" ], "CVE-2099-0404 CVE-2099-0405-1 XCVE-2099-0406 CVE-2099-04" => [ 1, "CVE-2099-0405-1, XCVE-2099-0406, CVE-2099-04" ] }.each do |ids, (found, refused)|
        get "/cves", params: { ids: }
        expect(answer_rows.size).to eq(found), ids
        expect(page.at_css("#ids_error")&.then { |error| words(error)[/id: (.*)\. An/, 1] }).to eq(refused), ids
      end
      get "/cves", params: { ids: "https://example.org/vuln/#{cve}" }
      expect(response).to redirect_to("/cves/#{cve}")
    end

    it "is sent as a form, so that a report too long for an address is answered by its ids, saying what was left out" do
      ask = ->(ids) { post "/cves", params: { ids: }; expect(response).to have_http_status(:see_other); follow_redirect! }
      get "/cves"
      expect(page.at_css("form#cve_search").then { |form| [ form["method"], form["action"] ] }).to eq(%w[post /cves])
      ask.("CVE-2099-0404 openssl")
      expect(words(page.at_css("#ids_error"))).to start_with("Not a CVE id: openssl.")
      post "/cves", params: { ids: cve }
      expect(response).to redirect_to("/cves?ids=#{cve}")

      ids = (1..60).map { |i| format("CVE-2099-%04d", i) }
      ask.(ids.map { |id| "#{id} openssl 3.5.0-1 #{'needs an update ' * 20}" }.join("\n"))
      expect(request.fullpath.bytesize).to be < 2_000
      expect(answer_rows.map(&:first)).to eq(ids.first(50))
      expect(words(page.at_css("#ids_cut"))).to eq("60 ids were given. Only the first 50 are answered.")
      expect(words(page.at_css("#ids_rest"))).to eq("The text around the ids was left out.")
      ask.("#{cve} #{'needs an update ' * 400}")
      expect([ answer_rows.size, words(page.at_css("#ids_rest")) ]).to eq([ 1, "The text around the ids was left out." ])
      ask.("needs an update " * 400)
      expect(words(page.at_css("#ids_rest"))).to eq("No CVE id was found in that text. An id reads CVE-2026-1234.")
      ask.({ "a" => "b" })
      expect(page.at_css("#answers, #ids_error, #ids_rest")).to be_nil
    end

    it "does not read a text over the most it takes, and says so" do
      expect(CveText).not_to receive(:new).with(a_string_including("a"))
      allow(CveText).to receive(:new).with("").and_call_original
      post "/cves", params: { ids: "a" * (CveText::MAX + 1) }
      expect(response).to redirect_to("/cves?long=1")
      follow_redirect!
      expect(words(page.at_css("#ids_long"))).to eq("That text is too long. Paste up to 100 kB.")
      expect(page.at_css("#answers")).to be_nil
    end

    # Review of #620, N8.
    it "says once under the answers how many checked hosts have software that nothing is compared with" do
      web = vm!("Web 1")
      only_distribution!(web)
      vm!("Old", version: fixed).then { |old| HostPackageSet.where(host: old).update_all(received_at: 4.days.ago) } # not checked, so not counted
      import!(record, record("DEBIAN-CVE-2099-0002", package: "nginx"))
      get "/cves", params: { ids: "#{cve} CVE-2099-0002" }
      expect(page.at_css("#beside")).to be_nil
      only_distribution!(web, "apt.vendor_packages": [ "docker-ce amd64 1 download.docker.com" ])
      get "/cves", params: { ids: "#{cve} CVE-2099-0002" }
      expect(words(page.at_css("#beside"))).to eq("Only the distribution’s packages are compared. 1 checked host has or may have other software, such as snaps.")
      get "/cves", params: { ids: "#{cve} CVE-2099-0404" } # no host is said not to be affected
      expect(page.at_css("#beside")).to be_nil
      debian_host(name: "Print", packages: [ [ "bash", "5.2", "bash" ] ]) # sent no config report
      VulnerabilityMatcher.match!(Host.ids)
      get "/cves", params: { ids: "#{cve} CVE-2099-0002" }
      expect(words(page.at_css("#beside"))).to include("2 checked hosts have or may have other software")
    end

    it "names the package of a CVE whose advisory was withdrawn, while a finding of it is open" do
      vm!("Web 1")
      import!(record)
      Advisory.update_all(withdrawn_at: Time.current, withdrawn_reason: "withdrawn")
      get "/cves", params: { ids: "#{cve} CVE-2099-0404" }
      expect(answer_rows.first).to eq([ cve, "openssl", "Affected", "1", "0", "0" ])
    end

    it "says when it lists only the first of the most exposed" do
      stub_const("CvesController::LISTED", 1)
      ExposedCves::WORK.map { |work| :"#{work}_hosts" }.then { |none| 2.times { |i| ExposedCve.create!(cve_id: "CVE-2099-000#{i}", known_exploited: false, hosts: 2, **none.index_with(0)) } }
      TriageCheckpoint.move!(ExposedCves::BUILT, Time.utc(2026, 12, 28, 9, 5))
      get "/cves"
      expect(words(page.at_css("#in_this_fleet .section-head"))).to eq("In this fleetThe first 1. Known exploited first, then most hosts. Counted 2026-12-28 09:05 UTC")
      stub_const("CvesController::LISTED", 2)
      get "/cves"
      expect(words(page.at_css("#in_this_fleet .section-head"))).not_to include("The first")
    end

    it "answers the first fifty of a longer list and says so, and sends what is no id from a CVE's address to the search" do
      get "/cves", params: { ids: (1..52).map { |i| format("CVE-2099-%04d", i) }.join("\n") }
      expect(page.css("#answers tbody tr").size).to eq(50)
      expect(words(page.at_css("#ids_cut"))).to eq("52 ids were given. Only the first 50 are answered.")
      get "/cves/openssl"
      expect(response).to redirect_to("/cves?ids=openssl")
      follow_redirect!
      expect(words(page.at_css("#ids_error"))).to start_with("Not a CVE id: openssl.")
      get "/cves", params: { ids: { "a" => "b" } }
      expect(response).to have_http_status(:ok)
      expect(page.at_css("#ids_error")).to be_nil
    end

    it "lists the CVEs with the most affected hosts, known exploited first, and says when they were counted" do
      create(:host, :active)
      get "/cves"
      expect(words(page.at_css("#none_exposed"))).to start_with("Not counted yet.")
      2.times { |i| vm!("Web #{i}") }
      debian_host(packages: [ [ "openssl", "3.5.0-1", "openssl" ], [ "curl", "8.0-1", "curl" ] ])
      KevEntry.create!(cve_id: "CVE-2099-0002", date_added: "2026-12-21")
      import!(record, record("DEBIAN-CVE-2099-0002", package: "curl", fixed: nil))
      ExposedCves.build!
      get "/cves"
      list = page.css("#in_this_fleet tbody tr").map { |row| row.css("th, td").map { |cell| words(cell) } }
      expect(list).to eq([ [ "CVE-2099-0002 curl", "Unknown", "Known exploited", "No fix yet", "1" ], [ "CVE-2099-0001 openssl", "Unknown", "", "Fix available", "3" ] ].map { |r| r.map { |c| c.sub("CVE-2099-0002 curl", "CVE-2099-0002curl").sub("CVE-2099-0001 openssl", "CVE-2099-0001openssl") } })
      expect(words(page.at_css("#in_this_fleet .section-head"))).to match(/Known exploited first, then most hosts. Counted \d{4}-\d\d-\d\d \d\d:\d\d UTC\z/)
      expect(page_streams(page)).to eq([ FleetBroadcast::STREAM ])
    end
  end

  describe "a CVE that affects hosts" do
    it "gives the three answers together, and each affected host with its versions, reach, bucket and decision" do
      web, ftp = vm!("Web 1"), vm!("Shop", os: ubuntu)
      only_distribution!(vm!("Web 2", version: fixed), debian_host(name: "Print", packages: [ [ "bash", "5.2", "bash" ] ]))
      vm!("Lab", os: ubuntu.merge("version_id" => "26.10"))
      KevEntry.create!(cve_id: cve, date_added: Date.new(2026, 12, 21))
      EpssScore.create!(cve_id: cve, score: 0.42, percentile: 0.97, band: "high", score_date: "2026-12-26")
      import!(record(summary: "A crafted packet can run code", severity: [ { "type" => "CVSS_V3", "score" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } ]),
              osv_record(id: "USN-9001-1", ecosystem: "Ubuntu:26.04:LTS", fixed: nil, upstream: [ "UBUNTU-#{cve}" ]))
      VulnerabilityFinding.where(host: web).update_all(listener: 2)
      decision = FindingDecision.create!(host: ftp, advisory: Advisory.find_by!(advisory_id: "USN-9001-1"), kind: "accepted", reason: "No fix, and the service is internal.", expires_on: Date.new(2027, 1, 31),
                                         created_by: operator, evidence: {})
      open_page
      expect(answers).to eq("affected" => [ "2", "1 has a fix waiting, 1 has no fix yet" ], "not_affected" => [ "2", "1 runs a version that is not affected, 1 does not have openssl" ],
                            "not_known" => [ "1", "Not evaluated, so it cannot be said" ])
      expect(words(page.at_css(".page-head .sub"))).to eq("Critical Known exploited since 21 December 2026 Exploit score 42% A crafted packet can run code")
      expect(rows.map { |row| row[0..3] }).to eq([ [ "Shopshop.example.lan", "Ubuntu 26.04 LTS", "3.5.0-1No fix yet", "Not known" ], [ "Web 1web-1.example.lan", "Debian 13", "3.5.0-1#{fixed}", "Listening on the network" ] ])
      expect(rows.map(&:last)).to eq([ "Needs attentionRisk acceptedUntil 31 January 2027", "Fix available" ])
      expect(page.at_css("#affected_hosts a.override-tag")["href"]).to eq("/hosts/#{ftp.id}/vulnerabilities/decisions/#{decision.id}")
      about = page.css("#about dt").zip(page.css("#about dd")).to_h { |dt, dd| [ dt.text, words(dd) ] }
      expect(about).to include("Severity" => "Critical CVSS 9.8", "How" => "Over the network, no login, no user action")
      expect(page.css("#fixed_in dt").zip(page.css("#fixed_in dd")).to_h { |dt, dd| [ dt.text, words(dd) ] }).to eq("Debian 13" => fixed, "Ubuntu 26.04 LTS" => "No fix yet")
      expect(words(page.at_css("#data_date"))).to start_with("Advisory data from ")
      expect(page_streams(page)).to eq([ FleetBroadcast::STREAM ])
    end

    # KEV-DETAILS #557
    it "gives CISA's due date as CISA's, past or not, and ransomware use, each as not known when the catalog does not give it" do
      vm!("Web 1")
      import!(record)
      about = lambda do
        open_page
        page.css("#about dt").zip(page.css("#about dd")).to_h { |dt, dd| [ dt.text, words(dd) ] }
      end
      expect(about.call.keys).not_to include("CISA\u2019s due date", "Use in ransomware") # not listed
      entry = KevEntry.create!(cve_id: cve, date_added: 60.days.ago.to_date)
      expect(about.call).to include("CISA\u2019s due date" => "Not known (for US federal agencies)", "Use in ransomware" => "Not known")
      entry.update!(due_date: "2026-01-11", known_ransomware: true)
      expect(about.call).to include("CISA\u2019s due date" => "11 January 2026 (for US federal agencies)", "Use in ransomware" => "Known")
      expect(page.at_css("main").text).not_to match(/overdue|deadline/i)
    end

    it "says what is left where that is no update: a reboot, a new kernel, or nothing for a kernel that is not running" do
      %w[A B C].each { |name| vm!(name) }
      import!(record)
      { "A" => "K1", "B" => "K2", "C" => "I1" }.each do |name, rule|
        VulnerabilityFinding.where(host: Host.find_by!(name:)).update_all(bucket: VulnerabilityTriage::BUCKETS.fetch(VulnerabilityTriage::RULES.fetch(rule)), bucket_rule: VulnerabilityTriage::RULE_IDS.fetch(rule))
      end
      open_page
      expect(answers["affected"].last).to eq("1 has a reboot waiting, 1 has a new kernel to install, 1 is ignorable")
      expect(rows.map(&:last)).to eq([ "Fix availableReboot", "Fix availableNew kernel to install", "Ignorable" ])
    end

    it "says a fix is for part of it while another package has none, and still offers the update" do
      debian_host(name: "Web 1", packages: [ [ "openssl", "3.5.0-1", "openssl" ], [ "curl", "8.0-1", "curl" ] ])
      import!(record, osv_record(id: "DSA-9001-1", package: "curl", fixed: nil, aliases: [ cve ]))
      open_page
      expect(answers["affected"].last).to eq("It has a fix for part of it")
      expect(rows.first.last).to end_with("A fix for part of it")
      expect(FleetCveHosts.new(FleetCve.new(cve)).work(limit: 5)).to have_attributes(hosts: { "part" => 1 }, updatable: 1, update_ids: [ Host.last.id ])
      triage!("curl", "I1") # nothing to do about that one, so the update is all there is
      open_page
      expect(answers["affected"].last).to eq("It has a fix waiting")
      triage!("curl", "K1")
      open_page
      expect(answers["affected"].last).to eq("It has a fix waiting")
    end

    it "says that the fix is in Ubuntu Pro where the host cannot install it, also when the data names no service" do
      vm!("Shop", os: ubuntu)
      affected = [ nil, "3.5.0-1ubuntu1~esm1" ].zip(%w[Ubuntu:26.04:LTS Ubuntu:Pro:26.04:LTS]).flat_map { |version, ecosystem| osv_record(id: "UBUNTU-#{cve}", ecosystem:, fixed: version)["affected"] }
      import!(osv_record(id: "UBUNTU-#{cve}", ecosystem: "Ubuntu:26.04:LTS", fixed: nil).merge("affected" => affected))
      open_page
      expect(answers["affected"].last).to eq("It has a fix in Ubuntu Pro")
      expect(rows.first.values_at(2, 4)).to eq([ "3.5.0-1In Ubuntu Pro", "Needs attentionA fix in Ubuntu Pro" ])
      expect(words(page.css("#fixed_in dd").last)).to eq("3.5.0-1ubuntu1~esm1 (Pro)")
      ExposedCves.build!
      get "/cves"
      expect(words(page.css("#in_this_fleet tbody td")[2])).to eq("A fix in Ubuntu Pro")
    end

    it "says what reaches the package only as far as that is known, and how old a list is that does not have the CVE" do
      web, print = vm!("Web 1"), vm!("Print")
      import!(record)
      VulnerabilityFinding.where(host: web).update_all(listener: 1)
      allow(VulnerabilityTriage::HostFacts).to receive(:listener_coverages).and_return(web.id => :known, print.id => :known)
      SignalImport.create!(signal: "kev", origin: "feed", source: "example.org/kev", state: "succeeded", version: "1", started_at: 60.days.ago, finished_at: 60.days.ago)
      open_page
      expect(rows.to_h { |row| [ row[0][/\A(Print|Web 1)/], row[3] ] }).to eq("Print" => "No listener", "Web 1" => "Listening on the host only")
      expect(page.css("#about dd").map { |dd| words(dd) }).to include("Not listed (data 2 months ago)")
    end

    it "names the hosts an update fixed, and lists any of the answers" do
      web = vm!("Web 1")
      only_distribution!(web)
      vm!("Web 2")
      import!(record)
      report_packages(web, [ [ "openssl", fixed, "openssl" ] ])
      VulnerabilityMatcher.match!([ web.id ])
      open_page
      expect(words(page.at_css("#fixed_hosts"))).to match(/\AFixed on 1 host Web 1\. The last was updated on \d+ \w+ \d{4}\.\z/)
      open_page(cve, hosts: "not_affected")
      expect(words(page.at_css("#hosts_h"))).to eq("Not affected: 1 host")
      expect(page.css("#not_affected_hosts li").map { |li| words(li) }).to match([ /\AWeb 1 Fixed on [^A-Z]+[A-Z][a-z]+ \d{4}\z/ ])
      only_distribution!(web, "apt.sources": [ "deb.debian.org trixie main", "security.debian.org trixie-security main", "packages.example.org trixie main" ])
      open_page(cve, hosts: "not_affected")
      expect(page.css("#not_affected_hosts li").map { |li| words(li) }).to match([ /\AWeb 1 Updated on .*\d{4}Uses other package sources\z/ ]) # perhaps to a vendor's version
      expect(page.at_css("#fixed_hosts")).to be_nil
      expect(page.at_css("#hosts .section-head a")["href"]).to eq("/cves/#{cve}")
      open_page(cve, hosts: "everything")
      expect(words(page.at_css("#hosts_h"))).to eq("Affected hosts")
    end

    it "pages its hosts by name, both ways, and starts again when a page's host is gone" do
      stub_const("FleetCveHosts::PER_PAGE", 2)
      %w[Echo Alpha Delta Bravo Charlie].each { |name| vm!(name) }
      import!(record)
      names = -> { page.css("#affected_hosts tbody th a").map(&:text) }
      follow = ->(rel) { get page.at_css("#hosts_pager a[rel=#{rel}]")["href"] }
      open_page
      expect([ names.call, words(page.at_css("#hosts_pager")) ]).to eq([ %w[Alpha Bravo], "Previous 2 shown of 5 Next" ])
      follow.("next")
      expect(names.call).to eq(%w[Charlie Delta])
      follow.("next")
      expect(names.call).to eq(%w[Echo])
      expect(page.at_css("#hosts_pager a[rel=next]")).to be_nil
      follow.("prev")
      expect(names.call).to eq(%w[Charlie Delta])
      follow.("prev")
      expect([ names.call, page.at_css("#hosts_pager a[rel=prev]") ]).to eq([ %w[Alpha Bravo], nil ])
      open_page(cve, after: 0)
      expect(names.call).to eq(%w[Alpha Bravo])
      open_page(cve, after: Host.maximum(:id) + 1)
      expect(names.call).to eq(%w[Alpha Bravo])
    end

    it "keeps a silent host's answer as last known" do
      web = vm!("Web 1")
      import!(record)
      silent!(web, 23.days.ago)
      open_page
      expect(answers["affected"]).to eq([ "1", "It has a fix waiting. 1 as last known" ])
      expect(rows.first.first).to end_with("As last known, 23 days ago")
    end
  end

  # ADR 0014 and 0016: every package on a host, at most a batch of hosts, and only where the VM enables it.
  describe "the update" do
    def enable!(*hosts) = hosts.each { |host| host.update_columns(task_catalog_version: TaskCatalog.current.version, task_types_supported: TaskCatalog.current.types, task_types_enabled: TaskCatalog.current.types, task_capabilities_reported_at: Time.current) }

    it "is offered for the hosts with a fix waiting that run it, and its confirmation names the ones left out" do
      on, off, waiting = vm!("Web 1"), vm!("Web 2"), vm!("Shop", os: ubuntu)
      import!(record, osv_record(id: "UBUNTU-#{cve}", ecosystem: "Ubuntu:26.04:LTS", fixed: nil))
      open_page
      expect(page.at_css("#update_hosts")).to be_nil # no agent runs it
      enable!(on, waiting)
      enrol_second_factor(operator)
      open_page
      button = page.at_css("#update_hosts")
      expect(words(button)).to eq("Update all packages on 1 host")
      get button["href"]
      expect(response).to have_http_status(:ok)
      expect(words(page.at_css("h1"))).to eq("Update all packages on Web 1") # one host is named, not counted
      expect(page.at_css("main").text).to include(off.name)
      expect(page.at_css("main").text).not_to include(waiting.name)
      expect(Task.count).to eq(0)
    end

    it "is not offered for more hosts than a batch takes" do
      hosts = Array.new(3) { |i| vm!("Web #{i}") }
      import!(record)
      enable!(*hosts)
      allow(TaskSettings).to receive(:max_hosts_per_batch).and_return(3)
      open_page
      expect(words(page.at_css("#update_hosts"))).to eq("Update all packages on 3 hosts")
      allow(TaskSettings).to receive(:max_hosts_per_batch).and_return(2)
      open_page
      expect(page.at_css("#update_hosts")).to be_nil
      expect(answers["affected"]).to eq([ "3", "All have a fix waiting" ])
    end
  end

  describe "a CVE that affects none" do
    # Review of #620, B1: a vendor's build is compared with nothing, whatever its version number.
    it "says no more of a host with other software than what the distribution's packages show" do
      other = [ "deb.debian.org trixie main", "security.debian.org trixie-security main", "nginx.org trixie nginx" ]
      hosts = [ [ "Vendor", "nginx", "9.27.1-1~trixie", other ], [ "Vendor 2", "bash", "5.2", other ], [ "Web 1", "nginx", "1.26.3-3+deb13u2", nil ], [ "Web 2", "bash", "5.2", nil ] ].map do |name, package, version, sources|
        debian_host(name:, hostname: "#{name.parameterize}.example.lan", packages: [ [ package, version, package ] ]).tap { |host| only_distribution!(host, **{ "apt.sources": sources }.compact) }
      end
      import!(osv_record(id: "DEBIAN-#{cve}", package: "nginx", fixed: "1.26.3-3+deb13u2"))
      open_page(cve, hosts: "not_affected")
      expect(answers["not_affected"]).to eq([ "4", "1 runs a version that is not affected, 1 does not have nginx, 1 has nginx, perhaps from another source, 1 has no nginx from the distribution" ])
      listed = -> { page.css("#not_affected_hosts li").map { |li| words(li) } }
      expect(listed.call).to eq([ "Vendor Has nginx, perhaps from another sourceUses other package sources", "Vendor 2 No nginx from the distributionUses other package sources",
                                  "Web 1 Runs a version that is not affected", "Web 2 Does not have nginx" ])

      import!(osv_record(id: "DEBIAN-#{cve}", package: "nginx", fixed: "1.26.3-3+deb13u2"), osv_record(id: "DSA-9001-1", package: "curl", aliases: [ cve ])) # about more than one package
      HostConfig.where(host_id: hosts.first(2)).update_all(uncompared: nil) # from before this was stored
      HostConfig.where(host_id: hosts[2]).update_all(collected_at: 30.days.ago) # old: what was installed since is not known
      open_page(cve, hosts: "not_affected")
      expect(answers["not_affected"].last).to eq("1 does not have any of its packages, 2 have one of its packages, perhaps from another source, 1 has none of its packages from the distribution")
      expect(listed.call).to eq([ "Vendor Has one of its packages, perhaps from another sourceMay have other software", "Vendor 2 None of its packages from the distributionMay have other software",
                                  "Web 1 Has one of its packages, perhaps from another sourceMay have other software", "Web 2 Does not have any of its packages" ])
      expect(words(page.at_css("#besides"))).to end_with("Of the hosts not affected, 3 may have other software.")
    end

    it "is only that of the hosts that were checked, with the rest beside it and why each is not known" do
      silent = vm!("Web 1", version: fixed) # sent no config report
      vm!("Lab 1", os: ubuntu.merge("version_id" => "26.10"))
      debian_host(name: "Lab 2", packages: nil)
      old = vm!("Lab 3", version: fixed)
      create(:host, :active, name: "Lab 4")
      import!(record)
      HostPackageSet.where(host: old).update_all(received_at: 4.days.ago)
      open_page
      expect(answers).to eq("affected" => [ "0", "No evaluated host" ], "not_affected" => [ "1", "1 has openssl, perhaps from another source" ],
                            "not_known" => [ "4", "3 not evaluated, 1 with an old package report, so it cannot be said" ])
      expect(page.at_css("#not_affected")["class"]).to be_blank # green only when nothing is unknown
      expect(words(page.at_css("#hosts_h"))).to eq("Not known on 4 hosts")
      expect(page.css("#not_known_hosts li").map { |li| words(li) }).to eq([ "Lab 1 Ubuntu 26.10 is not in the fleet profile", "Lab 2 No package report yet", "Lab 3 Last package report 4 days ago",
                                                                             "Lab 4 Waiting for its first report" ])
      expect(words(page.at_css("#besides"))).to eq("Only the distribution’s packages are compared. Of the hosts not affected, 1 may have other software.")
      only_distribution!(silent)
      open_page
      expect(answers["not_affected"].last).to eq("1 runs a version that is not affected")
      expect(page.at_css("#besides")).to be_nil
      Host.where.not(id: silent.id).each { |host| host.retire!(actor: Audit::SYSTEM) }
      open_page
      expect([ answers["not_known"].first, page.at_css("#not_affected")["class"] ]).to eq(%w[0 clear])
    end

    it "is never tinted as clear, nor said, while no host was checked" do
      open_page_for_nothing = -> { import!(record); open_page }
      open_page_for_nothing.call
      expect(answers.transform_values(&:first)).to eq("affected" => "0", "not_affected" => "0", "not_known" => "0")
      expect(page.at_css("#not_affected")["class"]).to be_blank
      expect(words(page.at_css("#not_known dd:last-child"))).to eq("No active host to check")
      vm!("Web 1", version: fixed)
      import!(record)
      AdvisoryImport.update_all(finished_at: 60.days.ago)
      open_page
      expect(answers).to include("affected" => [ "0", "No host is known to be" ], "not_affected" => [ "0", "No host is known not to be" ], "not_known" => [ "1", "1 with out-of-date advisory data, so it cannot be said" ])
      expect(page.at_css("#data_date .stale-word").text).to eq("Debian 13 out of date, from 2 months ago")
      expect(page.css("#not_known_hosts li").map { |li| words(li) }).to eq([ "Web 1 Debian 13’s advisory data is out of date" ])
    end

    it "says of each host whether the data does not name the CVE, was not fully read, or the host has no such package" do
      vm!("Shop", os: ubuntu)
      only_distribution!(debian_host(name: "Print", packages: [ [ "bash", "5.2", "bash" ] ]))
      other = osv_record(id: "UBUNTU-CVE-2099-0009", ecosystem: "Ubuntu:26.04:LTS")
      import!(record, other)
      open_page
      expect(page.css("#not_known_hosts li").map { |li| words(li) }).to eq([ "Shop Ubuntu 26.04 LTS’s advisory data does not name it" ])
      open_page(cve, hosts: "not_affected")
      expect(page.css("#not_affected_hosts li").map { |li| words(li) }).to eq([ "Print Does not have openssl" ])
      import!(record, other, %({"id": "DEBIAN-#{cve}", "affected": [{"package": {"ecosystem": "Debian:13", "name"))
      open_page
      expect(page.css("#not_known_hosts li").map { |li| words(li) }).to include("Print Debian 13’s advisory data was not fully read")
      expect(answers["not_affected"]).to eq([ "0", "No host is known not to be" ])
    end

    it "keeps a backport that nothing compared not known" do
      debian_host(name: "Web 1", packages: [ [ "openssl", "3.6.0-1~bpo13+1", "openssl" ] ])
      import!(record)
      open_page
      expect(answers["not_known"]).to eq([ "1", "1 with a backport that could not be compared, so it cannot be said" ])
    end
  end

  describe "a CVE the data does not name" do
    it "says that this is no proof of safety, what was searched and what to do" do
      vm!("Web 1")
      import!(record)
      KevEntry.create!(cve_id: "CVE-2099-0404", date_added: "2026-12-21")
      SignalImport.create!(signal: "kev", origin: "feed", source: "example.org/kev", state: "succeeded", version: "1", started_at: Time.current, finished_at: Time.current)
      open_page("CVE-2099-0404")
      expect(words(page.at_css("#not_known"))).to eq("Not known. The advisory data does not name this CVE, so no host can be called affected or not affected. This does not mean the fleet is safe.")
      expect(page.at_css("#answer")).to be_nil
      searched = page.css("#searched dt").zip(page.css("#searched dd")).to_h { |dt, dd| [ dt.text, words(dd) ] }
      expect(searched).to include("Ubuntu 26.04 LTS advisories" => "Never imported", "Known exploited (CISA KEV)" => "Listed on 21 December 2026", "CISA\u2019s due date" => "Not known (for US federal agencies)", "Use in ransomware" => "Not known", "Exploit prediction (FIRST EPSS)" => "Not imported yet")
      expect(page.css(".next a").map { |a| a["href"] }).to eq([ "/data-sources", "https://security-tracker.debian.org/tracker/CVE-2099-0404", "https://ubuntu.com/security/CVE-2099-0404" ])
    end

    it "says so of one whose advisories were withdrawn" do
      vm!("Web 1")
      import!(record(withdrawn: "2026-12-01T00:00:00Z"))
      open_page
      expect(words(page.at_css("#not_known"))).to start_with("Not known. The advisory data named this CVE, but that advisory was withdrawn on 1 December 2026, so")
    end

    it "says when the data is next refreshed" do
      allow(AdvisoryDataSources).to receive_messages(next_refresh: Time.utc(2026, 12, 28, 12, 30), schedule_interval: 6.hours.to_i)
      open_page
      expect(words(page.at_css(".next .why"))).to eq("Advisory data is refreshed every 6 hours. Next at 12:30 UTC.")
    end
  end

  it "resolves a DSA, a USN and an Ubuntu Pro fix to the CVE they name" do
    vm!("Web 1")
    vm!("Shop", os: ubuntu)
    import!(osv_record(id: "DSA-9001-1", fixed:, aliases: [ cve ]), osv_record(id: "USN-9001-1", ecosystem: "Ubuntu:26.04:LTS", fixed: nil, upstream: [ "UBUNTU-#{cve}" ]))
    AdvisoryPackage.create!(advisory: Advisory.find_by!(advisory_id: "USN-9001-1"), ecosystem: "Ubuntu:Pro:26.04:LTS", package: "openssl", ranges: [], fixed_version: "3.5.0-1ubuntu1+esm1", pocket: "esm-infra")
    open_page
    expect(answers["affected"].first).to eq("2")
    expect(words(page.css("#fixed_in dd").last)).to eq("3.5.0-1ubuntu1+esm1 (Pro)")
  end

  it "takes the same statements however many hosts there are, on both pages" do
    vm!("Web 1")
    vm!("Web 2", version: fixed)
    import!(record)
    ExposedCves.build!
    paths = [ "/cves", "/cves?ids=#{cve},CVE-2099-0404", "/cves/#{cve}", "/cves/#{cve}?hosts=not_affected", "/cves/CVE-2099-0404" ]
    count = -> { paths.index_with { |path| statements { get path }.size } }
    count.call
    few = count.call
    8.times { |i| vm!("Shop #{i}") && vm!("Print #{i}", version: fixed) }
    VulnerabilityMatcher.match!(Host.ids)
    ExposedCves.build!
    expect(count.call).to eq(few)
    expect(page.css("h1").size).to eq(1)
  end

  it "reads the replica when there is one" do
    roles = []
    allow(Signals::Freshness).to receive(:statuses).and_wrap_original { |original, *args| roles << ApplicationRecord.current_role; original.call(*args) }
    [ "/cves", "/cves/#{cve}" ].each { |path| get path }
    expect(roles).to eq(%i[reading reading])
  end

  it "is a step away from where a host's findings and the decisions name it" do
    web = vm!("Web 1")
    import!(record(fixed: nil), osv_record(id: "DSA-9002-1", fixed: nil, aliases: %w[CVE-2099-0001 CVE-2099-0002]))
    { "DEBIAN-#{cve}" => 3, "DSA-9002-1" => 4 }.each do |id, days|
      FindingDecision.create!(host: web, advisory: Advisory.find_by!(advisory_id: id), kind: "accepted", reason: "Accepted for the example.", expires_on: Date.current + days, created_by: operator, evidence: {})
    end
    get "/hosts/#{web.id}/vulnerabilities/package", params: { package: "openssl" }
    expect(page.css("#package_findings a").map { |a| a["href"] }).to include("/cves/#{cve}", "/cves/CVE-2099-0002")
    %w[/risk /risk/decisions].each do |path|
      get path
      links = page.css("main a.mono").to_h { |a| [ a.text, a["href"] ] }
      expect(links).to include("DEBIAN-#{cve}" => "/cves/#{cve}", "DSA-9002-1" => "/cves?ids=CVE-2099-0001+CVE-2099-0002"), path
    end
  end
end
