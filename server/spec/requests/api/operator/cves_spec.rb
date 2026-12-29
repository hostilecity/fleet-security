require "rails_helper"

# GET /cves/:id (API-FINDINGS #553, ADR 0041, FR-6.4): three answers, and never "not affected" where something is not known.
RSpec.describe "Operator API CVEs", type: :request do
  include OperatorReads

  let(:cve) { "CVE-2099-0001" }
  let(:affected) { debian_host(hostname: "vm-01.example.lan") }
  let(:fixed) { debian_host(hostname: "vm-02.example.lan", packages: [ [ "openssl", "3.5.1-1+deb13u1", "openssl" ] ]) }

  # Imports records and runs what the import started, as the workers would, for every host.
  def import!(*records)
    import_advisories(*records, full: true)
    perform_evaluation_jobs
    VulnerabilityMatcher.match!(Host.in_fleet.ids)
  end

  def cve!(id = cve, **params) = read!("/cves/#{id}", "cve.response", params)
  def record(id = "DEBIAN-#{cve}", **options) = osv_record(id:, fixed: "3.5.1-1+deb13u1", **options)
  def because(answer) = answer["not_known_because"].to_h { |row| row.values_at("code", "hosts") }

  it "says affected with the hosts, their counts, what fixes it, and what is known of its exploitation" do
    [ affected, fixed ]
    KevEntry.create!(cve_id: cve, date_added: "2026-12-21", due_date: "2027-01-11", known_ransomware: true)
    EpssScore.create!(cve_id: cve, score: 0.42, percentile: 0.97, band: "high", score_date: "2026-12-26")
    import!(record, osv_record(id: "DSA-9001-1", fixed: "3.5.1-1+deb13u1", aliases: [ cve ]))
    answer = cve!("cve-2099-0001")
    expect(answer).to include("cve_id" => cve, "answer" => "affected", "not_known_because" => [], "known_exploited" => true,
                              "kev" => { "date_added" => "2026-12-21", "due_date" => "2027-01-11", "known_ransomware" => true },
                              "epss" => { "score" => 0.42, "percentile" => 0.97, "score_date" => "2026-12-26" })
    expect(answer["counts"]).to eq("hosts" => 2, "affected" => 1, "not_affected" => 1, "not_known" => 0, "open_findings" => 2, "resolved_findings" => 0)
    expect(answer["advisories"].map { |advisory| advisory["id"] }).to eq([ "DEBIAN-#{cve}", "DSA-9001-1" ]) # its own record first
    expect(answer["advisories"].first["packages"]).to eq([ { "ecosystem" => "Debian:13", "source_package" => "openssl", "fixed_version" => "3.5.1-1+deb13u1", "ubuntu_pro_pocket" => nil } ])
    expect(answer["hosts"]).to contain_exactly(include("id" => affected.id, "answer" => "affected", "open_findings" => 2, "evaluated" => true))
    expect(answer["data"]).to include(include("ecosystem" => "Debian:13", "stale" => false, "unreadable_records" => 0), include("ecosystem" => "Ubuntu:26.04:LTS", "updated_at" => nil, "stale" => true))
    expect(cve!(cve, answer: "not_affected")["hosts"].map { |host| host["id"] }).to eq([ fixed.id ])
  end

  # KEV-DETAILS #557
  it "gives a due date and a ransomware use that the catalog does not give as null, never as no" do
    KevEntry.create!(cve_id: cve, date_added: "2026-12-21")
    expect(cve!["kev"]).to eq("date_added" => "2026-12-21", "due_date" => nil, "known_ransomware" => nil)
  end

  it "says not affected only when every active host was compared with an advisory naming it, and counts what was resolved" do
    affected
    import!(record)
    report_packages(affected, [ [ "openssl", "3.5.1-1+deb13u1", "openssl" ] ])
    VulnerabilityMatcher.match!([ affected.id ])
    create(:host, :retired)
    answer = cve!
    expect(answer).to include("answer" => "not_affected", "not_known_because" => [], "hosts" => [], "severity" => "unknown", "known_exploited" => nil, "kev" => nil, "epss" => nil)
    expect(answer["counts"]).to include("hosts" => 1, "not_affected" => 1, "resolved_findings" => 1)
    SignalImport.create!(signal: "kev", origin: "feed", source: "example.org/kev", state: "succeeded", version: "2026.12.05", started_at: Time.current, finished_at: Time.current)
    expect(cve!["known_exploited"]).to be(false) # the catalog was imported and does not list it
  end

  it "says not known for a CVE no advisory names, one named only by a withdrawn advisory or for backports, and a fleet with no host" do
    expect(cve!).to include("answer" => "not_known", "not_known_because" => [], "severity" => nil)
    fixed
    import!(record, record("DEBIAN-CVE-2099-0002", withdrawn: "2026-12-01T00:00:00Z"), osv_record(id: "DEBIAN-CVE-2099-0003", ecosystem: "Debian:14"))
    %w[CVE-2099-0404 CVE-2099-0002 CVE-2099-0003].each do |id|
      expect(cve!(id)).to include("answer" => "not_known", "not_known_because" => [ { "code" => "cve_not_in_data", "hosts" => 1 } ]), id
    end
    expect(cve!("CVE-2099-0002")["advisories"]).to contain_exactly(include("withdrawn_at" => "2026-12-01T00:00:00Z"))
    expect(cve!["answer"]).to eq("not_affected")
  end

  it "never says not affected while a host is not known: not evaluated, a run waiting or failed, a newer report, a pair not compared" do
    fixed
    import!(record)
    expect(cve!["answer"]).to eq("not_affected")
    evaluation = HostVulnerabilityEvaluation.find_by!(host: fixed)
    check = lambda do |code|
      answer = cve!
      expect(answer["answer"]).to eq("not_known"), code
      expect(because(answer)).to eq(code => 1)
      expect(cve!(cve, answer: "not_known")["hosts"]).to contain_exactly(include("id" => fixed.id, "not_known_because" => code))
    end

    run = EvaluationRun.create!(kind: "advisories", scope: {}, state: "running")
    check.("matching_pending")
    run.update!(state: "failed")
    check.("matching_failed")
    run.destroy!
    # An import that has committed and not started its run yet.
    import = AdvisoryImport.create!(origin: "feed", source: "example.org", state: "succeeded", ecosystems: [ "Debian:13" ], started_at: Time.current, finished_at: 1.second.from_now)
    check.("matching_pending")
    import.update!(counts: { "not_modified" => true })
    expect(cve!["answer"]).to eq("not_affected")

    set = evaluation.package_set_id
    evaluation.update!(package_set_id: nil)
    check.("package_report_pending")
    evaluation.update!(package_set_id: set, not_evaluated: [ { "advisory" => "DEBIAN-#{cve}" } ], not_evaluated_count: 1)
    check.("packages_not_checked")
    evaluation.update!(not_evaluated: [ { "advisory" => "DEBIAN-CVE-2099-0009" } ])
    expect(cve!["answer"]).to eq("not_affected") # a pair of another CVE
    evaluation.update!(not_evaluated_count: 2) # the list was cut, so this CVE may be on it
    check.("packages_not_checked")
    evaluation.update!(state: "not_evaluated", reason: "unsupported_release", not_evaluated: [], not_evaluated_count: 0)
    check.("not_evaluated")
  end

  # The independent review of #596, B1: each of these read as not affected.
  describe "never says not affected for a package that nothing compared (review of #596)" do
    def expect_not_known(code, id = cve)
      answer = cve!(id)
      expect(answer).to include("answer" => "not_known", "not_known_because" => [ { "code" => code, "hosts" => 1 } ])
      expect(cve!(id, answer: "not_known")["hosts"]).to contain_exactly(include("answer" => "not_known", "not_known_because" => code))
    end

    let(:backport) { [ [ "openssl", "3.6.0-1~bpo13+1", "openssl" ] ] }
    let(:forky) { osv_record(id: "DEBIAN-CVE-2099-0099", package: "other", ecosystem: "Debian:14") }

    it "a backport whose own release's data does not name its source, or has never been imported, or is old" do
      debian_host(packages: backport)
      import!(record)
      expect(ChunkMatch.count).to eq(0)
      expect_not_known("backport_not_compared") # no data of the release it is built from

      import!(record, forky)
      expect(ChunkMatch.pluck(:keep_only)).to eq([ true ]) # the matcher's own "no evidence"
      expect_not_known("backport_not_compared")

      import!(record, forky, osv_record(id: "DEBIAN-CVE-2099-0098", ecosystem: "Debian:14", fixed: "3.5.9-1"))
      expect(cve!["answer"]).to eq("not_affected") # that release tracks openssl, and does not name this CVE for it
      AdvisoryImport.where("'Debian:14' = ANY (ecosystems)").update_all(ecosystems: [ "Debian:14" ], finished_at: 60.days.ago)
      AdvisoryImport.create!(origin: "feed", source: "example.org", full: true, state: "succeeded", ecosystems: [ "Debian:13" ], started_at: 2.hours.ago, finished_at: 2.hours.ago)
      expect_not_known("backport_not_compared")
    end

    it "and only a backport of a source the CVE is about" do
      debian_host(packages: [ [ "openssl", "3.5.1-1+deb13u1", "openssl" ], [ "curl", "9.0-1~bpo13+1", "curl" ] ])
      import!(record)
      expect(cve!["answer"]).to eq("not_affected")
    end

    it "a package the agent left out of its report, also when that is an interrupted upgrade of an affected one" do
      host = affected
      import!(record)
      expect(cve!["answer"]).to eq("affected")
      report_packages(host, [ [ "bash", "5.2", "bash" ] ], skipped: [ { "name" => "openssl", "reason" => "half-configured" } ])
      VulnerabilityMatcher.match!([ host.id ])
      expect(VulnerabilityFinding.pluck(:state, :resolution)).to eq([ %w[resolved removed] ])
      expect_not_known("packages_not_checked")
      HostPackageSet.update_all(skipped: [], warnings: [ { "field" => "packages", "message" => "a line is not five fields" } ])
      expect_not_known("packages_not_checked") # a line with no readable name is a warning only
      # A failed library scan is a warning too, and says nothing about the package list (re-check of #596, R1).
      HostPackageSet.update_all(warnings: ApiContract.example("packages.request", "in-use-scan-failed")["warnings"])
      expect(HostPackageSet.pick(:warnings).pluck("field")).to eq(%w[in_use])
      expect(cve!["answer"]).to eq("not_affected")
    end

    it "a host whose last package report is older than the badge setting, or that has none" do
      fixed
      import!(record)
      HostPackageSet.update_all(received_at: 4.days.ago)
      expect_not_known("package_report_old")
      Setting.update_vulnerability_badges!(actor: Audit::SYSTEM, report_max_age: 7)
      SettingsCache.clear
      expect(cve!["answer"]).to eq("not_affected")
    end

    it "a host whose own matching waits, or has given up" do
      fixed
      import!(record)
      report_packages(fixed, [], manager: "unreadable", unsupported_reason: "the dpkg database is locked")
      expect_not_known("matching_pending") # its package set is still the one last matched
      HostJobRequest.where(host_id: fixed.id).update_all(check_at: nil, attempts: HostJobRequest::ATTEMPTS)
      expect_not_known("matching_failed")
    end

    it "advisory data that is old, or that the last full import could not read all of (S6)" do
      fixed
      import!(osv_record(id: "DSA-9001-1", fixed: "3.5.1-1+deb13u1", aliases: [ cve ]), %({"id": "DEBIAN-#{cve}", "affected": [{"package": {"ecosystem": "Debian:13", "name"))
      expect_not_known("advisory_data_unreadable")
      expect(json["data"]).to include(include("ecosystem" => "Debian:13", "unreadable_records" => 1))
      import!(record, osv_record(id: "DSA-9001-1", fixed: "3.5.1-1+deb13u1", aliases: [ cve ]))
      expect(cve!["answer"]).to eq("not_affected")
      AdvisoryImport.update_all(finished_at: 60.days.ago)
      expect_not_known("advisory_data_stale")
      expect(json["caveats"]).to include({ "code" => "advisory_data_stale", "scope" => "fleet" })
    end
  end

  it "rules out an unreadable record only when it is another CVE's own (re-check of #596, R3)" do
    fixed
    bad = ->(id, name) { [ name, osv_record(id:, modified: "not a date") ] }
    answer = lambda do |*records, limit: 100|
      stub_const("Advisories::Import::PROBLEM_LIMIT", limit)
      AdvisoryImport.delete_all
      import!(record, *records.map(&:last))
      expect(cve!["data"]).to include(include("ecosystem" => "Debian:13", "unreadable_records" => records.size))
      because(json).keys.first || json["answer"]
    end
    other = bad.("DEBIAN-CVE-2099-0778", "other")
    expect(answer.(other)).to eq("not_affected")
    expect(answer.(other, bad.("DSA-9009-1", "dsa"))).to eq("advisory_data_unreadable") # it can name any CVE
    expect(answer.(other, bad.("DEBIAN-#{cve}x", "no CVE"))).to eq("advisory_data_unreadable")
    expect(answer.(other, bad.("DEBIAN-CVE-2099-0779", "another"), limit: 1)).to eq("advisory_data_unreadable") # not all are listed
    expect(FleetCve.new("CVE-2099-0778").data.first.doubtful).to be(true) # this one's own
  end

  it "is not left waiting by an import that kept nothing and so starts no run (review of #596, S1)" do
    fixed
    import!(record)
    travel 1.minute do
      import_advisories(osv_record(id: "DSA-7000-1", ecosystem: "Debian:12"))
      expect(AdvisoryImport.order(:id).last).to have_attributes(state: "succeeded", ecosystems: [])
      expect(cve!["answer"]).to eq("not_affected")
    end
  end

  it "counts the not affected hosts that have software the answer says nothing about (review of #596, S5)" do
    plain, vendor, outside, unknown = Array.new(4) { |i| debian_host(hostname: "vm-1#{i}.example.lan", packages: [ [ "openssl", "3.5.1-1+deb13u1", "openssl" ] ]) }
    record_config(plain, baseline_facts, Time.current)
    record_config(vendor, baseline_facts("apt.vendor_packages" => [ "docker-ce amd64 1 download.docker.com" ]), Time.current)
    record_config(outside, baseline_facts("apt.sources" => [ *baseline_facts.dig("apt.sources", "value"), "nginx.example.lan trixie nginx" ]), Time.current)
    import!(record)
    answer = cve!
    expect(answer).to include("answer" => "not_affected", "counts" => include("not_affected" => 4))
    besides = { "apt_sources_outside_baseline" => 1, "vendor_packages_untracked" => 1, "baseline_unknown" => 1 }
    expect(answer["not_affected_besides"].to_h { |row| row.values_at("code", "hosts") }).to eq(besides)
    # As the hosts' own caveats say it.
    listed = cve!(cve, answer: "not_affected")["hosts"].to_h { |host| [ host["id"], host["caveats"].map { |caveat| caveat["code"] } & FleetCve::BESIDES ] }
    expect(listed).to eq(plain.id => [], vendor.id => %w[vendor_packages_untracked], outside.id => %w[apt_sources_outside_baseline], unknown.id => %w[baseline_unknown])
  end

  # #614: the commonest answer. The codes come from what each config report stored as it arrived.
  describe "what the not affected hosts have besides, without their config reports" do
    let(:ubuntu) { { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" } }
    let(:vendor) { baseline_facts("apt.vendor_packages" => [ "docker-ce amd64 1 download.docker.com" ]) }
    let(:records) { [ record, osv_record(id: "UBUNTU-#{cve}", ecosystem: "Ubuntu:26.04:LTS", fixed: "3.5.1-1+deb13u1") ] }

    def current_openssl(name, os: { "id" => "debian", "version_id" => "13", "pretty_name" => "Debian GNU/Linux 13 (trixie)" })
      debian_host(hostname: "#{name}.example.lan", os:, packages: [ [ "openssl", "3.5.1-1+deb13u1", "openssl" ] ])
    end

    # { hostname => codes }, as each host's own caveats say them, which the counts must agree with. (A host's own
    # baseline_unknown also covers what is not about software: the next example.)
    def agreed
      answer = cve!(cve, answer: "not_affected")
      hosts = answer["hosts"].to_h { |host| [ host["hostname"].delete_suffix(".example.lan"), host["caveats"].pluck("code") & FleetCve::BESIDES ] }
      expect(answer["not_affected_besides"].to_h { |row| row.values_at("code", "hosts") }).to eq(hosts.values.flatten.tally)
      hosts
    end

    it "reads no config report's facts" do
      record_config(current_openssl("vm-10"), vendor, Time.current)
      import!(record)
      read = statements { expect(cve!["not_affected_besides"]).to eq([ { "code" => "vendor_packages_untracked", "hosts" => 1 } ]) }
      expect(read.grep(/host_configs/)).to be_one
      expect(read.grep(/facts(?!_since)|apt\.|snaps\.count/)).to eq([])
    end

    it "agrees with the hosts' own caveats: an old report, a new machine, a fact not read, snaps, and another release" do
      old, rebuilt, unread, moved = %w[old rebuilt unread moved].map { |name| current_openssl(name) }
      snaps, snaps_unread = %w[snaps snaps-unread].map { |name| current_openssl(name, os: ubuntu) }
      record_config(old, vendor, 4.days.ago)
      [ rebuilt, moved ].each { |host| record_config(host, vendor, Time.current) }
      record_config(unread, baseline_facts.merge("apt.sources" => { "state" => "unreadable", "reason" => "permission denied" }), Time.current)
      record_config(snaps, ubuntu_baseline_facts("snaps.count" => 2), Time.current)
      record_config(snaps_unread, ubuntu_baseline_facts.merge("snaps.count" => { "state" => "unreadable", "reason" => "permission denied" }), Time.current)
      HostConfig.where(host: rebuilt).update_all(received_at: 1.hour.ago)
      rebuilt.agent_credentials.update_all(created_at: 1.minute.ago) # its machine's credential is newer than its config report
      import!(*records)
      [ snaps, snaps_unread ].each { |host| kernel_checked!(host, false) }
      expect(agreed).to eq("old" => %w[vendor_packages_untracked baseline_unknown], "rebuilt" => %w[baseline_unknown], "unread" => %w[baseline_unknown],
                           "moved" => %w[vendor_packages_untracked], "snaps" => %w[snaps_installed], "snaps-unread" => %w[baseline_unknown])
    end

    # Review of #620, N1.
    it "counts baseline_unknown only for what is not known of a host's software: not its kernel, nor another fact" do
      kernel, mode = %w[kernel mode].map { |name| current_openssl(name, os: ubuntu) }
      vendor_unread = current_openssl("vendor-unread")
      record_config(kernel, ubuntu_baseline_facts, Time.current)
      record_config(mode, ubuntu_baseline_facts.merge("needrestart.mode" => { "state" => "unreadable", "reason" => "permission denied" }), Time.current)
      record_config(vendor_unread, baseline_facts.except("apt.vendor_packages"), Time.current)
      import!(*records)
      HostVulnerabilityEvaluation.where(host: kernel).update_all(kernel_not_matched: nil)
      kernel_checked!(mode, false)
      answer = cve!(cve, answer: "not_affected")
      expect(answer["hosts"].map { |host| host["caveats"].pluck("code") }).to all(include("baseline_unknown"))
      expect(answer["not_affected_besides"]).to eq([ { "code" => "baseline_unknown", "hosts" => 1 } ])
    end

    it "counts a report from before the upgrade as not known until the next one, though its content is the same" do
      host = current_openssl("vm-10")
      record_config(host, vendor, Time.current)
      import!(record)
      HostConfig.update_all(uncompared: nil)
      expect(cve!["not_affected_besides"]).to eq([ { "code" => "baseline_unknown", "hosts" => 1 } ])
      record_config(host, vendor, Time.current)
      expect(cve!["not_affected_besides"]).to eq([ { "code" => "vendor_packages_untracked", "hosts" => 1 } ])
    end
  end

  it "keeps a host with a kept finding affected while it is not evaluated" do
    affected
    import!(record)
    HostVulnerabilityEvaluation.where(host: affected).update_all(state: "not_evaluated", reason: "unsupported_release")
    expect(cve!).to include("answer" => "affected", "hosts" => [ include("evaluated" => false, "answer" => "affected") ])
  end

  it "reads a USN and a Pro-only fix for a Ubuntu host" do
    host = debian_host(os: { "id" => "ubuntu", "version_id" => "26.04", "pretty_name" => "Ubuntu 26.04 LTS" }, packages: [ [ "openssl", "3.5.0-1", "openssl" ] ])
    import!(osv_record(id: "USN-9001-1", ecosystem: "Ubuntu:26.04:LTS", fixed: "3.5.0-2ubuntu1", upstream: [ "UBUNTU-#{cve}" ]))
    answer = cve!
    expect(answer).to include("answer" => "affected", "hosts" => [ include("id" => host.id) ])
    expect(answer["advisories"]).to contain_exactly(include("id" => "USN-9001-1"))
    AdvisoryPackage.update_all(ecosystem: "Ubuntu:Pro:26.04:LTS", pocket: "esm-apps")
    expect(cve!["advisories"].first["packages"]).to contain_exactly(include("ubuntu_pro_pocket" => "esm-apps"))
  end

  it "pages its hosts, cuts a long list of advisory packages, and takes the same statements however many there are" do
    affected
    import!(record)
    one = statements { cve! }
    2.times { |i| debian_host(hostname: "vm-1#{i}.example.lan") }
    VulnerabilityMatcher.match!(Host.ids)
    answers = pages("/cves/#{cve}", "cve.response", limit: 2)
    expect(answers.map { |answer| answer["hosts"].size }).to eq([ 2, 1 ])
    expect(answers.flat_map { |answer| answer["hosts"].map { |host| host["id"] } }).to eq(Host.order(:id).ids)
    expect(statements { cve! }.size).to eq(one.size)
    read("/cves/#{cve}", { cursor: answers.first["next_cursor"], answer: "not_known" })
    expect_refusal(:bad_request, "validation_failed")
    stub_const("FleetCve::PACKAGES_MAX", 0)
    expect(cve!).to include("advisories_truncated" => true, "advisories" => [ include("packages" => []) ])
  end

  it "refuses what is no CVE id, and an unknown answer" do
    %w[CVE-1 DSA-9001-1 CVE-2099-0001x openssl].each { |id| read("/cves/#{id}") && expect_refusal(:bad_request, "validation_failed") }
    read("/cves/#{cve}", { answer: "safe" })
    expect_refusal(:bad_request, "validation_failed")
  end
end
