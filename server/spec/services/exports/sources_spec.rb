require "rails_helper"

# What each kind of export holds (EXPORT-CSV #556, FR-6.7): the rows its page's filters keep, each with when its host was evaluated, and
# nothing that is not known shown as nothing found.
RSpec.describe Exports::Source do
  include ActiveJob::TestHelper

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  let(:operator) { create(:operator) }

  def host!(name, **attributes) = enrolled_host(name:, hostname: "#{name.parameterize}.example.lan", **attributes).first

  describe "hosts" do
    it "has the hosts of the fleet list's filters, and no count for what was never evaluated" do
      web, db, off = host!("Web", tags: %w[web]), host!("DB", tags: %w[db]), host!("Off", tags: %w[web])
      vulns_evaluated!(web)
      findings!(web, "critical", "low", rule: "F1", kev: true)
      findings!(off, "high")
      vulns_evaluated!(off, state: "not_evaluated", reason: "unsupported_release")
      rows = export_rows(export!("hosts")).index_by { |row| row["host"] }
      expect(rows.keys).to eq(%w[Web DB Off])
      expect(rows["Web"]).to include("vulnerabilities_evaluated" => true, "open_findings" => 2, "open_critical" => 1, "open_high" => 0, "fix_available" => 2, "exposure" => "Known exploited", "tags" => %w[web])
      expect(rows["Web"]["vulnerabilities_evaluated_at"]).to be_present
      expect(rows["DB"]).to include("vulnerabilities_evaluated" => false, "open_findings" => nil, "open_critical" => nil, "exposure" => nil, "work_items" => nil, "cis_evaluated" => false, "cis_failed" => nil, "cis_pass_rate" => nil)
      expect(rows["Off"]).to include("vulnerabilities_evaluated" => false, "not_evaluated_because" => "unsupported_release", "open_findings" => 1)
      { { "tag" => "web" } => %w[Web Off], { "q" => "db" } => %w[DB], { "vulns" => "critical" } => %w[Web], { "vulns" => "not_evaluated" } => %w[DB Off] }.each do |filters, names|
        expect(export_rows(export!("hosts", filters)).pluck("host")).to eq(names), filters.inspect
        expect(FleetList.new(filters.with_indifferent_access).hosts.map(&:name)).to match_array(names)
      end
    end

    it "drops a filter the list would ignore, so none is claimed" do
      expect(export!("hosts", { "status" => "nonsense", "sort" => "tags" })).to have_attributes(conditions: {}, file_stem: "hosts")
    end
  end

  describe "findings" do
    it "has every open finding of the active hosts, and says how many hosts are not evaluated" do
      web, _new, retired = host!("Web"), host!("New"), host!("Retired")
      vulns_evaluated!(web)
      open = findings!(web, "high", "low")
      findings!(web, "low", state: "resolved")
      findings!(retired, "critical")
      retired.retire!(actor: operator)
      stub_const("Exports::Findings::SIZE", 1)
      export = export!("findings")
      rows = export_rows(export)
      expect(rows.pluck("finding_id")).to eq(open.map(&:id))
      expect(rows.first).to include("host" => "Web", "hostname" => "web.example.lan", "installed_version" => "1.0-1", "state" => "open", "bucket" => nil, "known_exploited" => nil, "host_evaluated" => true)
      expect(rows.first["host_evaluated_at"]).to be_present
      expect(export.gaps).to eq("not_evaluated" => 1)
    end
  end

  describe "a host's findings" do
    let(:host) { host!("Web 1; shop") }

    # The tab's own list, by its controller's code, against the file's.
    it "has the findings of the tab's filters" do
      vulns_evaluated!(host)
      fix = findings!(host, "critical", "low", rule: "F1", fixed: "2.0-1", source: "nginx")
      attention = findings!(host, "high", rule: "N1", kev: true)
      untriaged = findings!(host, "medium")
      resolved = findings!(host, "low", state: "resolved")
      findings!(host!("Other"), "critical")
      open = fix + attention + untriaged
      {
        {} => open, { state: "resolved" } => resolved, { state: "all" } => open + resolved, { severity: "low" } => [ fix.last ], { q: "nginx" } => fix, { q: attention.first.package } => attention,
        { signal: "kev" } => attention, { signal: "listening" } => [], { bucket: "fix" } => fix, { bucket: "attention", severity: "low" } => [], { bucket: "untriaged" } => untriaged,
        { state: "all", bucket: "fix" } => fix + resolved, { state: "resolved", bucket: "fix" } => resolved, { severity: "nonsense" } => open, { debian: "no_dsa" } => [], { pro_fix: "only" } => []
      }.each do |filters, findings|
        rows = export_rows(export!("host_findings", { host_id: host.id, **filters }))
        expect(rows.pluck("finding_id")).to eq(findings.map(&:id).sort), filters.inspect
      end
    end

    it "names the host in the title and the file, and says when it is not evaluated" do
      export = export!("host_findings", { host_id: host.id, severity: "low" })
      expect(export).to have_attributes(title: "Open findings on Web 1; shop", file_stem: "findings-web-1-shop-open-filtered", conditions: { "severity" => "low" }, gaps: { "not_evaluated" => 1 }, row_count: 0)
      vulns_evaluated!(host)
      expect(export!("host_findings", { host_id: host.id })).to have_attributes(gaps: {}, file_stem: "findings-web-1-shop-open")
    end

    it "is not made for a host that is not there" do
      expect { export!("host_findings", { host_id: 0 }) }.to raise_error(ActiveRecord::RecordNotFound)
    end
  end

  describe "a CVE's hosts" do
    let(:cve) { "CVE-2099-0001" }

    it "has the hosts of the page's list, and counts those not known" do
      vm = ->(name, version) { debian_host(name:, hostname: "#{name.parameterize}.example.lan", packages: [ [ "openssl", version, "openssl" ], [ "libssl3", version, "openssl" ] ]) }
      hit, fine = vm.("Hit", "3.5.0-1"), vm.("Fine", "3.5.1-1+deb13u1")
      host!("New")
      import_advisories(osv_record(id: "DEBIAN-#{cve}", fixed: "3.5.1-1+deb13u1"), full: true)
      perform_evaluation_jobs
      VulnerabilityMatcher.match!(Host.in_fleet.ids)

      export = export!("cve_hosts", { cve: cve.downcase, hosts: "affected" })
      expect(export).to have_attributes(title: "Hosts affected by #{cve}", file_stem: "cve-2099-0001-affected-hosts", gaps: { "not_known" => 1 })
      row = export_rows(export).sole
      expect(row).to include("host_id" => hit.id, "cve" => cve, "answer" => "affected", "open_findings" => 2, "packages" => %w[libssl3 openssl], "installed_versions" => [ "3.5.0-1" ],
                             "fixed_versions" => [ "3.5.1-1+deb13u1" ], "host_evaluated" => true)
      expect(row["host_evaluated_at"]).to be_present
      expect(export_rows(export!("cve_hosts", { cve:, hosts: "not_affected" })).sole).to include("host_id" => fine.id, "answer" => "not_affected", "open_findings" => 0, "known_exploited" => nil)
      unknown = export!("cve_hosts", { cve:, hosts: "not_known" })
      expect(export_rows(unknown).sole).to include("host" => "New", "answer" => "not_known", "not_known_because" => "not_evaluated", "host_evaluated" => false, "host_evaluated_at" => nil)
      expect(unknown.gaps).to eq({})
    end

    it "says what was decided about a host's findings, and whether it still holds" do
      host = debian_host(name: "Hit", hostname: "hit.example.lan", packages: [ [ "openssl", "3.5.0-1", "openssl" ] ])
      import_advisories(osv_record(id: "DEBIAN-#{cve}", fixed: "3.5.1-1"), full: true)
      VulnerabilityMatcher.match!([ host.id ])
      decision = FindingDecision.create!(host:, advisory: Advisory.sole, kind: "accepted", reason: "Accepted for the example.", expires_on: Date.current + 5, created_by: operator, evidence: {})
      said = -> { export_rows(export!("cve_hosts", { cve: })).sole["decision"] }
      expect(said.call).to eq("accepted")
      travel_to(6.days.from_now) { expect(said.call).to eq("past its last day") }
      decision.update_columns(ended_at: Time.current, ended_why: "suspended")
      expect(said.call).to eq("suspended")
    end

    it "walks a list in batches" do
      stub_const("Exports::CveHosts::SIZE", 2)
      hosts = Array.new(5) { |i| host!("Host #{i}") }
      expect(export_rows(export!("cve_hosts", { cve:, hosts: "not_known" })).pluck("host_id")).to eq(hosts.map(&:id))
    end
  end

  describe "CIS results" do
    it "has each check on each host of the filters, one with no result included, with its exception" do
      rules = compliance_rules(1).values.flatten
      high, low = rules.find { |rule| rule.current_version.severity == "high" }, rules.find { |rule| rule.current_version.severity == "low" }
      web, bare = host!("Web", tags: %w[web]), host!("Bare")
      [ web, bare ].each { |host| record_inventory(host) }
      host_config!(web)
      cis_results!(web, high => "fail", low => "pass")
      CisExceptions.record!(rule: high, actor: operator, params: { host_id: web.id, reason: "It is what this host is for.", expires_on: (Date.current + 5).iso8601 }, stepped_up: true)
      rows = export_rows(export!("cis_results", { tag: "web" })).index_by { |row| row["check"] }
      expect(rows.size).to eq(rules.size)
      expect(rows[high.key]).to include("host" => "Web", "result" => "fail", "excepted" => true, "severity" => "high", "title" => high.current_version.title)
      expect(rows[high.key]["evaluated_at"]).to be_present
      expect(rows[low.key]).to include("result" => "pass", "excepted" => nil)
      expect(rows.except(high.key, low.key).values.pluck("result", "evaluated_at").uniq).to eq([ [ "not_evaluated", nil ] ])
      all = export_rows(export!("cis_results"))
      expect(all.pluck("host_id").tally).to eq(web.id => rules.size, bare.id => rules.size)
      expect(all.select { |row| row["host"] == "Bare" }.pluck("result").uniq).to eq(%w[not_evaluated])
      expect(export!("cis_results", { cis: "high" }).row_count).to eq(rules.size)
    end
  end

  describe "exceptions" do
    it "has the view's, of one check or all" do
      first, second = compliance_rules(1).values.flatten.first(2)
      host = host!("Web")
      record = ->(rule, **target) { CisExceptions.record!(rule:, actor: operator, params: { **target, reason: "=HYPERLINK(\"x\") is why", expires_on: (Date.current + 5).iso8601 }, stepped_up: true).exception }
      by_host, by_tag = record.(first, host_id: host.id), record.(second, tag: "web")
      expect(export_rows(export!("exceptions")).pluck("exception_id")).to eq([ by_host.id, by_tag.id ])
      row = export_rows(export!("exceptions", { rule: first.id })).sole
      expect(row).to include("check" => first.key, "applies_to" => "Web", "host_id" => host.id, "tag" => nil, "state" => "in force", "added_by" => operator.email, "until" => (Date.current + 5).iso8601)
      CisExceptions.end!(by_host, actor: operator)
      ended = export!("exceptions", { view: "ended" }, file_format: "csv")
      expect(ended).to have_attributes(title: "Ended exceptions", row_count: 1)
      expect(export_text(ended)).to include(%("'=HYPERLINK(""x"") is why"))
    end
  end

  describe "the audit log" do
    it "names each kind of actor and target, and nothing that is gone" do
      host, rule = host!("Web"), compliance_rules(1).values.flatten.first
      credential = ServiceCredentials.create!(name: "SIEM", scopes: %w[hosts:read], expiry: "90d", actor: operator).record
      Setting.update_liveness_thresholds!(online_minutes: 5, stale_minutes: 15, actor: operator)
      setting = Setting.find_by!(key: "liveness.online_threshold_minutes")
      allowed = OperatorAllowlistEntry.allow!("new@example.com", actor: operator)
      request = OnboardingRequest.new(id: 987_654)
      write = lambda do |actor, target_type, target_id|
        actor_type, actor_id = Audit.actor_columns(actor)
        AuditEntry.create!(actor_type:, actor_id:, action: Audit::Actions::HOST_EDITED, target_type:, target_id:, changeset: {}).id
      end
      wanted = {
        write.(host, "Host", host.id) => %w[Web Web], write.(credential, "Operator", operator.id) => [ "SIEM", operator.email ], write.(Audit::SYSTEM, "CisRule", rule.id) => [ nil, rule.key ],
        write.(operator, "ServiceCredential", credential.id) => [ operator.email, "SIEM" ], write.(operator, "Setting", setting.id) => [ operator.email, setting.key ],
        write.(operator, "OperatorAllowlistEntry", allowed.id) => [ operator.email, "new@example.com" ], write.(operator, "OnboardingRequest", request.id) => [ operator.email, nil ]
      }
      rows = export_rows(export!("audit_log")).index_by { |row| row["entry_id"] }
      expect(rows.slice(*wanted.keys).transform_values { |row| row.values_at("actor", "target") }).to eq(wanted)
    end

    it "has the entries of the page's filters, newest first, with who and what they name" do
      host = host!("Web")
      Host.transaction { Audit.record(actor: operator, action: Audit::Actions::HOST_EDITED, target: host, changes: { "notes" => [ nil, "=1+1" ] }) }
      stub_const("Exports::AuditLog::SIZE", 2)
      filters = { "target" => "web" }
      rows = export_rows(export!("audit_log", filters))
      expect(rows.pluck("entry_id")).to eq(AuditLog.new(filters.with_indifferent_access).page.entries.map(&:id))
      expect(rows.size).to be >= 3
      expect(rows.first).to include("actor" => operator.email, "action" => "host.edited", "action_name" => "Host edited", "target" => "Web", "changes" => { "notes" => [ nil, "=1+1" ] })
      expect(export_rows(export!("audit_log", { "action" => "host.edited" })).size).to eq(1)
      expect { export!("audit_log", { "from" => "yesterday" }) }.to raise_error(ActiveRecord::RecordNotFound)
    end
  end
end
