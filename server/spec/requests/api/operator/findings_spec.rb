require "rails_helper"

# Findings through the operator API (API-FINDINGS #553, ADR 0041, FR-6.7; docs/api/operator/README.md, "Findings"). Following
# changes needs committed transactions: finding_changes_spec.rb.
RSpec.describe "Operator API findings", type: :request do
  include OperatorReads

  let(:host) { debian_host(name: "vm-01", hostname: "vm-01.example.lan") }
  let(:other) { debian_host(name: "vm-02", hostname: "vm-02.example.lan") }

  def ids(answer) = answer["findings"].map { |finding| finding["id"] }

  describe "GET /findings" do
    it "gives each finding as the host's tab shows it, with its host's evaluation and the fleet's counts" do
      import_advisories(osv_record(id: "DSA-9001-1", fixed: "3.5.1-1+deb13u1", aliases: %w[CVE-2099-0002 CVE-2099-0001], database_specific: {}), full: true)
      host
      VulnerabilityMatcher.match!([ host.id ])
      create(:host, :active) # never reported
      answer = read!("/findings", "findings.response")
      finding = VulnerabilityFinding.with_details.find_by!(host:)
      expect(answer["findings"]).to contain_exactly(include(
        "id" => finding.id, "host_id" => host.id, "advisory_id" => "DSA-9001-1", "cve_ids" => %w[CVE-2099-0001 CVE-2099-0002], "package" => "openssl", "architecture" => "amd64",
        "source_package" => "openssl", "installed_version" => "3.5.0-1", "fixed_version" => "3.5.1-1+deb13u1", "state" => "open", "resolution" => nil, "bucket" => "fix", "rule" => "F1",
        "known_exploited" => false, "listening" => nil, "needs_ubuntu_pro" => false))
      read("/hosts/#{host.id}/compliance")
      compliance = json["vulnerabilities"]
      expect(answer["hosts"]).to eq([ { "id" => host.id, "hostname" => "vm-01.example.lan", "enrollment_state" => "active", "last_evaluated_at" => compliance["evaluated_at"],
                                        **compliance.slice("evaluated", "evaluated_at", "package_report_received_at", "caveats") } ])
      expect(answer["fleet"]).to include("hosts" => 2, "evaluated" => 1, "not_evaluated" => 1)
      expect(answer["fleet"]["caveats"].map { |caveat| caveat["code"] }).to include("tracker_data_stale", "kev_data_stale", "epss_data_stale", "retriage_pending")
    end

    it "pages by id, 100 by default and 500 at most, each finding once" do
      findings!(host, *%w[high] * 7)
      findings!(other, *%w[low] * 5)
      answers = pages("/findings", "findings.response", limit: 5)
      expect(answers.map { |answer| answer["findings"].size }).to eq([ 5, 5, 2 ])
      expect(answers.flat_map { |answer| ids(answer) }).to eq(VulnerabilityFinding.order(:id).ids)
      expect(answers.map { |answer| answer["updated_since"].nil? }).to eq([ true, true, false ])
      expect(ids(read!("/findings", "findings.response", limit: 12)).size).to eq(12)
      %w[0 501 x 1.5 -1].each { |limit| read("/findings", { limit: }) && expect_refusal(:bad_request, "validation_failed") }
    end

    it "filters, and never reads a finding that is not triaged as low risk or not exploited" do
      fix = findings!(host, "critical", rule: "F1").first
      kev = findings!(host, "high", rule: "N1", kev: true, state: "reopened").first
      waiting = findings!(other, "low").first
      resolved = findings!(other, "low", state: "resolved").first
      kev.advisory.update!(aliases: %w[CVE-2099-0007])
      { { state: "active" } => [ fix, kev, waiting ], { state: "open" } => [ fix, waiting ], { state: "reopened" } => [ kev ], { state: "resolved" } => [ resolved ],
        { bucket: "fix" } => [ fix ], { bucket: "not_triaged" } => [ waiting ], { bucket: "fix", state: "resolved" } => [], { severity: "low" } => [ waiting, resolved ],
        { known_exploited: "true" } => [ kev ], { known_exploited: "false" } => [ fix ], { package: fix.package } => [ fix ], { cve: "cve-2099-0007" } => [ kev ],
        { cve: "CVE-2099-9999" } => [], { severity: "low", state: "resolved" } => [ resolved ] }.each do |params, expected|
        expect(ids(read!("/findings", "findings.response", params))).to eq(expected.map(&:id)), params.inspect
      end
    end

    # KEV-DETAILS #557
    it "gives what CISA's catalog says of each listed CVE, in one statement a page, and what it does not say as null" do
      one, two, other_one = findings!(host, *%w[high] * 3)
      one.advisory.update!(aliases: %w[CVE-2099-0002 CVE-2099-0001 CVE-2099-0009])
      two.advisory.update!(aliases: %w[CVE-2099-0002])
      KevEntry.create!(cve_id: "CVE-2099-0001", date_added: "2026-12-01", due_date: "2026-12-22", known_ransomware: true, vendor: "<b>Vendor</b>")
      KevEntry.create!(cve_id: "CVE-2099-0002", date_added: "2026-12-02")
      kev = ->(finding, answer) { answer["findings"].find { |row| row["id"] == finding.id }["kev"] }
      answer = nil
      sql = statements { answer = read!("/findings", "findings.response") }
      expect(kev.(one, answer)).to eq([ { "cve_id" => "CVE-2099-0001", "date_added" => "2026-12-01", "due_date" => "2026-12-22", "known_ransomware" => true },
                                        { "cve_id" => "CVE-2099-0002", "date_added" => "2026-12-02", "due_date" => nil, "known_ransomware" => nil } ])
      expect(kev.(two, answer).map { |entry| entry["cve_id"] }).to eq([ "CVE-2099-0002" ])
      expect(kev.(other_one, answer)).to eq([])
      expect(sql.count { |text| text.include?('FROM "kev_entries"') }).to eq(1)
      expect(kev.(one, read!("/hosts/#{host.id}/findings", "host-findings.response"))).to eq(kev.(one, answer))
    end

    it "filters by CISA's due date, leaves out findings with no date known, and combines it with the others" do
      due, later, undated, unlisted = findings!(host, *%w[high] * 4)
      theirs = findings!(other, "low").first
      [ due, later, undated, unlisted, theirs ].each.with_index(1) { |finding, i| finding.advisory.update!(aliases: [ "CVE-2099-000#{i}" ]) }
      { 1 => "2026-12-01", 2 => "2026-12-31", 3 => nil, 5 => "2026-11-30" }.each { |i, due_date| KevEntry.create!(cve_id: "CVE-2099-000#{i}", date_added: "2026-11-01", due_date:) }
      { { cisa_due_before: "2026-12-02" } => [ due, theirs ], { cisa_due_before: "2026-12-01" } => [ theirs ], { cisa_due_before: "2027-01-01" } => [ due, later, theirs ], { cisa_due_before: "2026-01-01" } => [],
        { cisa_due_before: "2027-01-01", severity: "low" } => [ theirs ], { cisa_due_before: "2027-01-01", cve: "CVE-2099-0002" } => [ later ], { cisa_due_before: "2027-01-01", cve: "CVE-2099-0003" } => [] }.each do |params, expected|
        expect(ids(read!("/findings", "findings.response", params))).to match_array(expected.map(&:id)), params.inspect
      end
      expect(ids(read!("/hosts/#{host.id}/findings", "host-findings.response", cisa_due_before: "2026-12-02"))).to eq([ due.id ])
      [ "", "2026-12", "2026-02-30", "today", "2026-12-01\n" ].each { |day| read("/findings", { cisa_due_before: day }) && expect_refusal(:bad_request, "validation_failed") }
    end

    it "finds a due CVE by any form of its id, and gives each match once over pages of which most keep nothing" do
      stub_const("FleetFindings::SPAN", 4)
      findings = findings!(host, *%w[low] * 21)
      KevEntry.create!(cve_id: "CVE-2099-0001", date_added: "2026-11-01", due_date: "2026-12-01")
      KevEntry.create!(cve_id: "CVE-2099-0002", date_added: "2026-11-01", due_date: "2026-12-09")
      due = findings.values_at(1, 12, 13, 20)
      due[0].advisory.update!(aliases: %w[CVE-2099-0001 CVE-2099-0002])
      due[1].advisory.update!(aliases: %w[LP-1 UBUNTU-CVE-2099-0001])
      due[2].advisory.update!(advisory_id: "DEBIAN-CVE-2099-0001")
      due[3].advisory.update!(aliases: %w[DEBIAN-CVE-2099-0001])
      findings[5].advisory.update!(aliases: %w[CVE-2099-0002 CVE-2099-00011])
      answers = pages("/findings", "findings.response", cisa_due_before: "2026-12-02", limit: 3)
      expect(answers.flat_map { |answer| ids(answer) }).to eq(due.map(&:id))
      expect(answers.map { |answer| answer["findings"].size }).to eq([ 1, 0, 0, 2, 0, 1 ])
      expect(pages("/findings", "findings.response", cisa_due_before: "2026-11-30").flat_map { |answer| ids(answer) }).to eq([])
    end

    # Review of #646: looking the whole catalog up among all advisories took up to a minute.
    it "looks up no advisory but those of the page's rows for CISA's due date" do
      findings!(host, *%w[low] * 3)
      KevEntry.create!(cve_id: "CVE-2099-0001", date_added: "2026-11-01", due_date: "2026-12-01")
      sql = statements { read!("/findings", "findings.response", cisa_due_before: "2026-12-02") }
      expect(sql.grep(/due_date/)).to all(match(/"advisories"."id" IN \(SELECT "?vulnerability_findings"?\."advisory_id" FROM span vulnerability_findings\)/))
      expect(sql.grep(/due_date/).size).to eq(1)
    end

    it "looks at a bounded number of rows a page: a filter that keeps few gives short pages, and loses none" do
      stub_const("FleetFindings::SPAN", 4)
      findings!(host, *%w[low] * 6)
      rare = findings!(host, "critical")
      findings!(host, *%w[low] * 6)
      rare += findings!(host, "critical")
      answers = pages("/findings", "findings.response", severity: "critical", limit: 3)
      expect(answers.flat_map { |answer| ids(answer) }).to eq(rare.map(&:id))
      expect(answers.map { |answer| answer["findings"].size }).to eq([ 0, 1, 0, 1 ])
    end

    it "gives a place to follow changes from only where no filter could hide one" do
      findings!(host, "high")
      %w[state=active bucket=fix severity=high known_exploited=true cisa_due_before=2026-12-01 cve=CVE-2099-0001].each do |filter|
        name, value = filter.split("=")
        expect(read!("/findings", "findings.response", name => value)["updated_since"]).to be_nil
        read("/findings", { name => value, "updated_since" => "x" })
        expect_refusal(:unprocessable_content, "invalid_request")
      end
      expect(read!("/findings", "findings.response", package: "openssl")["updated_since"]).to be_present
    end

    it "refuses a cursor of another path, another filter, or none of ours, and any parameter it does not take" do
      findings!(host, *%w[high] * 3)
      cursor = read!("/findings", "findings.response", limit: 1, severity: "high")["next_cursor"]
      expect(read!("/findings", "findings.response", limit: 2, severity: "high", cursor:)["findings"].size).to eq(2) # the page size may change
      [ [ "/findings", { cursor: } ], [ "/findings", { severity: "low", cursor: } ], [ "/hosts/#{host.id}/findings", { severity: "high", cursor: } ],
        [ "/findings", { cursor: "not-one" } ], [ "/findings", { cursor: "" } ], [ "/findings", { cursor: "x" * 600 } ], [ "/findings", { cursor: Base64.urlsafe_encode64("[1]") } ],
        [ "/findings", { cursor: Base64.urlsafe_encode64({ v: 1, k: "page", i: -1 }.to_json) } ], [ "/findings", { cursor: "\u0000" } ], [ "/findings", { updated_since: "2026-12-27T00:00:00Z" } ],
        [ "/findings", { state: "closed" } ], [ "/findings", { known_exploited: "yes" } ], [ "/findings", { cve: "CVE-1" } ], [ "/findings", { package: "a\u0000b" } ],
        [ "/findings", { severity: [ "high" ] } ] ].each do |path, params|
        read(path, params)
        expect_refusal(:bad_request, "validation_failed")
      end
      read("/findings", { sevrity: "high" })
      expect_refusal(:unprocessable_content, "invalid_request")
      expect(json.dig("error", "message")).to include("sevrity")
    end

    # Re-check of #596, R2: a server over 2 GB lists its findings before the index is built.
    it "says it does not know of waiting changes, and reads no table for it, while the index for changes is missing" do
      findings!(host, "high")
      # true or false here depends on the suite's other processes, since the finding is this transaction's own, not committed:
      # finding_changes_spec.rb checks both on committed ones.
      expect(read!("/findings", "findings.response")["changes_waiting"]).not_to be_nil
      ActiveRecord::Base.connection.execute("DROP INDEX #{FindingChanges::INDEX}")
      sql = statements { expect(read!("/findings", "findings.response")["changes_waiting"]).to be_nil }.find { |text| text.include?("WITH span") }
      plan = ActiveRecord::Base.connection.select_values("EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) #{sql}")
      scans = plan.select { |line| line.match?(/(Scan|Scan using \S+) on (vulnerability_findings|finding_deletions)\b/) }
      expect(scans.size).to eq(3) # the page's, and the two for waiting changes
      expect(scans.reject { |line| line.include?("never executed") }.size).to eq(1)
      expect(read!("/hosts/#{host.id}/findings", "host-findings.response")["changes_waiting"]).not_to be_nil # by the host's own index
    end

    it "takes the same number of statements for 1 finding and for 60 on 12 hosts" do
      findings!(host, "high")
      one = statements { read!("/findings", "findings.response") }
      Array.new(11) { |i| debian_host(hostname: "vm-1#{i}.example.lan") }.each { |each| findings!(each, *%w[high] * 5) }
      many = statements { expect(read!("/findings", "findings.response")["hosts"].size).to eq(12) }
      expect(many.size).to eq(one.size)
      expect(one.size).to be <= 14
    end
  end

  describe "GET /hosts/:id/findings" do
    it "gives one host's findings, retired hosts included, and says when they are kept from an earlier evaluation" do
      findings!(other, "high")
      vulns_evaluated!(host)
      mine = findings!(host, "high", "low")
      host.retire!(actor: Audit::SYSTEM)
      answers = pages("/hosts/#{host.id}/findings", "host-findings.response", limit: 1)
      expect(answers.flat_map { |answer| ids(answer) }).to eq(mine.map(&:id))
      expect(answers.last["host"]).to include("id" => host.id, "enrollment_state" => "retired")

      at = 2.days.ago.change(usec: 0)
      HostVulnerabilityEvaluation.where(host:).update_all(state: "not_evaluated", reason: "unsupported_release", kept_from_at: at)
      answer = read!("/hosts/#{host.id}/findings", "host-findings.response")
      expect(answer["findings"].size).to eq(2)
      expect(answer["host"]).to include("evaluated" => false, "evaluated_at" => nil, "last_evaluated_at" => at.utc.iso8601, "caveats" => include({ "code" => "not_evaluated", "scope" => "host" }))
    end

    it "never reads a host that was not evaluated as one without findings" do
      host = create(:host, :active)
      expect(read!("/hosts/#{host.id}/findings", "host-findings.response")).to include("findings" => [], "host" => include("evaluated" => false))
    end
  end

  describe "who may read" do
    it "needs its scope, which no other implies, before any lookup, and answers 404 for an unknown host" do
      { "/findings" => "findings:read", "/hosts/#{host.id}/findings" => "findings:read", "/hosts/999999999/findings" => "findings:read", "/cves/CVE-2099-0001" => "findings:read",
        "/hosts/#{host.id}/packages" => "packages:read", "/hosts/999999999/packages" => "packages:read", "/hosts/#{host.id}/cis-results" => "compliance:read" }.each do |path, scope|
        others = ServiceCredentials.create!(name: "Console", scopes: ServiceCredential::SCOPES - [ scope ], expiry: "90d", actor: Audit::SYSTEM)
        read(path, as: others.plaintext)
        expect_refusal(:forbidden, "scope_required")
      end
      %w[findings packages cis-results].each { |name| read("/hosts/999999999/#{name}") && expect_refusal(:not_found, "not_found") }
    end

    it "is served on the agent hostname only, is not audited, and never shows the machine identifier or a credential" do
      findings!(host, "high")
      host.update_columns(reported_machine_id: "0123456789abcdef0123456789abcdef")
      expect { %w[/findings /cves/CVE-2099-0001].each { |path| read(path) } }.not_to change(AuditEntry, :count)
      [ "/findings", "/hosts/#{host.id}/findings", "/hosts/#{host.id}/packages" ].each do |path|
        read(path)
        expect(response.body).not_to include("0123456789abcdef", host.agent_credentials.first.key_id)
      end
      host! dashboard_host
      read("/findings")
      expect([ response.status, response.body ]).to eq([ 404, "" ])
    end
  end

  describe "GET /hosts?all=true" do
    it "pages the fleet by id, without retired hosts unless asked, and only when asked for by name" do
      ids = Array.new(3) { create(:host).id }
      retired = create(:host, :retired).id
      first = read!("/hosts", "hosts.response", all: "true", limit: 2)
      second = read!("/hosts", "hosts.response", all: "true", limit: 2, after: first["next_after"])
      expect((first["hosts"] + second["hosts"]).map { |row| row["id"] }).to eq(ids)
      expect(second["next_after"]).to be_nil
      expect(read!("/hosts", "hosts.response", all: "true", include_retired: "true")["hosts"].map { |row| row["id"] }).to eq([ *ids, retired ])
      [ {}, { all: "false" }, { all: "true", hostname: "vm-01.example.lan" }, { limit: 5, hostname: "vm-01.example.lan" } ].each do |params|
        read("/hosts", params)
        expect_refusal(:unprocessable_content, "invalid_request")
      end
      expect(statements { read("/hosts", { all: "true", limit: 1 }) }.size).to eq(statements { read("/hosts", { all: "true" }) }.size)
    end
  end
end
