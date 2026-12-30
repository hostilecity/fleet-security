require "rails_helper"

# Deadlines through the operator API (SLA-POLICY #551, ADR 0051, FR-6.8; docs/api/operator/README.md, "Deadlines").
RSpec.describe "Operator API deadlines", type: :request do
  include OperatorReads
  include ActiveSupport::Testing::TimeHelpers

  let(:host) { debian_host(name: "vm-01", hostname: "vm-01.example.lan", tags: %w[prod]) }
  let(:start) { Time.utc(2026, 11, 2, 9) }

  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    travel_to(start)
    import_kev(kev_file("CVE-2099-0009"))
    import_advisories(osv_record(id: "DSA-9001-1", severity: [ { "type" => "CVSS_V3", "score" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } ]),
                      osv_record(id: "DSA-9002-1", fixed: nil), full: true)
    TriageSignalChange.delete_all
    EvaluationRun.delete_all
    VulnerabilityMatcher.match!([ host.id ])
  end

  def policy(days = { critical: 15 }, tag_days = {})
    Deadlines.set_policy!(days:, tag_days:, actor: Audit::SYSTEM)
    Deadlines.work!
  end

  def deadlines(params = {}) = read!("/findings", "findings.response", params)["findings"].to_h { |finding| [ finding["advisory_id"], finding["deadline"] ] }

  it "says that there are none until a policy is set, and refuses to list overdue findings then" do
    expect(read!("/deadlines", "deadlines.response")).to eq("policy" => nil, "counts" => nil)
    expect(deadlines).to eq("DSA-9001-1" => nil, "DSA-9002-1" => nil)
    read("/findings", { overdue: "true" })
    expect_refusal(:unprocessable_content, "invalid_request")
  end

  it "gives each finding its deadline, the policy and the counts" do
    policy({ critical: 15 }, { "prod" => { "critical" => 10 } })
    expect(deadlines).to eq(
      "DSA-9001-1" => { "state" => "due", "reason" => nil, "due_at" => "2026-11-12T09:00:00Z", "counted_from" => "2026-11-02T09:00:00Z", "counted_from_exact" => true, "days" => 10, "term" => "critical", "tag" => "prod",
                        "overdue_since" => nil, "ended_at" => nil },
      "DSA-9002-1" => { "state" => "none", "reason" => "no_fix", "due_at" => nil, "counted_from" => nil, "counted_from_exact" => nil, "days" => nil, "term" => nil, "tag" => nil, "overdue_since" => nil, "ended_at" => nil })
    expect(read!("/deadlines", "deadlines.response")).to eq(
      "policy" => { "set_at" => "2026-11-02T09:00:00Z", "days" => { "known_exploited" => nil, "critical" => 15, "high" => nil, "medium" => nil, "low" => nil },
                    "tags" => [ { "tag" => "prod", "days" => { "known_exploited" => nil, "critical" => 10, "high" => nil, "medium" => nil, "low" => nil } } ] },
      "counts" => { "hosts" => 1, "hosts_unknown" => 0, "hosts_not_worked_out" => 0, "hosts_overdue" => 0, "overdue" => 0, "overdue_known_exploited" => 0, "due" => 1, "unknown" => 0, "unknown_because" => Deadlines::State::UNKNOWN.index_with(0), "data_stale" => false })
  end

  it "never says due on old or missing data, and says overdue on any" do
    policy
    travel_to(start + 4.days)
    expect(deadlines["DSA-9001-1"]).to include("state" => "unknown", "reason" => "package_report_old")
    HostPackageSet.update_all(received_at: Time.current) # rubocop:disable Rails/SkipsModelValidations
    AdvisoryImport.update_all(finished_at: 40.days.ago) # rubocop:disable Rails/SkipsModelValidations
    expect(deadlines["DSA-9001-1"]).to include("state" => "unknown", "reason" => "advisory_data_stale")
    HostVulnerabilityEvaluation.sole.update!(state: "not_evaluated", reason: "no_package_report")
    expect(deadlines["DSA-9001-1"]).to include("state" => "unknown", "reason" => "host_not_evaluated", "due_at" => "2026-11-17T09:00:00Z")
    travel_to(start + 16.days)
    expect(deadlines["DSA-9001-1"]).to include("state" => "overdue", "reason" => nil)
  end

  it "lists the overdue findings, and none by a policy the hosts are not worked out by yet" do
    policy({ critical: 5 })
    expect(deadlines(overdue: "true")).to eq({})
    travel_to(start + 6.days)
    expect(deadlines(overdue: "true")).to match("DSA-9001-1" => include("state" => "overdue"))
    expect(read!("/hosts/#{host.id}/findings", "host-findings.response", overdue: "true")["findings"].size).to eq(1)
    Deadlines.set_policy!(days: { critical: 90 }, actor: Audit::SYSTEM)
    expect(deadlines(overdue: "true")).to eq({})
    expect(deadlines["DSA-9001-1"]).to include("state" => "unknown", "reason" => "not_worked_out")
    expect(read!("/deadlines", "deadlines.response")["counts"]).to include("hosts_unknown" => 1, "overdue" => 0)
    HostPackageSet.update_all(received_at: Time.current) # rubocop:disable Rails/SkipsModelValidations
    AdvisoryImport.update_all(finished_at: Time.current) # rubocop:disable Rails/SkipsModelValidations
    Deadlines.work!
    expect(deadlines["DSA-9001-1"]).to include("state" => "due", "overdue_since" => "2026-11-07T09:00:00Z")
  end

  it "never lists a resolved finding as overdue, before its host is worked out either" do
    policy({ critical: 5 })
    travel_to(start + 6.days)
    report_packages(host, [ [ "bash", "5.2.37-2", "bash" ] ])
    VulnerabilityMatcher.match!([ host.id ])
    expect(FindingDeadline.open.count).to eq(1)
    expect(deadlines(overdue: "true")).to eq({})
    expect(deadlines(overdue: "true", state: "resolved")).to eq({})
  end

  it "says of each finding what the counts say of all" do
    policy({ known_exploited: 7, critical: 15 })
    findings!(host, *%w[critical critical high low], rule: "F1", fixed: "2.0")
    findings!(host, "high", rule: "N4")
    VulnerabilityFinding.where(advisory: Advisory.where(severity: "critical")).first.update_columns(fix_since: nil)
    old_list = -> { SignalImport.update_all(finished_at: 60.days.ago) } # rubocop:disable Rails/SkipsModelValidations
    old_report = -> { HostPackageSet.update_all(received_at: 9.days.ago) } # rubocop:disable Rails/SkipsModelValidations
    late = -> { travel_to(start + 15.days + 1.second) }
    [ -> { }, old_list, old_report, late ].each do |change|
      Deadlines.queue_fleet!
      Deadlines.work!
      change.call
      active = read!("/findings", "findings.response", state: "active", bucket: "fix")["findings"].map { |finding| finding["deadline"] }
      counts = read!("/deadlines", "deadlines.response")["counts"]
      expect(counts.slice("overdue", "due", "unknown")).to eq(%w[overdue due unknown].index_with { |name| active.count { |deadline| deadline["state"] == name } })
      expect(counts["unknown_because"].select { |_, count| count.positive? }).to eq(active.select { |deadline| deadline["state"] == "unknown" }.pluck("reason").tally)
    end
  end

  # Re-check of #665: CISA lists a flaw, no run has flagged its findings yet, and the host has a reason of its own.
  it "counts a listed finding under the reason it is shown with, whatever else holds for its host" do
    policy({ known_exploited: 7, critical: 15 })
    due, early, without, = findings!(host, "critical", "critical", "low", "critical", rule: "F1", fixed: "2.0")
    early.update_columns(fix_since: nil)
    [ due, early, without ].each { |finding| finding.advisory.update_columns(aliases: %w[CVE-2099-0009]) }
    Deadlines.work!
    TriageSignalChange.create!(kind: "kev", cve_id: "CVE-2099-0009")
    [ -> { }, -> { HostPackageSet.update_all(received_at: 9.days.ago) }, -> { SignalImport.update_all(finished_at: 60.days.ago) } ].each do |change| # rubocop:disable Rails/SkipsModelValidations
      change.call
      reasons = read!("/findings", "findings.response", state: "active", bucket: "fix")["findings"].filter_map { |finding| finding["deadline"]["reason"] }.tally
      counted = read!("/deadlines", "deadlines.response")["counts"]["unknown_because"].select { |_, count| count.positive? }
      expect(counted).to eq(reasons.except("no_days"))
    end
  end

  it "takes only overdue=true, cannot follow changes with it, and needs findings:read" do
    policy
    read("/findings", { overdue: "false" })
    expect_refusal(:bad_request, "validation_failed")
    expect(read!("/findings", "findings.response", overdue: "true")["updated_since"]).to be_nil
    read("/deadlines", { host: "1" })
    expect_refusal(:unprocessable_content, "invalid_request")
    other = ServiceCredentials.create!(name: "Console", scopes: %w[hosts:read], expiry: "90d", actor: Audit::SYSTEM)
    read("/deadlines", {}, as: other.plaintext)
    expect_refusal(:forbidden, "scope_required")
  end

  it "takes the same statements for one finding of a page as for many" do
    policy
    few = statements { read!("/findings", "findings.response") }.size
    findings!(host, *%w[critical] * 6, rule: "F1", fixed: "2.0")
    Deadlines.work!
    expect(statements { read!("/findings", "findings.response") }.size).to eq(few)
  end
end
