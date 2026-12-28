require "rails_helper"

# The CVEs with the most affected hosts (CVE-SEARCH #554), counted by a job for the CVE search page.
RSpec.describe ExposedCves do
  let(:hosts) { Array.new(3) { create(:host, :active) } }

  def advisory!(id, *aliases) = Advisory.create!(advisory_id: id, aliases:, source: "test", severity: "high", modified_at: Time.current)

  def finding!(host, advisory, rule: nil, package: "acme", **attributes)
    triage = rule ? { bucket: VulnerabilityTriage::BUCKETS.fetch(VulnerabilityTriage::RULES.fetch(rule)), bucket_rule: VulnerabilityTriage::RULE_IDS.fetch(rule), kev: false } : {}
    VulnerabilityFinding.create!(host:, advisory:, package:, architecture: "amd64", state: "open", first_seen_at: 1.day.ago, **triage, **attributes)
  end

  def kept = ExposedCve.ranked.map { |c| [ c.cve_id, c.known_exploited, c.hosts, c.fix_hosts, c.reboot_hosts, c.kernel_hosts, c.ignorable_hosts ] }

  it "counts each active host once for a CVE, known exploited first, with what is left to do" do
    own, dsa = advisory!("DEBIAN-CVE-2099-0001"), advisory!("DSA-9001-1", "CVE-2099-0001", "CVE-2099-0002")
    kev = advisory!("UBUNTU-CVE-2099-0003")
    KevEntry.create!(cve_id: "CVE-2099-0003", date_added: "2026-12-21")
    [ hosts[0], hosts[1] ].each { |host| finding!(host, own, rule: "F1"); finding!(host, own, package: "acme-doc", rule: "F1"); finding!(host, dsa, rule: "K1") }
    finding!(hosts[2], own, rule: "K1")
    finding!(create(:host, :active), own, rule: "I1", last_fixed_version: "6.12.99-1") # a kernel not running has a fix and nothing to do
    finding!(hosts[0], kev, rule: "N1")
    finding!(create(:host, :retired), own, rule: "F1")
    finding!(hosts[1], advisory!("DEBIAN-CVE-2099-0004"), state: "resolved", resolution: "fixed", resolved_at: 1.hour.ago)
    finding!(hosts[1], advisory!("DEBIAN-TEMP-1"))
    expect(described_class.build!).to eq(3)
    expect(kept).to eq([ [ "CVE-2099-0003", true, 1, 0, 0, 0, 0 ], [ "CVE-2099-0001", false, 4, 2, 1, 0, 1 ], [ "CVE-2099-0002", false, 2, 0, 2, 0, 0 ] ])
  end

  it "keeps those with the most hosts, and refreshes open pages only when something changed" do
    stub_const("ExposedCves::KEPT", 1)
    finding!(hosts[0], advisory!("DEBIAN-CVE-2099-0001"))
    hosts.first(2).each { |host| finding!(host, Advisory.find_by(advisory_id: "DEBIAN-CVE-2099-0002") || advisory!("DEBIAN-CVE-2099-0002")) }
    expect(FleetBroadcast).to receive(:refresh).once
    2.times { described_class.build! }
    expect(kept.map(&:first)).to eq(%w[CVE-2099-0002])
  end

  it "is counted hourly, and after a run over the findings" do
    expect(described_class.due?).to be(true)
    freeze_time
    ExposedCvesJob.perform_now(due: true)
    expect(described_class.built_at).to eq(Time.current)
    travel 30.minutes
    expect { ExposedCvesJob.perform_now(due: true) }.not_to change(described_class, :built_at)
    travel 30.minutes
    expect { ExposedCvesJob.perform_now(due: true) }.to change(described_class, :built_at)
    expect { EvaluationRun.create!(kind: "advisories", scope: {}, state: "running").finish! }.to have_enqueued_job(ExposedCvesJob).with(no_args)
    expect { EvaluationRun.create!(kind: "cis_rules", scope: {}, state: "running").finish! }.not_to have_enqueued_job(ExposedCvesJob)
  end
end
