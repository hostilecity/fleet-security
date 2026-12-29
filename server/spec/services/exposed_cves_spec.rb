require "rails_helper"

# The CVEs with the most affected hosts (CVE-SEARCH #554), counted by a job for the CVE search page.
RSpec.describe ExposedCves do
  let(:hosts) { Array.new(3) { create(:host, :active) } }

  def advisory!(id, *aliases) = Advisory.create!(advisory_id: id, aliases:, source: "test", severity: "high", modified_at: Time.current)

  def finding!(host, advisory, rule: nil, package: "acme", **attributes)
    triage = rule ? { bucket: VulnerabilityTriage::BUCKETS.fetch(VulnerabilityTriage::RULES.fetch(rule)), bucket_rule: VulnerabilityTriage::RULE_IDS.fetch(rule), kev: false } : {}
    VulnerabilityFinding.create!(host:, advisory:, package:, architecture: "amd64", state: "open", first_seen_at: 1.day.ago, **triage, **attributes)
  end

  def kept = ExposedCve.ranked.map { |c| [ c.cve_id, c.known_exploited, c.hosts, c.fix_hosts, c.reboot_hosts, c.kernel_hosts, c.ignorable_hosts, c.part_hosts, c.pro_hosts ] }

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
    expect(kept).to eq([ [ "CVE-2099-0003", true, 1, 0, 0, 0, 0, 0, 0 ], [ "CVE-2099-0001", false, 4, 2, 1, 0, 1, 0, 0 ], [ "CVE-2099-0002", false, 2, 0, 2, 0, 0, 0, 0 ] ])
    expect(ExposedCve.find("CVE-2099-0001").work).to eq("fix" => 2, "reboot" => 1, "ignorable" => 1)
  end

  # Review of #620, S1 and S2.
  it "counts a host as fixed by the update only when that clears all of the CVE" do
    cve = advisory!("DEBIAN-CVE-2099-0001")
    fixes = { "fix and none" => [ { rule: "F1" }, { rule: "N3" } ], "fix and ignorable" => [ { rule: "F1" }, { rule: "I4" } ], "reboot and none" => [ { rule: "K1" }, { rule: "L4" } ],
              "Pro" => [ { rule: "N3", pro_fix: true } ], "Pro and none" => [ { rule: "N3", pro_fix: true }, { rule: "N3" } ], "fix and Pro" => [ { rule: "F1" }, { rule: "N3", pro_fix: true } ],
              "not sorted, with a fix" => [ { last_fixed_version: "2-1" } ], "not sorted, with none" => [ {} ], "kernel" => [ { rule: "K2" } ] }
    hosts = fixes.transform_values { |findings| create(:host, :active).tap { |host| findings.each_with_index { |finding, i| finding!(host, cve, package: "acme-#{i}", **finding) } } }
    described_class.build!
    expect(kept).to eq([ [ "CVE-2099-0001", false, 9, 2, 0, 1, 0, 4, 1 ] ])
    work = FleetCveHosts.new(FleetCve.new("CVE-2099-0001")).then { |list| list.send(:works, hosts.values.map(&:id)) }
    expect(hosts.transform_values { |host| work[host.id] }).to eq("fix and none" => "part", "fix and ignorable" => "fix", "reboot and none" => "part", "Pro" => "pro", "Pro and none" => "part",
                                                                  "fix and Pro" => "part", "not sorted, with a fix" => "fix", "not sorted, with none" => "none", "kernel" => "kernel")
  end

  it "counts the open findings of an advisory withdrawn since, as the CVE's page does" do
    finding!(hosts[0], advisory!("DEBIAN-CVE-2099-0001").tap { |advisory| advisory.update!(withdrawn_at: Time.current, withdrawn_reason: "withdrawn") })
    described_class.build!
    expect(kept.map(&:first)).to eq(%w[CVE-2099-0001])
  end

  # Review of #620, N4: a run that ends while a count is under way is counted after it, once however many ended.
  it "counts again for a run that ended while it was counting" do
    expect(ExposedCvesJob.concurrency_on_conflict.to_s).to eq("block")
    freeze_time
    waiting = Array.new(2) { ExposedCvesJob.new.tap { |job| job.enqueued_at = Time.current } }
    described_class.build!(now: 1.second.ago) # began before they were asked for
    travel 5.seconds
    expect { waiting.first.perform_now }.to change(described_class, :built_at).to(Time.current)
    travel 5.seconds
    expect { waiting.last.perform_now }.not_to change(described_class, :built_at)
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
