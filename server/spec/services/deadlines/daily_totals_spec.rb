require "rails_helper"

# The deadlines' counts and their history (SLA-POLICY #551, ADR 0051): what is not known is never counted as due later, a day is
# written once with the policy it is by, and one that comes later changes none before it.
RSpec.describe Deadlines::DailyTotals do
  include ActiveSupport::Testing::TimeHelpers

  let(:day) { Date.new(2026, 12, 1) }
  let(:now) { Time.utc(2026, 12, 2, 0, 15) }
  let(:hosts) { Array.new(2) { |i| debian_host(name: "Web #{i}", tags: []) } }

  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    travel_to(Time.utc(2026, 11, 20, 9))
    import_kev(kev_file("CVE-2026-11111"))
    import_advisories(osv_record(id: "DSA-9001-1", severity: [ { "type" => "CVSS_V3", "score" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } ]), full: true)
    TriageSignalChange.delete_all
    EvaluationRun.delete_all
    VulnerabilityMatcher.match!(hosts.map(&:id))
  end

  # At now: fresh reports and data, but for what an example leaves out.
  def refresh(reported: hosts)
    travel_to(now)
    [ SignalImport, AdvisoryImport ].each { |imports| imports.update_all(finished_at: now) } # rubocop:disable Rails/SkipsModelValidations
    HostPackageSet.where(host_id: reported.map(&:id)).update_all(received_at: now) # rubocop:disable Rails/SkipsModelValidations
    Deadlines.work!
  end

  def policy(days) = Deadlines.set_policy!(days:, actor: Audit::SYSTEM)
  def totals = Deadlines::Totals.load(DeadlinePolicy.current, now:).then { |result| { **result.to_h, unknown: result.unknown, because: result.because.select { |_, count| count.positive? } } }

  it "counts a deadline to come as unknown, not as due, where a report, the evaluation, the advisories or CISA's list is old or missing" do
    policy({ known_exploited: 7, critical: 60 })
    refresh
    expect(totals).to include(hosts: 2, hosts_unknown: 0, overdue: 0, due: 2, unknown: 0, stale: false)
    HostPackageSet.where(host_id: hosts.first.id).update_all(received_at: 4.days.ago) # rubocop:disable Rails/SkipsModelValidations
    expect(totals).to include(hosts_unknown: 1, due: 1, unknown: 1)
    DeadlineQueueEntry.create!(host_id: hosts.last.id, kind: DeadlineQueueEntry::CHANGED)
    expect(totals).to include(hosts_unknown: 2, due: 0, unknown: 2, because: { "not_worked_out" => 1, "package_report_old" => 1 })
    DeadlineQueueEntry.delete_all
    HostPackageSet.update_all(received_at: now) # rubocop:disable Rails/SkipsModelValidations
    HostVulnerabilityEvaluation.find_by!(host: hosts.first).update!(state: "not_evaluated", reason: "no_package_report", ecosystem: nil)
    expect(totals).to include(hosts_unknown: 1, due: 1, unknown: 1)
    SignalImport.update_all(finished_at: 60.days.ago) # rubocop:disable Rails/SkipsModelValidations
    expect(totals).to include(due: 0, unknown: 2, because: { "host_not_evaluated" => 1, "known_exploited_data_stale" => 1 }, stale: true) # each would be due sooner if it were listed
    AdvisoryImport.update_all(finished_at: 60.days.ago) # rubocop:disable Rails/SkipsModelValidations
    expect(totals).to include(hosts_unknown: 2, due: 0, unknown: 2, stale: true)
  end

  it "does not move the counts for a routine look at the whole fleet, nor for a triage run in progress" do
    policy({ known_exploited: 7, critical: 60 })
    refresh
    before = totals
    Deadlines.queue_fleet!
    EvaluationRun.create!(kind: "triage", scope: { "reason" => "daily" }, state: "running")
    expect(totals).to eq(before).and include(due: 2, unknown: 0, stale: false)
  end

  it "says how many fixes were there before their time was recorded, and that no host is by a new policy yet" do
    VulnerabilityFinding.where(host: hosts.first).update_all(fix_since: nil) # rubocop:disable Rails/SkipsModelValidations
    policy({ critical: 60 })
    refresh
    expect(totals).to include(due: 1, unknown: 1, because: { "start_not_known" => 1 }, hosts_unknown: 0)
    policy({ critical: 50 })
    expect(totals).to include(due: 0, unknown: 0, hosts_unknown: 2, hosts_not_worked_out: 2)
  end

  it "counts one whose day has passed as overdue before its host is counted again, and the host's others as before" do
    policy({ critical: 15 })
    refresh
    findings!(hosts.first, "critical", rule: "F1", fixed: "2.0")
    travel_to(now)
    Deadlines.work!
    HostPackageSet.update_all(package_set_id: nil) # rubocop:disable Rails/SkipsModelValidations
    HostVulnerabilityEvaluation.update_all(package_set_id: nil) # rubocop:disable Rails/SkipsModelValidations
    expect(totals).to include(overdue: 0, due: 3)
    [ SignalImport, AdvisoryImport ].each { |imports| imports.update_all(finished_at: Time.utc(2026, 12, 4)) } # rubocop:disable Rails/SkipsModelValidations
    HostPackageSet.update_all(received_at: Time.utc(2026, 12, 4)) # rubocop:disable Rails/SkipsModelValidations
    later = Deadlines::Totals.load(DeadlinePolicy.current, now: Time.utc(2026, 12, 5, 9, 0, 1))
    expect(later).to have_attributes(overdue: 2, due: 1)
  end

  it "counts an overdue one whatever the age of the data" do
    policy({ critical: 5 })
    refresh(reported: [])
    HostPackageSet.update_all(received_at: 12.days.ago) # rubocop:disable Rails/SkipsModelValidations
    expect(totals).to include(hosts_unknown: 2, hosts_overdue: 2, overdue: 2, due: 0, unknown: 0)
  end

  it "writes a day once, with its policy and how that day's deadlines ended, and a later policy changes nothing in it" do
    first = policy({ critical: 5 })
    Deadlines.work!
    travel_to(Time.utc(2026, 12, 1, 12))
    report_packages(hosts.first, [ [ "openssl", "3.6.0-1", "openssl" ] ])
    VulnerabilityMatcher.match!([ hosts.first.id ])
    refresh
    expect(described_class.build!(now:)).to be(true)
    row = DeadlineDailyTotal.find(day)
    expect(row).to have_attributes(policy_id: first.id, hosts: 2, hosts_unknown: 0, hosts_overdue: 1, overdue: 1, due: 0, met: 0, missed: 1, ended_unknown: 0, data_stale: false)
    expect(DeadlineQueueEntry.count).to eq(2) # the whole fleet is worked out again once a day
    policy({ critical: 90 })
    Deadlines.work!
    expect(described_class.build!(now: now + 1.hour)).to be(false)
    expect(row.reload.attributes).to eq(DeadlineDailyTotal.find(day).attributes).and include("overdue" => 1, "policy_id" => first.id)
  end

  it "waits for what changed in the day and is not worked out yet" do
    policy({ critical: 5 })
    Deadlines.work!
    DeadlineQueueEntry.create!(host_id: hosts.first.id, kind: DeadlineQueueEntry::CHANGED, queued_at: Time.utc(2026, 12, 1, 23, 59))
    expect(described_class.build!(now:)).to be(false)
    DeadlineQueueEntry.update_all(queued_at: now) # rubocop:disable Rails/SkipsModelValidations -- after midnight: another day's
    expect(described_class.build!(now:)).to be(true)
  end

  it "writes no day without a policy, before there was one, or while hosts are still by the one before" do
    expect(described_class.build!(now:)).to be(false)
    travel_to(now)
    policy({ critical: 5 })
    Deadlines.work!
    expect(described_class.build!(now:)).to be(false) # set after the day ended
    policy({ critical: 6 })
    expect(described_class.build!(now: now + 1.day)).to be(false)
    Deadlines.work!
    expect(described_class.build!(now: now + 1.day)).to be(true)
  end

  it "deletes a deadline a retention window after it ended, never one still open" do
    ended = FindingDeadline.create!(finding_id: 1, host_id: 1, advisory_id: 1, started_at: 300.days.ago, start_exact: true, known_exploited: false, term: "high", days: 30, due_at: 270.days.ago, policy_id: 1,
                                    ended_at: 100.days.ago, ended_why: "fixed", outcome: "missed")
    recent = FindingDeadline.create!(ended.attributes.except("id").merge(finding_id: 2, ended_at: 10.days.ago))
    open = FindingDeadline.create!(ended.attributes.except("id").merge(finding_id: 3, ended_at: nil, ended_why: nil, outcome: nil))
    Retention.prune!
    expect(FindingDeadline.order(:id).ids).to eq([ recent.id, open.id ])
  end
end
