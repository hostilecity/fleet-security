require "rails_helper"

# The deadlines' jobs (SLA-POLICY #551, ADR 0051): the minute job only looks, and queues the work when there is some.
RSpec.describe DeadlineSweepJob do
  include ActiveJob::TestHelper
  include ActiveSupport::Testing::TimeHelpers

  let!(:host) { enrolled_host.first }

  it "queues nothing without a policy, then the work for a new one, and nothing once it is done" do
    findings!(host, "high", rule: "F1")
    expect { described_class.perform_now }.not_to have_enqueued_job(DeadlineJob)
    Deadlines.set_policy!(days: { high: 30 }, actor: Audit::SYSTEM)
    expect { described_class.perform_now }.to have_enqueued_job(DeadlineJob).once
    DeadlineJob.perform_now
    expect(HostDeadlines.find(host.id)).to have_attributes(due: 1, overdue: 0)
    expect { described_class.perform_now }.not_to have_enqueued_job(DeadlineJob)
  end

  it "works out a host that joined since, though it has nothing to fix, within the next minute" do
    Deadlines.set_policy!(days: { high: 30 }, actor: Audit::SYSTEM)
    DeadlineJob.perform_now
    joined = enrolled_host.first
    DeadlineQueueEntry.delete_all # whatever put it there: nothing did for one without a finding
    expect { described_class.perform_now }.to have_enqueued_job(DeadlineJob).once
    DeadlineJob.perform_now
    expect(HostDeadlines.exists?(host_id: joined.id)).to be(true)
    expect { described_class.perform_now }.not_to have_enqueued_job(DeadlineJob)
    Deadlines.turn_off!(actor: Audit::SYSTEM)
    DeadlineJob.perform_now
    expect { described_class.perform_now }.not_to have_enqueued_job(DeadlineJob)
  end

  it "leaves what does not fit in a slice for the next minute" do
    others = Array.new(2) { enrolled_host.first }
    stub_const("DeadlineJob::SLICE_SECONDS", -1)
    stub_const("Deadlines::BATCH", 1)
    Deadlines.set_policy!(days: { high: 30 }, actor: Audit::SYSTEM)
    expect(DeadlineJob.perform_now).to be(true)
    expect(HostDeadlines.count).to eq(1)
    expect { described_class.perform_now }.to have_enqueued_job(DeadlineJob)
    others.each { DeadlineJob.perform_now }
    expect([ HostDeadlines.count, Deadlines.due? ]).to eq([ 3, false ])
  end

  it "writes the day's totals from the hourly job" do
    travel_to(Time.utc(2026, 12, 1, 12)) { Deadlines.set_policy!(days: { high: 30 }, actor: Audit::SYSTEM) }
    DeadlineJob.perform_now
    expect(DeadlineDailyTotalsJob.perform_now(now: Time.utc(2026, 12, 2, 0, 15))).to be(true)
    expect(DeadlineDailyTotal.sole.day).to eq(Date.new(2026, 12, 1))
  end
end
