require "rails_helper"

RSpec.describe AlertSweepJob do
  include ActiveJob::TestHelper

  it "queues only the alert jobs that have something to do" do
    described_class.perform_now
    expect(enqueued_jobs).to be_empty

    alert_rule
    AlertEvent.insert!({ kind: Alerts::ROLLOUT_HALTED, subject: "1", severity: 3, occurred_at: 6.minutes.ago })
    described_class.perform_now
    expect(enqueued_jobs.pluck("job_class")).to eq(%w[AlertDispatchJob])

    resolve_alert_hosts_to("203.0.113.9")
    stub_request(:post, AlertDestination.sole.url)
    perform_enqueued_jobs # the dispatch queues the delivery
    perform_enqueued_jobs
    expect(AlertDelivery.sole.state).to eq("delivered")
    described_class.perform_now
    expect(enqueued_jobs).to be_empty
  end
end
