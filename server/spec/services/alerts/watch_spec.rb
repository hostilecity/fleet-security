require "rails_helper"

# Alert conditions that no transaction of the app's makes true (FR-6.5, ADR 0042).
RSpec.describe Alerts::Watch do
  def watch(now = Time.current) = described_class.run!(now:)

  describe "failed jobs" do
    before { alert_rule(kinds: Alerts::JOB_FAILED) }

    it "raises one event for a job class however often it fails, with the error's class and never its message" do
      failed_job(class_name: "KevRefreshJob", message: "token=t0psecret")
      failed_job(class_name: "KevRefreshJob")
      failed_job(class_name: "RetentionPruneJob")
      2.times { watch }
      expect(AlertEvent.order(:subject).pluck(:subject)).to eq(%w[KevRefreshJob RetentionPruneJob])
      expect(AlertEvent.find_by(subject: "KevRefreshJob").details).to match("failed_at" => String, "error_class" => "RuntimeError")
    end

    it "reads one error for each class, however many jobs failed (review of #595)" do
      3.times { |i| failed_job(class_name: "KevRefreshJob", at: i.minutes.ago, error_class: "Error#{i}") }
      failed_job(class_name: "RetentionPruneJob")
      read = 0
      subscriber = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, payload| read += payload[:row_count].to_i if payload[:sql].match?(/SELECT.*"error"/) }
      described_class.failed_jobs(Time.current)
      ActiveSupport::Notifications.unsubscribe(subscriber)
      expect(read).to eq(2)
      expect(described_class.failed_jobs(Time.current)["KevRefreshJob"]).to include(error_class: "Error0")
    end

    it "is over after an hour without a failure, and then raises the next one" do
      failed_job(class_name: "KevRefreshJob")
      watch
      later = 61.minutes.from_now
      watch(later)
      expect(AlertEvent.sole.cleared_at).to be_within(1.second).of(later)
      failed_job(class_name: "KevRefreshJob", at: later)
      watch(later)
      expect(AlertEvent.count).to eq(2)
    end
  end

  describe "stale data" do
    before { alert_rule(kinds: Alerts::DATA_STALE) }

    it "raises a source whose data went stale, and is over once it was refreshed" do
      import_kev(kev_file("CVE-2026-90001"))
      watch
      expect(AlertEvent.where(subject: "signal:kev")).to be_empty
      later = Signals.config.max_age.from_now + 1.hour
      watch(later)
      expect(AlertEvent.uncleared.pluck(:subject)).to include("signal:kev")
      travel_to(later) do
        import_kev(kev_file("CVE-2026-90001", "CVE-2026-90002"))
        watch
      end
      expect(AlertEvent.uncleared.pluck(:subject)).not_to include("signal:kev")
    end

    it "raises advisory data that was never imported only for a release the fleet has" do
      watch
      expect(AlertEvent.where("subject LIKE 'advisories:%'")).to be_empty
      host = debian_host
      VulnerabilityMatcher.match!([ host.id ])
      watch
      expect(AlertEvent.where("subject LIKE 'advisories:%'").pluck(:subject, :details)).to eq([ [ "advisories:Debian:13", { "updated_at" => nil } ] ])
    end
  end

  it "reads nothing but the rules and the events while no rule takes these kinds" do
    allow(Signals::Freshness).to receive(:statuses)
    failed_job
    watch
    expect(Signals::Freshness).not_to have_received(:statuses)
    expect(AlertEvent.count).to eq(0)
  end

  it "runs in its job" do
    alert_rule(kinds: Alerts::JOB_FAILED)
    failed_job
    AlertWatchJob.perform_now
    expect(AlertEvent.count).to eq(1)
  end

  it "ends what is about a retired host" do
    host, kept = create(:host, :retired), create(:host, :active)
    [ host, kept ].each { |h| AlertEvent.insert!({ kind: Alerts::HOST_OFFLINE, host_id: h.id, severity: 3, occurred_at: Time.current }) }
    watch
    expect(AlertEvent.uncleared.pluck(:host_id)).to eq([ kept.id ])
  end
end
