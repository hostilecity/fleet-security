require "rails_helper"

# Rules that send once a day (ALERT-CHANNELS #549, ADR 0050).
RSpec.describe Alerts::Digests do
  before { travel_to Time.utc(2026, 12, 28, 10) }

  def digest_rule(**) = alert_rule(digest_hour: 8, digest_time_zone: "Europe/Berlin", next_digest_at: Time.utc(2026, 12, 29, 7), **)
  def record(kind, *conditions) = AlertEvent.transaction { Alerts.record!(kind, conditions) }

  def run_at(time)
    travel_to(time)
    Alerts::Dispatch.run!
  end

  def sent = AlertDelivery.order(:id).map(&:message)

  it "collects through the day and sends one message at its hour, with what was over by then" do
    rule = digest_rule
    hosts = create_list(:host, 2, tags: %w[web])
    record(Alerts::HOST_OFFLINE, { host_id: hosts[0].id })
    expect(run_at(Time.utc(2026, 12, 28, 10, 6))).to eq(0)
    record(Alerts::HOST_OFFLINE, { host_id: hosts[1].id })
    record(Alerts::JOB_FAILED, { subject: "KevRefreshJob", details: { failed_at: Time.current.iso8601 } })
    run_at(Time.utc(2026, 12, 28, 10, 20))
    expect([ AlertDelivery.count, AlertDigestEntry.count ]).to eq([ 0, 3 ])
    AlertEvent.transaction { Alerts.clear!(Alerts::HOST_OFFLINE, [ [ hosts[0].id, "" ] ]) }
    travel_to Time.utc(2026, 12, 29, 6, 59)
    expect(Alerts::Dispatch.due?).to be(false)
    travel_to Time.utc(2026, 12, 29, 7)
    expect(Alerts::Dispatch.due?).to be(true)
    expect(Alerts::Dispatch.run!).to eq(1)
    message = sent.sole
    expect(message).to include("kind" => "digest", "severity" => "high", "event_count" => 3, "cleared_count" => 1, "host_count" => 2, "subject_count" => 1, "subjects" => [], "rule" => { "id" => rule.id, "name" => "Rule" })
    expect(message["hosts"].pluck("name", "cleared")).to eq([ [ hosts[0].name, true ], [ hosts[1].name, false ] ])
    expect(message["alerts"].pluck("kind", "event_count", "cleared_count")).to eq([ [ "host.offline", 2, 1 ], [ "job.failed", 1, 0 ] ])
    expect(AlertDelivery.sole).to have_attributes(kind: "digest", state: "pending", alert_rule: rule)
    expect([ AlertDigestEntry.count, rule.reload.next_digest_at ]).to eq([ 0, Time.utc(2026, 12, 30, 7) ])
    expect(Alerts::Dispatch.run!).to eq(0)
  end

  it "sends nothing on a day with nothing to say, and is not changed by it" do
    rule = digest_rule
    changed = rule.updated_at
    expect(run_at(Time.utc(2026, 12, 29, 7, 1))).to eq(0)
    expect([ AlertDelivery.count, rule.reload.next_digest_at, rule.updated_at ]).to eq([ 0, Time.utc(2026, 12, 30, 7), changed ])
  end

  it "takes only what the rule takes, and leaves a rule that sends at once alone" do
    tagged = digest_rule(tags: %w[db], kinds: %w[host.offline])
    at_once = alert_rule(destination: tagged.alert_destination)
    record(Alerts::HOST_OFFLINE, { host_id: create(:host, tags: %w[web]).id })
    run_at(Time.utc(2026, 12, 28, 10, 6))
    expect(AlertDelivery.pluck(:alert_rule_id)).to eq([ at_once.id ])
    expect(AlertDigestEntry.count).to eq(0)
  end

  it "sends once when the server was away at the hour" do
    digest_rule
    record(Alerts::HOST_OFFLINE, { host_id: create(:host).id })
    run_at(Time.utc(2026, 12, 28, 10, 6))
    expect(run_at(Time.utc(2026, 12, 31, 15))).to eq(1)
    expect(AlertRule.sole.next_digest_at).to eq(Time.utc(2027, 1, 1, 7))
  end

  it "sends what it collected when the rule is changed to send at once" do
    rule = digest_rule
    record(Alerts::HOST_OFFLINE, { host_id: create(:host).id })
    run_at(Time.utc(2026, 12, 28, 10, 6))
    Alerts::Setup.update_rule!(rule, name: "Rule", destination: rule.alert_destination, kinds: rule.kinds, actor: Audit::SYSTEM)
    expect(rule.reload).to have_attributes(digest_hour: nil, next_digest_at: nil)
    expect(Alerts::Dispatch.due?).to be(true)
    expect(Alerts::Dispatch.run!).to eq(1)
    expect([ sent.sole["kind"], AlertDigestEntry.count, Alerts::Dispatch.due? ]).to eq([ "digest", 0, false ])
  end

  it "drops what it collected when the rule is paused, and never sends old news when it is resumed" do
    rule = digest_rule
    record(Alerts::HOST_OFFLINE, { host_id: create(:host).id })
    run_at(Time.utc(2026, 12, 28, 10, 6))
    Alerts::Setup.enable!(rule, false, actor: Audit::SYSTEM)
    expect(AlertDigestEntry.count).to eq(0)
    expect(run_at(Time.utc(2027, 1, 5, 9))).to eq(0)
    Alerts::Setup.enable!(rule, true, actor: Audit::SYSTEM)
    expect(rule.reload.next_digest_at).to eq(Time.utc(2027, 1, 6, 7))
    expect(Alerts::Dispatch.run!).to eq(0)
  end

  it "holds a paused destination's digest, about what came before it was paused" do
    rule = digest_rule
    hosts = create_list(:host, 2)
    record(Alerts::HOST_OFFLINE, { host_id: hosts[0].id })
    travel 1.minute
    rule.alert_destination.update!(paused_at: Time.current)
    AlertEvent.create!(kind: Alerts::HOST_OFFLINE, host_id: hosts[1].id, severity: 3, occurred_at: 1.minute.from_now)
    run_at(Time.utc(2026, 12, 28, 10, 10))
    run_at(Time.utc(2026, 12, 29, 7))
    expect(sent.sole["hosts"].pluck("id")).to eq([ hosts[0].id ])
    expect(Alerts::Deliver.due?).to be(false)
  end

  # Review of #662: by the hour nobody knows any more that it was paused.
  it "leaves out what happened while its destination was paused, also when that is over by the hour" do
    rule = digest_rule
    hosts = create_list(:host, 3)
    record(Alerts::HOST_OFFLINE, { host_id: hosts[0].id })
    travel 1.minute
    rule.alert_destination.update!(paused_at: Time.current)
    travel 1.minute
    AlertEvent.create!(kind: Alerts::HOST_OFFLINE, host_id: hosts[1].id, severity: 3, occurred_at: Time.current)
    run_at(Time.utc(2026, 12, 28, 10, 6))
    Alerts::Setup.enable!(rule.alert_destination.reload, true, actor: Audit::SYSTEM)
    record(Alerts::HOST_OFFLINE, { host_id: hosts[2].id })
    run_at(Time.utc(2026, 12, 28, 10, 20))
    run_at(Time.utc(2026, 12, 29, 7))
    expect(sent.sole).to include("event_count" => 2, "host_count" => 2)
    expect(sent.sole["hosts"].pluck("id")).to eq([ hosts[0].id, hosts[2].id ])
    expect(sent.sole["alerts"].sole["hosts"].pluck("id")).to eq([ hosts[0].id, hosts[2].id ])
  end

  it "holds its rule while it is made, so that nobody changes or pauses it in between" do
    rule = digest_rule
    seen = []
    ActiveSupport::Notifications.subscribed(->(*, payload) { seen << payload[:sql] }, "sql.active_record") { described_class.make!(rule, now: Time.utc(2026, 12, 29, 7)) }
    first = seen.find { |sql| sql.include?('FROM "alert_rules"') }
    expect(first).to end_with("FOR UPDATE")
  end

  it "makes one digest, or none, when a run stops halfway" do
    digest_rule
    record(Alerts::HOST_OFFLINE, { host_id: create(:host).id })
    run_at(Time.utc(2026, 12, 28, 10, 6))
    allow(AlertDelivery).to receive(:create!).and_raise("boom")
    expect { run_at(Time.utc(2026, 12, 29, 7)) }.to raise_error("boom")
    expect([ AlertDelivery.count, AlertDigestEntry.count ]).to eq([ 0, 1 ])
    allow(AlertDelivery).to receive(:create!).and_call_original
    expect(Alerts::Dispatch.run!).to eq(1)
  end

  it "is not made by a run that lost its lock" do
    digest_rule
    record(Alerts::HOST_OFFLINE, { host_id: create(:host).id })
    run_at(Time.utc(2026, 12, 28, 10, 6))
    allow(SessionLock).to receive(:hold) { |_key, &block| block.call(-> { raise SessionLock::Lost }) }
    expect { run_at(Time.utc(2026, 12, 29, 7)) }.to raise_error(SessionLock::Lost)
    expect([ AlertDelivery.count, AlertDigestEntry.count ]).to eq([ 0, 1 ])
  end

  # Third review of #662.
  it "is not silent until a time that was set while the clock was ahead" do
    rule = digest_rule(next_digest_at: Time.utc(2027, 1, 28, 7))
    record(Alerts::HOST_OFFLINE, { host_id: create(:host).id })
    expect(run_at(Time.utc(2026, 12, 28, 10, 6))).to eq(1)
    expect(rule.reload.next_digest_at).to eq(Time.utc(2026, 12, 29, 7))
    expect(Alerts::Dispatch.due?).to be(false)
  end

  it "takes no time that its own hour gives for one of these, in any zone and at any change of the clocks" do
    zones = %w[UTC Europe/Berlin America/New_York Australia/Lord_Howe Pacific/Chatham]
    days = [ Time.utc(2026, 3, 8), Time.utc(2026, 3, 29), Time.utc(2026, 4, 5), Time.utc(2026, 10, 4), Time.utc(2026, 10, 25), Time.utc(2026, 11, 1) ]
    waits = zones.product(days, (0..23).to_a, (-24..24).step(6).to_a).map do |zone, day, hour, shift|
      AlertRule.new(digest_hour: hour, digest_time_zone: zone).digest_after(day + shift.hours) - (day + shift.hours)
    end
    expect(waits.max).to be_between(24.hours, described_class::FURTHEST - 30.minutes)
  end

  it "goes with its rule, and keeps its batches from the cleanup" do
    rule = digest_rule
    record(Alerts::HOST_OFFLINE, { host_id: create(:host).id })
    run_at(Time.utc(2026, 12, 28, 10, 6))
    AlertEvent.delete_all
    expect(AlertBatch.where(AlertBatch::UNUSED)).to be_empty
    Alerts::Setup.delete_rule!(rule, actor: Audit::SYSTEM)
    expect(AlertDigestEntry.count).to eq(0)
    expect(AlertBatch.where(AlertBatch::UNUSED).count).to eq(1)
  end

  describe "its hour" do
    def after(time, hour, zone) = AlertRule.new(digest_hour: hour, digest_time_zone: zone).digest_after(time)

    it "is the wall clock's, through both changes of the clocks" do
      expect(after(Time.utc(2026, 3, 28, 12), 8, "Europe/Berlin")).to eq(Time.utc(2026, 3, 29, 6)) # summer time from that night on
      expect(after(Time.utc(2026, 3, 28, 12), 2, "Europe/Berlin")).to eq(Time.utc(2026, 3, 29, 1)) # 02:00 is skipped: 03:00
      first = after(Time.utc(2026, 10, 24, 12), 2, "Europe/Berlin")
      expect(first).to eq(Time.utc(2026, 10, 25, 0)) # 02:00 comes twice: the first
      expect(after(first, 2, "Europe/Berlin")).to eq(Time.utc(2026, 10, 26, 1))
    end

    it "is right far from UTC, and after the exact hour the next day's" do
      expect(after(Time.utc(2026, 12, 28, 10, 30), 0, "Pacific/Kiritimati")).to eq(Time.utc(2026, 12, 29, 10))
      expect(after(Time.utc(2026, 12, 28, 11), 23, "Pacific/Pago_Pago")).to eq(Time.utc(2026, 12, 29, 10))
      expect(after(Time.utc(2026, 12, 28, 7), 7, "UTC")).to eq(Time.utc(2026, 12, 29, 7))
      expect(AlertRule.new.digest_after(Time.current)).to be_nil
    end
  end
end
