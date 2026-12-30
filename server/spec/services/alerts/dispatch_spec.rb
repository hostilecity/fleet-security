require "rails_helper"

# Events become messages: grouped, matched to rules, once (FR-6.5, ADR 0042).
RSpec.describe Alerts::Dispatch do
  def raise_offline(hosts, at: Time.current)
    AlertEvent.transaction { Alerts.record!(Alerts::HOST_OFFLINE, hosts.map { |host| { host_id: host.id } }, now: at) }
  end

  it "waits for the window, then sends a rule one message for every host, with the first 20 and the counts" do
    alert_rule
    hosts = create_list(:host, 23)
    start = Time.current
    raise_offline(hosts.first(3), at: start)
    raise_offline(hosts.drop(3), at: start + 4.minutes)
    expect(described_class.due?(now: start + 4.minutes)).to be(false)
    expect(dispatched_alerts(now: start + 4.minutes)).to be_empty
    expect(described_class.due?(now: start + 5.minutes)).to be(true)
    message = dispatched_alerts(now: start + 5.minutes).sole
    expect(message).to include("kind" => "host.offline", "event_count" => 23, "host_count" => 23, "cleared_count" => 0, "subject_count" => 0)
    expect(message["hosts"].pluck("name")).to eq(hosts.first(20).map(&:name))
    expect(dispatched_alerts(now: start + 10.minutes)).to be_empty
  end

  it "matches kinds, any of the tags, and the minimum severity, and counts only what the rule takes" do
    destination = alert_destination
    prod, web, lab = [ %w[prod], %w[web extra], %w[lab] ].map { |tags| create(:host, tags:) }
    tagged = alert_rule(destination:, kinds: Alerts::CIS_FAILED, tags: %w[prod web])
    severe = alert_rule(destination:, kinds: Alerts::CIS_FAILED, min_severity: "critical")
    other = alert_rule(destination:, kinds: Alerts::HOST_OFFLINE)
    none = alert_rule(destination:, kinds: Alerts::CIS_FAILED, tags: %w[nowhere])
    AlertEvent.transaction do
      Alerts.record!(Alerts::CIS_FAILED, [ prod, web, lab ].map { |host| { host_id: host.id, subject: 1, severity: host == lab ? "critical" : "low" } })
    end
    messages = dispatched_alerts.index_by { |message| message["rule"]["id"] }
    expect(messages.keys).to contain_exactly(tagged.id, severe.id)
    expect(messages.keys).not_to include(other.id, none.id)
    expect(messages[tagged.id]).to include("host_count" => 2, "severity" => "low")
    expect(messages[severe.id]["hosts"].sole["name"]).to eq(lab.name)
  end

  it "says what was already over" do
    alert_rule
    hosts = create_list(:host, 2)
    raise_offline(hosts)
    Alerts.clear!(Alerts::HOST_OFFLINE, [ [ hosts.first.id, "" ] ])
    message = dispatched_alerts.sole
    expect(message).to include("event_count" => 2, "cleared_count" => 1)
    expect(message["hosts"].pluck("cleared")).to eq([ true, false ])
  end

  it "finishes a batch that a stopped run left, once" do
    alert_rule
    stub_const("Alerts::Dispatch::CLAIM", 2)
    raise_offline(create_list(:host, 5))
    now = 6.minutes.from_now
    allow(Alerts::Message).to receive(:content).and_raise(SignalException, "KILL")
    expect { described_class.run!(now:) }.to raise_error(SignalException)
    expect(AlertDelivery.count).to eq(0)
    expect(AlertEvent.waiting).to be_empty
    allow(Alerts::Message).to receive(:content).and_call_original
    expect(described_class.due?(now:)).to be(true)
    expect(dispatched_alerts(now:).sole["event_count"]).to eq(5)
    expect(AlertBatch.count).to eq(1)
  end

  it "keeps what a destination was waiting for when it was paused, and nothing from after (review of #595)" do
    rule = alert_rule
    other = alert_rule(destination: alert_destination(name: "Other"))
    before, after = create_list(:host, 2)
    raise_offline([ before ], at: 2.minutes.ago)
    Alerts::Setup.enable!(rule.alert_destination, false, actor: Audit::SYSTEM)
    raise_offline([ after ], at: 1.minute.from_now)
    messages = dispatched_alerts.index_by { |message| message["rule"]["id"] }
    expect(messages[rule.id]["hosts"].pluck("name")).to eq([ before.name ])
    expect(messages[other.id]["host_count"]).to eq(2)
    held = AlertDelivery.find_by!(alert_rule: rule)
    expect(AlertDelivery.due(1.hour.from_now)).not_to include(held)
    Alerts::Setup.enable!(rule.alert_destination.reload, true, actor: Audit::SYSTEM)
    expect(AlertDelivery.due(1.hour.from_now)).to include(held)
  end

  it "goes on past a batch it cannot make into messages, says so, and tries it again (review of #595)" do
    alert_rule
    AlertEvent.transaction { Alerts.record!(Alerts::JOB_FAILED, [ { subject: "KevRefreshJob" } ]) }
    AlertBatch.create!(kind: Alerts::JOB_FAILED, closed_at: 6.minutes.from_now)
    raise_offline([ create(:host) ])
    broken = true
    allow(Alerts::Message).to receive(:content).and_wrap_original { |original, kind, *batches, **options| broken && kind == Alerts::JOB_FAILED ? raise("boom") : original.call(kind, *batches, **options) }
    now = 7.minutes.from_now
    expect { described_class.run!(now:) }.to raise_error("boom")
    expect(AlertDelivery.pluck(:kind)).to eq([ Alerts::HOST_OFFLINE ])
    broken = false
    described_class.run!(now:)
    expect(AlertDelivery.order(:id).pluck(:kind)).to eq([ Alerts::HOST_OFFLINE, Alerts::JOB_FAILED ])
  end

  it "tells what was written before the clock was set back, without waiting for that time to come again" do
    alert_rule
    raise_offline([ create(:host) ])
    AlertEvent.update_all(occurred_at: 5.hours.from_now)
    expect(described_class.due?).to be(true)
    expect(described_class.run!).to eq(1)
  end

  it "tells what happened before a pause although the clock was set back between the two, and not what came after it" do
    rule = alert_rule
    raise_offline([ create(:host) ])
    AlertEvent.update_all(occurred_at: 5.hours.from_now)
    rule.alert_destination.update!(paused_at: 1.minute.ago)
    AlertEvent.create!(kind: Alerts::HOST_OFFLINE, host_id: create(:host).id, severity: 3, occurred_at: Time.current)
    described_class.run!
    expect(AlertDelivery.sole.message).to include("event_count" => 1)
    AlertEvent.create!(kind: Alerts::JOB_FAILED, subject: "KevRefreshJob", severity: 3, occurred_at: 5.hours.from_now)
    rule.alert_destination.update!(paused_at: 4.hours.from_now) # both before the clock was set back
    expect(described_class.run!).to eq(0)
  end

  it "stops at once when it lost its lock" do
    alert_rule
    raise_offline([ create(:host) ])
    allow(SessionLock).to receive(:hold) { |_key, &block| block.call(-> { raise SessionLock::Lost }) }
    expect { described_class.run!(now: 6.minutes.from_now) }.to raise_error(SessionLock::Lost)
  end

  it "keeps an event that commits late for the next message" do
    alert_rule
    first, late = create_list(:host, 2)
    raise_offline([ first ], at: 10.minutes.ago)
    dispatched_alerts(now: Time.current)
    raise_offline([ late ], at: 9.minutes.ago)
    expect(dispatched_alerts(now: Time.current).sole["hosts"].pluck("name")).to eq([ late.name ])
  end
end
