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

  it "keeps an event that commits late for the next message" do
    alert_rule
    first, late = create_list(:host, 2)
    raise_offline([ first ], at: 10.minutes.ago)
    dispatched_alerts(now: Time.current)
    raise_offline([ late ], at: 9.minutes.ago)
    expect(dispatched_alerts(now: Time.current).sole["hosts"].pluck("name")).to eq([ late.name ])
  end
end
