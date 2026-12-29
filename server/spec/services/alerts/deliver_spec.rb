require "rails_helper"

# Sending: at least once, with retries, one destination never holding up another (FR-6.5, ADR 0042).
RSpec.describe Alerts::Deliver do
  let(:destination) { alert_destination }

  def delivery(to: destination, **attributes)
    AlertDelivery.create!(uid: SecureRandom.uuid, kind: Alerts::HOST_OFFLINE, alert_destination: to, body: "{}", state: "pending", next_attempt_at: Time.current, created_at: Time.current, **attributes)
  end

  def result(code: 200, error: nil, unreachable: false) = Alerts::Webhook::Result.new(code:, error:, unreachable:)

  def answer(...) = allow(Alerts::Webhook).to receive(:post).and_return(result(...))

  it "sends what is due and records it" do
    answer
    due = delivery
    later = delivery(next_attempt_at: 1.minute.from_now)
    expect(described_class.run!).to eq(1)
    expect(Alerts::Webhook).to have_received(:post).with(url: destination.url, secret: "fleet_whs_test", uid: due.uid, kind: "host.offline", body: "{}").once
    expect(due.reload).to have_attributes(state: "delivered", attempts: 1, response_code: 200, error: nil, next_attempt_at: nil)
    expect(due.delivered_at).to be_present
    expect(later.reload.state).to eq("pending")
    expect(described_class.due?).to be(false)
  end

  it "tries 8 times over about a day, under one id, then fails it" do
    answer(code: 500, error: "HTTP 500")
    row = delivery
    start = Time.current
    waits = []
    until row.state == "failed"
      travel_to(row.next_attempt_at, with_usec: true)
      described_class.run!
      waits << (row.reload.next_attempt_at && row.next_attempt_at - Time.current)
    end
    expect(row).to have_attributes(attempts: 8, response_code: 500, error: "HTTP 500", next_attempt_at: nil)
    expect(waits.compact.map(&:round)).to eq([ 60, 300, 900, 3_600, 10_800, 25_200, 46_800 ])
    expect(Time.current - start).to be_within(1.hour).of(24.hours)
    expect(Alerts::Webhook).to have_received(:post).with(hash_including(uid: row.uid)).exactly(8).times
  end

  it "sends again, with the same id, when the server stopped between sending and recording" do
    row = delivery
    allow(Alerts::Webhook).to receive(:post).and_raise(SignalException, "KILL")
    expect { described_class.run! }.to raise_error(SignalException)
    expect(row.reload).to have_attributes(state: "sending", attempts: 1)
    answer
    expect(described_class.run!).to eq(0) # it may still be on its way
    travel_to(3.minutes.from_now) { expect(described_class.run!).to eq(1) }
    expect(row.reload).to have_attributes(state: "delivered", attempts: 2)
  end

  it "fails one whose last try was lost, and one too old to be news, without sending" do
    answer
    lost = delivery(state: "sending", attempts: 8)
    old = delivery(created_at: 3.days.ago)
    expect(described_class.run!).to eq(0)
    expect(lost.reload).to have_attributes(state: "failed", error: "the server stopped during the last try")
    expect(old.reload).to have_attributes(state: "failed", error: "not delivered within 2 days")
  end

  it "leaves a destination that does not answer alone for the rest of the run, and serves the others" do
    dead, alive = destination, alert_destination(name: "Alive", url: "https://alive.example.com/")
    allow(Alerts::Webhook).to receive(:post) { |url:, **| url.include?("alive") ? result : result(code: nil, error: "no answer", unreachable: true) }
    3.times { delivery(to: dead) }
    2.times { delivery(to: alive) }
    expect(described_class.run!).to eq(3)
    expect(AlertDelivery.where(alert_destination: alive).pluck(:state).uniq).to eq([ "delivered" ])
    expect(AlertDelivery.where(alert_destination: dead).pluck(:attempts)).to contain_exactly(1, 0, 0)
  end

  it "goes on after a plain refusal, and holds a paused destination's deliveries" do
    answer(code: 400, error: "HTTP 400")
    2.times { delivery }
    expect(described_class.run!).to eq(2)
    destination.update!(paused_at: Time.current)
    travel_to(2.minutes.from_now) { expect(described_class.run!).to eq(0) }
  end

  it "records a fault of its own as a failed try, and goes on" do
    broken, whole = destination, alert_destination(name: "Whole")
    AlertDestination.where(id: broken.id).update_all("url = 'not encrypted'")
    answer
    first, second = delivery(to: broken), delivery(to: whole)
    described_class.run!
    expect(first.reload).to have_attributes(state: "pending", attempts: 1, error: /FLEET_ENCRYPTION_KEY/)
    expect(second.reload.state).to eq("delivered")
  end

  it "records an error of its own by its class, and reports it" do
    allow(Alerts::Webhook).to receive(:post).and_raise(ArgumentError, "t0psecret")
    allow(Rails.error).to receive(:report)
    row = delivery
    described_class.run!
    expect(row.reload).to have_attributes(state: "pending", error: "an error on this server (ArgumentError)")
    expect(Rails.error).to have_received(:report).with(ArgumentError, hash_including(source: "alerts"))
  end

  it "sends a test itself, never through a job as well (review of #595)" do
    seen = []
    allow(Alerts::Webhook).to receive(:post) { seen << described_class.due? && result }
    allow(AlertDelivery).to receive(:create!).and_wrap_original { |original, **values| original.call(**values).tap { seen << described_class.due? } }
    expect(described_class.test!(destination)).to have_attributes(state: "delivered", attempts: 1)
    expect(seen).to eq([ false, false ])
  end

  # ALERT-CHANNELS #549, ADR 0050.
  describe "to a chat or a mailbox" do
    let(:slack) { AlertDestination.create!(name: "Chat", channel: "slack", url: "https://chat.example.com/services/t0psecret", address: "chat.example.com:443") }
    let(:body) { Rails.root.join("../docs/api/alerts/examples/host.offline.json").read }

    before do
      resolve_alert_hosts_to("203.0.113.9")
      allow(described_class).to receive(:sleep) { |seconds| travel(seconds, with_usec: true) }
      freeze_time
    end

    it "sends each channel its own message, unsigned, and an email to its address" do
      teams = AlertDestination.create!(name: "Teams", channel: "teams", url: "https://teams.example.com/w?sig=t0psecret", address: "teams.example.com:443")
      email = AlertDestination.create!(name: "Ops", channel: "email", address: "ops@example.com")
      sent = { slack => Alerts::Slack, teams => Alerts::Teams }.map do |to, format|
        stub_request(:post, to.url).with(body: format.body(JSON.parse(body))) { |request| request.headers.keys.none? { |name| name.start_with?("X-Fleet") } }.to_return(status: 200, body: "ok")
      end
      allow(Alerts::Email).to receive(:post).and_return(result(code: 250))
      [ slack, teams ].each { |to| delivery(to:, body:) }
      mail = delivery(to: email, body:)
      expect(described_class.run!).to eq(3)
      expect(sent).to all(have_been_requested.once)
      expect(Alerts::Email).to have_received(:post).with(to: "ops@example.com", uid: mail.uid, message: JSON.parse(body), at: mail.created_at)
      expect(AlertDelivery.pluck(:state).uniq).to eq([ "delivered" ])
    end

    it "sends a chat one message a second, and a webhook as fast as it takes them" do
      times = Hash.new { |all, key| all[key] = [] }
      allow(Alerts::Webhook).to receive(:post) { |url:, **| times[url] << Time.current && result }
      3.times { [ slack, destination ].each { |to| delivery(to:, body:) } }
      described_class.run!
      expect(times[slack.url].each_cons(2).map { |first, second| second - first }).to all(be >= 1)
      expect(times[destination.url].size).to eq(3)
      expect(described_class).to have_received(:sleep).twice # only for the chat
    end

    it "leaves one that asks to wait alone for as long as it asks, at most an hour, and not the others" do
      waits = { "https://chat.example.com/services/t0psecret" => "600" }
      stub_request(:post, slack.url).to_return { { status: 429, headers: { "Retry-After" => waits.values.first } } }
      first, second = delivery(to: slack, body:), delivery(to: slack, body:)
      described_class.run!
      expect(first.reload).to have_attributes(state: "pending", error: "HTTP 429", next_attempt_at: 10.minutes.from_now)
      travel 9.minutes
      expect([ described_class.due?, described_class.run!, second.reload.attempts ]).to eq([ false, 0, 0 ])
      other = delivery
      allow(Alerts::Webhook).to receive(:post).and_call_original
      stub_request(:post, destination.url).to_return(status: 200)
      described_class.run!
      expect(other.reload.state).to eq("delivered")
      travel 1.minute
      waits.transform_values! { "999999" }
      described_class.run!
      expect(slack.reload.rests_until).to eq(1.hour.from_now)
      travel 1.hour
      stub_request(:post, slack.url).to_return(status: 200)
      described_class.run!
      expect(slack.reload.rests_until).to be_nil
    end

    it "sends when an operator asks for it, though the destination asked to wait" do
      slack.update!(rests_until: 30.minutes.from_now)
      row = delivery(to: slack, body:, next_attempt_at: 30.minutes.from_now, attempts: 1)
      stub_request(:post, slack.url).to_return(status: 200)
      Alerts::Setup.resend!(row, actor: Audit::SYSTEM)
      expect(described_class.run!).to eq(1)
    end

    it "does not try again what a mail server refused for good" do
      email = AlertDestination.create!(name: "Ops", channel: "email", address: "ops@example.com")
      allow(Alerts::Email).to receive(:post).and_return(Alerts::Webhook::Result.new(code: 550, error: "the mail server refused the message (550)", unreachable: false, final: true))
      row = delivery(to: email, body:)
      described_class.run!
      expect(row.reload).to have_attributes(state: "failed", attempts: 1, response_code: 550, next_attempt_at: nil)
    end
  end

  it "keeps the URL and the secret out of the log, the database, and inspect" do
    stub_request(:post, destination.url).to_return(status: 500)
    resolve_alert_hosts_to("203.0.113.9")
    delivery
    log = captured_log { described_class.run! }
    expect(log).to include("HTTP 500")
    expect(log).not_to match(/t0psecret|fleet_whs_test/)
    stored = AlertDestination.connection.select_one("SELECT * FROM alert_destinations").to_s
    expect([ stored, AlertDestination.sole.inspect ].join).not_to match(/t0psecret|fleet_whs_test/)
  end
end
