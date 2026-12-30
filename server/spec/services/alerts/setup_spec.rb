require "rails_helper"

# Making and changing destinations and rules, each audited (FR-6.5, ADR 0042).
RSpec.describe Alerts::Setup do
  let(:operator) { create(:operator) }
  let(:url) { "https://hooks.example.com/fleet?token=t0psecret" }

  def audits = AuditEntry.where("action LIKE 'alert_%'").order(:id).to_a

  def create_destination(**) = described_class.create_destination!(name: "Chat relay", url:, actor: operator, **)
  def create_rule(**) = described_class.create_rule!(name: "Rule", destination: AlertDestination.first || create_destination.record, kinds: %w[all], actor: operator, **)

  before { resolve_alert_hosts_to("10.0.0.5") }

  it "stores the URL and secret encrypted, returns the secret once, and audits only the address" do
    issued = create_destination
    expect(issued.secret).to match(/\Afleet_whs_[A-Za-z0-9_-]{43}\z/)
    expect(issued.record).to have_attributes(url:, secret: issued.secret, address: "hooks.example.com:443")
    expect(issued.inspect).not_to include(issued.secret)
    entry = audits.sole
    expect(entry).to have_attributes(action: "alert_destination.created", actor_id: operator.id, changeset: { "name" => "Chat relay", "address" => "hooks.example.com:443" })
  end

  it "refuses an address alerts are never sent to, a name with none, and a URL it cannot use, with nothing written" do
    resolve_alert_hosts_to("169.254.169.254")
    expect { create_destination }.to raise_error(described_class::Invalid, /link-local/)
    resolve_alert_hosts_to
    expect { create_destination }.to raise_error(described_class::Invalid, /has no address/)
    expect { create_destination(url: "http://hooks.example.com/") }.to raise_error(described_class::Invalid, /https/)
    resolve_alert_hosts_to("10.0.0.5")
    expect { create_destination(name: " ") }.to raise_error(described_class::Invalid, /Name can't be blank/)
    expect([ AlertDestination.count, audits.size ]).to eq([ 0, 0 ])
  end

  it "refuses a rule that could never send what it names" do
    expect { create_rule(kinds: %w[host.offline nope]) }.to raise_error(described_class::Invalid, /unknown event kinds: nope/)
    expect { create_rule(kinds: []) }.to raise_error(described_class::Invalid)
    expect { create_rule(tags: %w[prod]) }.to raise_error(described_class::Invalid, /not about a host/)
    expect { create_rule(min_severity: "critical") }.to raise_error(described_class::Invalid, /never as severe as critical/)
    expect { create_rule(min_severity: "worst") }.to raise_error(described_class::Invalid, /one of low, medium, high, critical/)
    expect { create_rule(kinds: %w[host.offline], tags: Array.new(21) { |i| "t#{i}" }) }.to raise_error(described_class::Invalid, /at most 20 tags/)
    expect { create_rule(kinds: %w[host.offline], tags: [ "not/a tag" ]) }.to raise_error(described_class::Invalid, /not a tag/)
    expect(AlertRule.count).to eq(0)
    rule = create_rule(kinds: %w[cis.failed], tags: [ "Prod", "prod " ], min_severity: "critical")
    expect(rule).to have_attributes(kinds: %w[cis.failed], tags: %w[prod], min_severity: 4)
    expect(audits.last.changeset).to include("kinds" => %w[cis.failed], "tags" => %w[prod], "minimum_severity" => "critical", "destination" => "Chat relay")
  end

  it "pauses, resumes, replaces the secret, and deletes, auditing each change once" do
    destination = create_destination.record
    rule = create_rule
    old = destination.secret
    expect(described_class.replace_secret!(destination, actor: operator).secret).not_to eq(old)
    expect(described_class.enable!(rule, false, actor: operator)).to be(true)
    expect(described_class.enable!(rule, false, actor: operator)).to be(false)
    described_class.enable!(rule, true, actor: operator)
    described_class.enable!(destination, false, actor: operator)
    expect { described_class.delete_destination!(destination, actor: operator) }.to raise_error(described_class::Invalid, /used by Rule/)
    kept = AlertDelivery.create!(uid: SecureRandom.uuid, kind: "host.offline", alert_destination: destination, alert_rule: rule, body: "{}", state: "failed", created_at: Time.current)
    described_class.delete_rule!(rule, actor: operator)
    expect(kept.reload.alert_rule_id).to be_nil
    described_class.delete_destination!(destination, actor: operator)
    expect(AlertDelivery.count).to eq(0)
    expect(audits.map(&:action)).to eq(%w[alert_destination.created alert_rule.created alert_destination.secret_replaced alert_rule.paused alert_rule.resumed
                                          alert_destination.paused alert_rule.deleted alert_destination.deleted])
  end

  # ALERT-CHANNELS #549, ADR 0050.
  describe "a chat or a mailbox" do
    let(:smtp) { Alerts::Email::Settings.new(host: "mail.example.com", port: 587, tls: "starttls", username: nil, password: nil, from: "fleet@example.com") }

    before { allow(Alerts).to receive(:config).and_return(ActiveSupport::OrderedOptions[smtp:]) }

    it "keeps a chat's URL as a webhook's is kept, and has no secret" do
      %w[slack teams].each do |channel|
        issued = create_destination(channel:)
        expect(issued).to have_attributes(secret: nil, record: have_attributes(channel:, url:, secret: nil, address: "hooks.example.com:443"))
        stored = AlertDestination.connection.select_one("SELECT * FROM alert_destinations WHERE id = #{issued.record.id}").to_s
        expect([ stored, issued.record.inspect, audits.last.changeset.to_s ].join).not_to include("t0psecret")
        expect(audits.last.changeset).to eq("name" => "Chat relay", "channel" => channel, "address" => "hooks.example.com:443")
      end
      resolve_alert_hosts_to("127.0.0.1")
      expect { create_destination(channel: "slack") }.to raise_error(described_class::Invalid, /loopback/)
      expect { described_class.replace_secret!(AlertDestination.first, actor: operator) }.to raise_error(described_class::Invalid, /no signing secret/)
    end

    it "takes one email address, shown and audited, and looks nothing up" do
      record = create_destination(channel: "email", url: " ops@example.com ").record
      expect(record).to have_attributes(channel: "email", url: nil, secret: nil, address: "ops@example.com")
      expect(Alerts::AddressGuard).not_to have_received(:lookup)
      expect(described_class.update_destination!(record, name: "Chat relay", url: "ops@example.com", actor: operator)).to be(false)
      described_class.update_destination!(record, name: "Chat relay", url: "oncall@example.com", actor: operator)
      expect(audits.last.changeset).to eq("name" => "Chat relay", "address" => %w[ops@example.com oncall@example.com])
      [ "ops@example.com, x@example.com", "https://hooks.example.com/", "ops@example.com\nBcc: x@example.com" ].each do |text|
        expect { create_destination(channel: "email", url: text) }.to raise_error(described_class::Invalid, /one plain email address/)
        expect { described_class.update_destination!(record, name: "x", url: text, actor: operator) }.to raise_error(described_class::Invalid)
      end
    end

    it "refuses email without a mail server, and a channel there is not" do
      allow(Alerts).to receive(:config).and_return(ActiveSupport::OrderedOptions[smtp: nil])
      expect { create_destination(channel: "email", url: "ops@example.com") }.to raise_error(described_class::Invalid, /no mail server/)
      expect { create_destination(channel: "pager") }.to raise_error(described_class::Invalid, /slack, teams, email, webhook/)
      expect(AlertDestination.count).to eq(0)
    end
  end

  it "makes a rule daily and back, audited with its hour and time zone" do
    travel_to Time.utc(2026, 12, 28, 10)
    rule = create_rule(digest_hour: "8", time_zone: "Europe/Berlin")
    expect(rule).to have_attributes(digest_hour: 8, digest_time_zone: "Europe/Berlin", next_digest_at: Time.utc(2026, 12, 29, 7))
    expect(audits.last.changeset).to include("daily_at" => "08:00", "time_zone" => "Europe/Berlin")
    change = ->(**values) { described_class.update_rule!(rule, name: "Rule", destination: rule.alert_destination, kinds: rule.kinds, actor: operator, **values) }
    expect(change.(digest_hour: 8, time_zone: "Europe/Berlin")).to be(false)
    change.(digest_hour: 12, time_zone: "UTC")
    expect(rule.next_digest_at).to eq(Time.utc(2026, 12, 28, 12))
    change.()
    expect(rule).to have_attributes(digest_hour: nil, digest_time_zone: nil, next_digest_at: nil)
    expect(audits.last.changeset).to eq("name" => "Rule", "daily_at" => [ "12:00", nil ], "time_zone" => [ "UTC", nil ])
    { "24" => "UTC", "-1" => "UTC", "x" => "UTC", "8" => "Mars/Olympus", "9" => nil }.each do |hour, zone|
      expect { change.(digest_hour: hour, time_zone: zone) }.to raise_error(described_class::Invalid), hour
    end
  end

  it "stops at the limits" do
    stub_const("#{described_class}::MAX_DESTINATIONS", 1)
    stub_const("#{described_class}::MAX_RULES", 1)
    create_rule
    expect { create_destination }.to raise_error(described_class::Invalid, /at most 1 destinations/)
    expect { create_rule }.to raise_error(described_class::Invalid, /at most 1 rules/)
  end
end
