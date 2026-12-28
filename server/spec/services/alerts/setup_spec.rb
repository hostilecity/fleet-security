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

  it "stops at the limits" do
    stub_const("#{described_class}::MAX_DESTINATIONS", 1)
    stub_const("#{described_class}::MAX_RULES", 1)
    create_rule
    expect { create_destination }.to raise_error(described_class::Invalid, /at most 1 destinations/)
    expect { create_rule }.to raise_error(described_class::Invalid, /at most 1 rules/)
  end
end
