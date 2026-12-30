require "rails_helper"

# The webhook contract (FR-6.5, ADR 0042): the examples in docs/api/alerts and the messages the server makes both match the
# schema, and the README's own numbers for the signature are right.
RSpec.describe "Alert message contract" do # rubocop:disable RSpec/DescribeClass
  include ActiveJob::TestHelper

  let(:dir) { Rails.root.join("../docs/api/alerts") }
  let(:schema) { JSONSchemer.schema(JSON.parse(dir.join("message.schema.json").read), format: true) }

  def errors(message) = schema.validate(message).map { |error| "#{error['data_pointer']}: #{error['error']}" }

  # The fields a message has that the schema does not name, so a new one cannot ship undocumented.
  def undocumented(message)
    properties = schema.value.fetch("properties")
    item = ->(list) { properties.dig(list, "items", "properties").keys }
    (message.keys - properties.keys) + message["hosts"].flat_map { |host| host.keys - item.("hosts") } + message["subjects"].flat_map { |subject| subject.keys - item.("subjects") }
  end

  it "has a valid example for every kind" do
    examples = dir.glob("examples/*.json").to_h { |path| [ path.basename(".json").to_s, JSON.parse(path.read) ] }
    expect(examples.keys).to match_array(Alerts::KINDS.keys + [ Alerts::TEST, Alerts::DIGEST ])
    expect(schema.value.dig("properties", "kind", "enum")).to match_array(examples.keys)
    examples.each do |kind, message|
      expect(errors(message)).to be_empty, kind
      expect(undocumented(message)).to be_empty, kind
      expect(message["kind"]).to eq(kind)
    end
  end

  it "is what the server makes for every kind" do
    alert_rule
    host = create(:host, :active, liveness_status: "offline", last_seen_at: 1.hour.ago)
    advisory = advisory_for("CVE-2026-90001")
    KevEntry.insert!({ cve_id: "CVE-2026-90001", date_added: Date.current, known_ransomware: false, vendor: "Example", product: "Example" })
    rule = define_cis_rules(cis_rule_hash).sole
    at = Time.current.utc.iso8601
    AlertEvent.transaction do
      Alerts.record!(Alerts::KNOWN_EXPLOITED, [ { host_id: host.id, subject: advisory.id } ])
      Alerts.record!(Alerts::HOST_OFFLINE, [ { host_id: host.id } ])
      Alerts.record!(Alerts::CIS_FAILED, [ { host_id: host.id, subject: rule.id, severity: "critical" } ])
      Alerts.record!(Alerts::DATA_STALE, [ { subject: "signal:kev", details: { updated_at: nil } } ])
      Alerts.record!(Alerts::ROLLOUT_HALTED, [ { subject: 7, details: { cause: "stopped", version: "0.9.0" } } ])
      Alerts.record!(Alerts::JOB_FAILED, [ { subject: "KevRefreshJob", details: { failed_at: at, error_class: "RuntimeError" } } ])
    end
    alert_rule(digest_hour: 7, digest_time_zone: "UTC", next_digest_at: Time.current)
    messages = dispatched_alerts
    expect(messages.pluck("kind")).to match_array(Alerts::KINDS.keys + [ Alerts::DIGEST ])
    messages << JSON.parse(Alerts::Message.body(uid: SecureRandom.uuid, content: Alerts::Message.test_content, rule: nil, now: Time.current))
    messages.each do |message|
      expect(errors(message)).to be_empty, message["kind"]
      expect(undocumented(message)).to be_empty, message["kind"]
    end
    by_kind = messages.index_by { |message| message["kind"] }
    expect(by_kind["vulnerability.known_exploited"]).to include("severity" => "critical", "url" => "https://fleet.example.lan/risk", "host_count" => 1)
    expect(by_kind["vulnerability.known_exploited"]["subjects"].sole).to include("id" => advisory.advisory_id, "cves" => [ "CVE-2026-90001" ], "advisory_severity" => "high")
    expect(by_kind["vulnerability.known_exploited"]["hosts"].sole).to include("name" => host.name, "url" => "https://fleet.example.lan/hosts/#{host.id}", "subjects" => [ advisory.advisory_id ])
    expect(by_kind["host.offline"]["hosts"].sole["last_seen_at"]).to eq(1.hour.ago.utc.iso8601).or(match(/Z\z/))
    expect(by_kind["host.offline"]["url"]).to eq("https://fleet.example.lan/hosts?status=offline")
    expect(by_kind["cis.failed"]["subjects"].sole).to include("id" => "ssh-root-login-off", "title" => "SSH does not let root log in", "url" => "https://fleet.example.lan/rules/#{rule.id}")
  end

  it "signs as the README says" do
    readme = dir.join("README.md").read
    secret, timestamp, body, signature = readme[/<!-- signature example -->\s*```text\n(.*?)```/m, 1].lines.map { |line| line.split(":", 2).last.strip }
    expect(Alerts::Webhook.signature(secret, timestamp, body)).to eq(signature)
  end
end
