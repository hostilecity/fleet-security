require "rails_helper"

# The examples for operators in ops/monitoring (OPS-METRICS #580, FR-6.14) against what GET /metrics says, so an alert or a
# panel never asks for a series that is not there: it would be silent for ever. Deploy CI checks the same files with promtool.
RSpec.describe "ops/monitoring", type: :request do
  root = Rails.root.join("../ops/monitoring").expand_path

  let(:example) { PrometheusFormat.parse(root.join("metrics.example.txt").read) }
  let(:alerts) { YAML.safe_load(root.join("alerts.yml").read).fetch("groups").flat_map { |group| group.fetch("rules") } }
  let(:dashboard) { JSON.parse(root.join("grafana-dashboard.json").read) }

  # Every metric an expression names, with the labels it filters or groups by, but job and instance, which Prometheus adds.
  def expect_known(expression)
    names = expression.scan(/\bfleet_security_\w+/).uniq
    expect(names - example.keys).to eq([]), expression
    names.each do |name|
      samples = example.fetch(name).samples.keys
      expression.scan(/#{name}\{([^}]*)\}/).flatten.each do |filters|
        filters.scan(/(\w+)(!?=)"([^"]*)"/).reject { |label, *| label == "job" }.each do |label, _, value|
          expect(samples).to include(a_hash_including(label => value)), "#{name} has no #{label}=\"#{value}\""
        end
      end
      expression.scan(/by \(([^)]*)\) \(#{name}\b/).flatten.each do |labels|
        expect(labels.split(/,\s*/) - %w[job] - samples.flat_map(&:keys)).to eq([]), expression
      end
    end
  end

  # A server that knows everything: a host evaluated for both parts, all data imported, a job waiting.
  it "has an example of the answer with exactly the server's metrics, help texts and series" do
    host! agent_host
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    hosts = [ [ "debian", "13" ], [ "ubuntu", "26.04" ] ].map do |id, version_id|
      enrolled_host(name: id).first.tap do |host|
        HostInventory.create!(host:, stable: { "os" => { "id" => id, "version_id" => version_id } }, volatile: {}, stable_hash: SecureRandom.hex(32),
                              report_id: SecureRandom.uuid, schema_version: 1, collected_at: Time.current, received_at: Time.current)
      end
    end
    package_set!(hosts.first)
    vulns_evaluated!(hosts.first)
    cis_results!(hosts.first, compliance_rules(1)["high"].first => "fail")
    fresh = { updated_at: Time.current, stale: false }
    allow(Advisories::Freshness).to receive(:statuses).and_return(Ecosystems.supported.map { |ecosystem| Advisories::Freshness::Status.new(ecosystem:, **fresh) })
    trackers = Ecosystems.supported.map { |profile| DebianTriage::Releases.for_profile(profile) }
    allow(DebianTriage::Freshness).to receive(:statuses).and_return(trackers.map { |tracker, release| DebianTriage::Freshness::Status.new(tracker:, release:, **fresh) })
    allow(Signals::Freshness).to receive(:statuses).and_return([ Signals::KEV, Signals::EPSS ].map { |signal| Signals::Freshness::Status.new(signal:, version: nil, score_date: nil, configured: true, **fresh) })
    allow(JobHealth).to receive(:waiting).and_return(%w[default evaluation].index_with([ 1, Time.current ]))
    credential = ServiceCredentials.create!(name: "Prometheus", scopes: %w[metrics:read], expiry: "90d", actor: Audit::SYSTEM).plaintext

    get "/metrics", headers: { "Authorization" => "Bearer #{credential}" }
    server = PrometheusFormat.parse(response.body)
    shape = ->(families) { families.transform_values { |family| [ family.help, family.type, family.samples.keys ] } }
    expect(shape.(example)).to eq(shape.(server))
  end

  it "alerts only on series the server has, and on each way it can be blind: no metrics, old data, hosts not evaluated" do
    alerts.each { |alert| expect_known(alert.fetch("expr")) }
    expect(alerts.map { |alert| alert["alert"] }).to include("FleetSecurityNoMetrics", "FleetSecurityDataStale", "FleetSecurityHostsNotEvaluated", "FleetSecurityCisNotEvaluated")
    tested = YAML.safe_load(root.join("alerts_test.yml").read).fetch("tests").find { |test| test["name"].start_with?("each problem") }.fetch("alert_rule_test")
    expect(tested.pluck("alertname")).to match_array(alerts.pluck("alert"))
    expect(tested.pluck("exp_alerts")).to all(be_present)
    job = YAML.safe_load(root.join("prometheus.yml").read).fetch("scrape_configs").sole
    expect(job).to include("job_name" => "fleet-security", "scheme" => "https", "authorization" => { "type" => "Bearer", "credentials_file" => a_kind_of(String) })
  end

  # A job that is renamed or gone has no up series at all, so "== 0" alone never fires (review of #615, S2).
  it "alerts when the scrape job is gone, and on known exploited hosts by the count that outlives their evaluation" do
    rules = alerts.to_h { |alert| [ alert["alert"], alert["expr"] ] }
    job = YAML.safe_load(root.join("prometheus.yml").read).fetch("scrape_configs").sole.fetch("job_name")
    expect(rules["FleetSecurityNoMetrics"]).to include(%(absent(up{job="#{job}"})))
    expect(rules["FleetSecurityKnownExploited"]).to include("fleet_security_known_exploited_hosts")
  end

  it "draws only series the server has, each panel once, and says Not known where there is none" do
    panels = dashboard.fetch("panels")
    expect(panels.pluck("id").uniq.size).to eq(panels.size)
    panels.each do |panel|
      expect(panel.dig("fieldConfig", "defaults", "noValue")).to eq("Not known"), panel["title"]
      panel.fetch("targets").each { |target| expect_known(target.fetch("expr")) }
    end
  end

  it "says what every metric means in the guide" do
    guide = Rails.root.join("../docs/operations/monitoring.md").read
    expect(example.keys.reject { |name| guide.include?("`#{name.delete_prefix('fleet_security_')}") }).to eq([])
  end
end
