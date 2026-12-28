require "rails_helper"

# GET /metrics (OPS-METRICS #580, ADR 0045, FR-6.14; docs/operations/monitoring.md). Where it is served:
# host_separation_spec.rb. The examples in ops/monitoring: spec/contract/monitoring_files_spec.rb.
RSpec.describe "GET /metrics", type: :request do
  include OperatorReads

  let(:scraper) { ServiceCredentials.create!(name: "Prometheus", scopes: %w[metrics:read], expiry: "90d", actor: Audit::SYSTEM) }

  before do
    host! agent_host
    allow(VulnerabilityMatchJob).to receive(:perform_later)
  end

  def scrape(as: scraper.plaintext, **headers) = get("/metrics", headers: { "Authorization" => ("Bearer #{as}" if as), **headers }.compact)

  # A new answer, not the one kept for 15 s, read as Prometheus would: { metric without its prefix => { labels => value } }.
  def metrics
    FleetMetrics.clear
    scrape
    expect(response).to have_http_status(:ok), response.body
    PrometheusFormat.parse(response.body).to_h { |name, family| [ name.delete_prefix("fleet_security_"), family.samples ] }
  end

  def evaluated_host(name, *severities, **options)
    enrolled_host(name:).first.tap do |host|
      package_set!(host)
      vulns_evaluated!(host)
      findings!(host, *severities, **options) if severities.any?
    end
  end

  def report_os!(host, id, version_id)
    HostInventory.create!(host:, stable: { "os" => { "id" => id, "version_id" => version_id } }, volatile: {}, stable_hash: SecureRandom.hex(32),
                          report_id: SecureRandom.uuid, schema_version: 1, collected_at: Time.current, received_at: Time.current)
  end

  describe "who may read it" do
    it "takes a service credential with metrics:read as a Bearer token, and records its use" do
      scrape("REMOTE_ADDR" => "192.0.2.30")
      expect(response).to have_http_status(:ok)
      expect(response.headers["Content-Type"]).to eq("text/plain; version=0.0.4; charset=utf-8")
      expect(response.headers["Cache-Control"]).to eq("no-store")
      expect(scraper.record.reload.last_used_from).to eq("192.0.2.30")
    end

    it "refuses every other scope, and a missing, wrong or revoked credential, with the operator API's errors and no metric" do
      others = ServiceCredentials.create!(name: "Everything else", scopes: ServiceCredential::SCOPES - %w[metrics:read], expiry: "90d", actor: Audit::SYSTEM)
      scrape(as: others.plaintext)
      expect_refusal(:forbidden, "scope_required")
      [ nil, "nonsense", "#{scraper.record.key_id}.#{'x' * 43}" ].each do |credential|
        scrape(as: credential)
        expect_refusal(:unauthorized, "unauthorized")
      end
      scrape
      expect(response).to have_http_status(:ok)
      ServiceCredentials.revoke!(scraper.record, actor: Audit::SYSTEM)
      scrape # at once, though an answer is kept
      expect_refusal(:unauthorized, "unauthorized")
      expect(response.body).not_to include("fleet_security_")
    end

    it "gives the credential nothing else" do
      read("/hosts", { all: "true" }, as: scraper.plaintext)
      expect_refusal(:forbidden, "scope_required")
    end
  end

  describe "what it says" do
    it "counts hosts by status, and hosts and findings as the Risk page does" do
      a = evaluated_host("Media server", "high", "high", rule: "N4", kev: true)
      b = evaluated_host("Mail", "low", rule: "F1")
      findings!(b, "low") # in no bucket yet
      record_heartbeat(a)
      kept = evaluated_host("Rebuilt", "medium", rule: "F1")
      HostVulnerabilityEvaluation.where(host: kept).update_all(state: "not_evaluated", reason: "stale_report")
      create(:host, enrollment_state: "pending")
      read = metrics
      expect(read["hosts"]).to eq(FleetList.counts.to_h { |status, count| [ { "status" => status }, count ] })
      expect(read["hosts"]).to include({ "status" => "online" } => 1, { "status" => "awaiting" } => 2, { "status" => "pending" } => 1, { "status" => "offline" } => 0)
      expect(read["vulnerability_hosts"]).to eq({ "evaluation" => "evaluated" } => 2, { "evaluation" => "not_evaluated" } => 1)
      totals = FleetRisk.new.totals
      expect(read["open_findings"]).to eq(%w[fix attention low_risk ignorable].to_h { |bucket| [ { "bucket" => bucket }, totals.bucket(bucket) ] }.merge({ "bucket" => "not_triaged" } => 1))
      expect(read["open_findings"]).to include({ "bucket" => "fix" } => 2, { "bucket" => "attention" } => 2) # the kept one too
      expect(read["exposure_tier_hosts"].keys).to eq(%w[4 3 2 1 0].map { |tier| { "tier" => tier } })
      expect(read["exposure_tier_hosts"]).to eq(VulnerabilityExposure::TIERS.keys.to_h { |tier| [ { "tier" => tier.to_s }, totals.tier(tier) ] })
      expect(read["exposure_tier_hosts"][{ "tier" => "4" }]).to eq(1)
      expect(read["exposure_tier_hosts"].values.sum + read["exposure_tier_unknown_hosts"][{}]).to eq(3)
    end

    it "counts CIS-aligned checks as the Compliance page does" do
      rules = compliance_rules(2)
      host, = enrolled_host
      enrolled_host(name: "Silent")
      host_config!(host)
      cis_results!(host, rules["critical"].first => "fail", rules["high"].first => "pass", rules["high"].last => "pass", rules["low"].first => "not_readable")
      read = metrics
      expect(read["cis_hosts"]).to eq({ "evaluation" => "evaluated" } => 1, { "evaluation" => "not_evaluated" } => 1)
      expect(read["cis_failed_checks"]).to eq({ "severity" => "critical" } => 1, { "severity" => "high" } => 0, { "severity" => "medium" } => 0, { "severity" => "low" } => 0)
      expect([ read["cis_passed_checks"], read["cis_counted_checks"] ]).to eq([ { {} => 2 }, { {} => 4 } ])
    end

    it "never says zero for what is not evaluated: the hosts are counted apart and the counts are not there" do
      enrolled_host
      read = metrics
      expect(read["vulnerability_hosts"]).to eq({ "evaluation" => "evaluated" } => 0, { "evaluation" => "not_evaluated" } => 1)
      expect(read["cis_hosts"]).to eq({ "evaluation" => "evaluated" } => 0, { "evaluation" => "not_evaluated" } => 1)
      expect(read["exposure_tier_unknown_hosts"]).to eq({} => 1)
      expect(read.keys & %w[open_findings exposure_tier_hosts cis_failed_checks cis_passed_checks cis_counted_checks]).to be_empty
    end

    it "says when each source in use was refreshed, and that one never imported is stale, without a time" do
      host, = enrolled_host
      report_os!(host, "debian", "13")
      stale = ->(distribution) { { { "source" => "advisories", "distribution" => distribution } => 1, { "source" => "triage", "distribution" => distribution } => 1 } }
      signals = { { "source" => "kev" } => 1, { "source" => "epss" } => 1 }
      read = metrics
      expect(read["data_stale"]).to eq(stale.("Debian:13").merge(signals)) # no Ubuntu host, so nothing about Ubuntu's data
      expect(read).not_to have_key("data_updated_timestamp_seconds")

      import_advisories(osv_record(id: "DEBIAN-CVE-2026-99001", package: "nothing-installed"), full: true)
      import_kev(kev_file("CVE-2026-99999"))
      at = Time.current.to_i
      read = metrics
      advisories = { "source" => "advisories", "distribution" => "Debian:13" }
      expect(read["data_stale"]).to include(advisories => 0, { "source" => "kev" } => 0, { "source" => "epss" } => 1)
      expect(read["data_updated_timestamp_seconds"].keys).to contain_exactly(advisories, { "source" => "kev" })
      expect(read["data_updated_timestamp_seconds"].values).to all(be_within(5).of(at))
    end

    it "names every release's data while a host's distribution is not known, and stale data for a release nothing imports" do
      enrolled_host
      HostComplianceSummary.update_all(distribution: FleetDistributions::UNSYNCED)
      allow(Advisories::Freshness).to receive(:statuses).and_return([])
      expect(metrics["data_stale"]).to include(Ecosystems.supported.to_h { |distribution| [ { "source" => "advisories", "distribution" => distribution }, 1 ] })
    end

    it "counts the jobs waiting and failed, and gives /health's checks" do
      failed_job
      failed_job(at: 2.days.ago)
      SolidQueue::ReadyExecution.delete_all # a failed job waits no more
      read = metrics
      expect(read["jobs_failed"]).to eq({} => 2)
      expect(read["jobs_failed_last_day"]).to eq({} => 1)
      expect(read["jobs_waiting"]).to eq(FleetMetrics::QUEUES.to_h { |queue| [ { "queue" => queue }, 0 ] })
      expect(read).not_to have_key("jobs_oldest_waiting_timestamp_seconds")
      expect(read["health_check"]).to eq(HealthChecks.run.to_h { |check, state| [ { "check" => check }, FleetMetrics::HEALTH.fetch(state) ] })
      expect(read["health_check"]).to include({ "check" => "database" } => 0, { "check" => "failed_jobs" } => 2)

      [ 3.minutes, 2.minutes ].each do |ago|
        job = SolidQueue::Job.create!(queue_name: "default", class_name: "LivenessEvaluationJob", arguments: {}, active_job_id: SecureRandom.uuid)
        SolidQueue::ReadyExecution.where(job_id: job.id).update_all(created_at: ago.ago)
      end
      read = metrics
      expect(read["jobs_waiting"]).to include({ "queue" => "default" } => 2, { "queue" => "realtime" } => 0)
      expect(read["jobs_oldest_waiting_timestamp_seconds"]).to match({ "queue" => "default" } => be_within(5).of(3.minutes.ago.to_i))
    end

    it "knows every queue the workers take, but Solid Queue's own" do
      workers = YAML.load(ERB.new(Rails.root.join("config/queue.yml").read).result, aliases: true).dig("production", "workers")
      expect(FleetMetrics::QUEUES).to match_array(workers.flat_map { |worker| Array(worker["queues"]) }.uniq - %w[solid_queue_recurring])
    end

    it "holds no hostname, name, package or advisory" do
      host = evaluated_host("Secret name", "high", rule: "F1", source: "secretsource")
      finding = VulnerabilityFinding.where(host:).sole
      metrics
      [ host.name, host.hostname, finding.package, finding.advisory.advisory_id, "secretsource" ].each { |text| expect(response.body).not_to include(text) }
    end
  end

  describe "what it costs" do
    it "takes the same statements for one host and for many, and reads no finding, result or report" do
      evaluated_host("One", "high", rule: "F1")
      metrics # what a first request loads once
      few = statements { metrics }
      8.times { |i| evaluated_host("Host #{i}", "high", "low", rule: "N4", kev: true) }
      many = statements { metrics }
      expect(many.size).to eq(few.size)
      expect(many.grep(/(FROM|JOIN) "?(vulnerability_findings|cis_results|host_configs|host_inventories|package_chunk\w*|hosts)\b/)).to be_empty
    end

    it "answers from memory for 15 seconds, with only the credential's statements" do
      clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      later = 0 # the clock moves only here, however slow the machine
      allow(Process).to receive(:clock_gettime).and_call_original
      allow(Process).to receive(:clock_gettime).with(Process::CLOCK_MONOTONIC) { clock + later }
      scrape
      first = response.body
      enrolled_host
      later = 14
      again = statements { scrape }
      expect(response.body).to eq(first)
      expect(again).to all(include("service_credentials"))
      later = 15
      scrape
      expect(response.body).to include(%(fleet_security_hosts{status="awaiting"} 1\n))
    end

    it "builds one answer for scrapes that arrive together" do
      built = Concurrent::AtomicFixnum.new
      allow(PrometheusText).to receive(:render).and_wrap_original do |*|
        built.increment
        sleep 0.05
        "text"
      end
      allow_any_instance_of(FleetMetrics).to receive(:families).and_return([]) # rubocop:disable RSpec/AnyInstance
      expect(Array.new(4) { Thread.new { FleetMetrics.text } }.map(&:value)).to eq([ "text" ] * 4)
      expect(built.value).to eq(1)
    end

    it "fails as a whole when a source cannot be read, and keeps no failure" do
      allow(JobHealth).to receive(:waiting).and_raise(ActiveRecord::ConnectionNotEstablished, "secret detail")
      scrape
      expect_refusal(:internal_server_error, "internal_error")
      expect(response.body).not_to match(/fleet_security_|secret detail/)
      allow(JobHealth).to receive(:waiting).and_call_original
      scrape
      expect(response).to have_http_status(:ok)
    end
  end
end
