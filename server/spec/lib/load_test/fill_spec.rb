require "rails_helper"
require Rails.root.join("lib/load_test/fill").to_s
require Rails.root.join("lib/load_test/agents").to_s

# A load test's hosts (FR-S.8), filled into the test database: only the check for the right database and what changes
# PostgreSQL's own settings are left out. Deploy CI fills a real one.
RSpec.describe LoadTest::Fill, type: :request do
  let(:dir) { Dir.mktmpdir }
  let(:sleeps) { [] }

  before do
    stub_const("LoadTest::Paths::PROGRESS", "#{dir}/hosts-done")
    stub_const("LoadTest::Paths::ANSWER", "#{dir}/answer-ms")
    stub_const("LoadTest::Paths::BODIES", "#{dir}/agents.json")
    stub_const("ENV", ENV.to_h.merge("LOAD_TEST_SERVER" => { liveness_seconds: { online: 120, stale: 1200 }, agent_intervals: { heartbeat_seconds: 90 } }.to_json))
    File.write("#{dir}/answer-ms", "20")
  end

  after { FileUtils.rm_rf(dir) }

  def fill(**settings)
    fill = described_class.new(**settings)
    allow(fill).to receive(:refuse_any_other_database!)
    allow(fill).to receive(:make_safe)
    allow(fill).to receive(:sleep) { |seconds| sleeps << seconds }
    done = []
    allow(fill).to receive(:done).and_wrap_original { |original, hosts| done << hosts; original.call(hosts) }
    expect { fill.call }.to output(/\[load test\] the end/).to_stdout
    done
  end

  it "refuses every database but the load test's own" do
    allow(ENV).to receive(:[]).and_call_original
    [ nil, "1" ].each do |copy|
      allow(ENV).to receive(:[]).with("LOAD_TEST_COPY").and_return(copy)
      expect { described_class.new(hosts: 1, data: "light").call }.to raise_error(%r{only to the load test's own PostgreSQL in /data/load-test/postgresql, not to /})
    end
    expect(Host.count).to eq(0)
    folder = ApplicationRecord.connection.select_value("SHOW data_directory")
    stub_const("LoadTest::Paths::POSTGRES", folder)
    expect(described_class.new(hosts: 1, data: "light").send(:refuse_any_other_database!)).to be_nil
    allow(ENV).to receive(:[]).with("LOAD_TEST_COPY").and_return(nil)
    expect { described_class.new(hosts: 1, data: "light").send(:refuse_any_other_database!) }.to raise_error(/writes only to/)
  end

  it "makes exactly the hosts asked for, offline since an hour ago, half of them Ubuntu, with everything a host has" do
    done = fill(hosts: 25, data: "light")
    expect(Host.order(:name).pluck(:name)).to eq((1..25).map { |i| format("sim-%07d", i) })
    expect(Host.pluck(:tags)).to all(include("simulated"))
    expect(Host.distinct.pluck(:enrollment_state)).to eq([ "active" ])
    expect(HostLiveness.pluck(:liveness_status).tally).to eq("offline" => 25)
    expect(HostLiveness.pluck(:last_seen_at)).to all(be_within(5.minutes).of(1.hour.ago))
    expect(AgentCredential.count).to eq(25)
    expect(HostVulnerabilityEvaluation.group(:ecosystem).count).to eq("Debian:13" => 13, "Ubuntu:26.04:LTS" => 11, "Ubuntu:26.04:LTS+pro" => 1)
    [ HostInventory, HostConfig, HostPackageSet, HostComplianceSummary ].each { |table| expect(table.distinct.count(:host_id)).to eq(25), table.name }
    expect(VulnerabilityFinding.group(:host_id).count.values.minmax).to eq([ 450, 480 ])
    expect(Task.count).to eq(0)
    expect(Operator.pluck(:name)).to eq([ "Viewer" ]) # of the simulated fleet, whatever the data
    expect(HostComplianceSummary.drift).to eq([]) # the database's own triggers kept them right
    expect(CisRuleCounts.differences).to eq({})

    expect([ done.first, done.last ]).to eq([ 0, 25 ])
    expect(done.each_cons(2).map { |a, b| b - a }).to all(be >= 0)
    expect(File.read("#{dir}/hosts-done")).to eq("25")
  end

  it "sets the copy up as the real server is: when a host counts as online, and what it asks of agents" do
    fill(hosts: 1, data: "light")
    expect(LoadTest::RealServer.settings).to include(liveness_seconds: { online: 120, stale: 1200 }, agent_intervals: { heartbeat_seconds: 90 })
  end

  it "writes what the simulated agents send, as docs/api has it, and each with the credential of its host" do
    fill(hosts: 25, data: "light")
    agents = LoadTest::Agents.new(hosts: 25, intervals: {}, input: JSON.parse(File.read("#{dir}/agents.json")), host: agent_host)
    schemas = { "heartbeat" => "heartbeat.request", "poll" => "task-poll.request", "inventory" => "inventory.request", "config" => "config.request", "packages" => "packages.request" }
    expect(schemas.keys).to match_array(LoadTest::Agents::PATHS.keys)
    host! agent_host
    https!
    [ 1, 2, 20 ].each do |number| # Debian, Ubuntu, Ubuntu with Pro
      schemas.each do |kind, schema|
        body = agents.body(kind, number)
        expect(AgentApi::Schema.errors(schema, body["schema_version"], body)).to eq([]), "#{kind} of host #{number}"
        post LoadTest::Agents::PATHS.fetch(kind), params: body.to_json, headers: { "Content-Type" => "application/json", "Authorization" => "Bearer #{FleetBenchmark.credential(number)}" }
        expect(response.status).to eq(200), "#{kind} of host #{number}: #{response.body}"
      end
      expect(Host.find_by!(name: format("sim-%07d", number)).liveness.liveness_status).to eq("online")
    end
    expect((1..1_000).map { |number| agents.instance_variable_get(:@input)["distributions"][(number - 1) % 200] }).to eq((1..1_000).map { |number| FleetSimulator::Phase2.distribution(number, ubuntu_share: 50, pro_share: 10).to_s })
    expect(format(agents.instance_variable_get(:@input)["credential"], 7, 7)).to eq(FleetBenchmark.credential(7))
    expect(agents.body("inventory", 7)["machine_id"]).to eq(FleetBenchmark::Payloads.new({ ubuntu_share: 50, pro_share: 10 }, "sim").inventory(7)["machine_id"])
  end

  describe "what the hosts are like" do
    # What the page of each host says, in the order of their names.
    def summaries = Host.order(:name).map { |host| HostSummary.new(host) }

    it "is evaluated: no report waits, and the CIS checks mostly pass" do
      fill(hosts: 25, data: "light")
      expect(ApplicationRecord.connection.select_values("SELECT pending_config_snapshot_id(id) FROM hosts")).to eq([ nil ] * 25)
      expect(HostVulnerabilityEvaluation.joins("JOIN host_package_sets p USING (host_id)").where("p.package_set_id IS DISTINCT FROM host_vulnerability_evaluations.package_set_id").count).to eq(0)
      results = CisResult.where.not(result: "not_applicable").group(:host_id, :result).count
      debian, ubuntu = [ 1, 2 ].map { |number| results.filter_map { |(id, result), count| [ result, count ] if id == Host.find_by!(name: format("sim-%07d", number)).id }.to_h }
      expect(debian).to eq("pass" => 43, "fail" => 20, "not_readable" => 8)
      expect(ubuntu).to eq("pass" => 45, "fail" => 20, "not_readable" => 8)
    end

    it "is as the newest released agent reports it" do
      fill(hosts: 25, data: "light")
      expect(Host.distinct.pluck(:agent_version, :agent_recovery_coverage, :agent_restarts)).to eq([ [ LoadTest::Reports::AGENT_VERSION, "set_up", 0 ] ])
      expect(HostApplicability.where(in_use_reported: true).count).to eq(25)
      expect(HostInventory.all.map { |inventory| inventory.stable["hostname"] }).to match_array(Host.pluck(:hostname))
      expect(HostInventory.all.map { |inventory| inventory.stable["machine_id"] }.uniq.size).to eq(25)
      expect(HostConfig.distinct.pluck(:baseline_state)).not_to include(2) # not known
      stock = JSON.parse(Rails.root.join("spec/fixtures/cis_rules/ubuntu-26.04-stock-facts.json").read)
      expect(LoadTest::Reports::FACTS.fetch("ubuntu")).to eq(stock)
      expect(LoadTest::Reports::FACTS.values.map(&:keys).flatten - ConfigManifest.current.facts.map(&:key)).to eq([])
    end

    it "is judged by data as fresh as a real server's" do
      fill(hosts: 2, data: "realistic")
      expect(Advisories::Freshness.statuses.map(&:stale)).to all(be(false))
      expect(Signals::Freshness.statuses.map(&:stale)).to all(be(false))
      expect([ KevEntry.count, EpssScore.count ]).to eq([ LoadTest::Exploitation::KEV, 1_500 ])
      expect(TriageEntry.group(:tracker).count).to eq("debian" => 1_500, "ubuntu" => 1_500)
      buckets = VulnerabilityFinding.where.not(bucket: nil).group(:host_id, :bucket).count.group_by { |(id, _), _| id }.values
      expect(buckets.map { |of_host| of_host.map { |(_, bucket), _| VulnerabilityTriage::BUCKETS.key(bucket) } }).to all(match_array(%w[fix attention low_risk ignorable]))
      expect(VulnerabilityFinding.where(kev: true).count).to eq(0)
      expect(TriageSignalChange.count).to eq(0)
    end

    it "does not change with what the agents report: no snapshot, no evaluation" do
      fill(hosts: 25, data: "light")
      agents = LoadTest::Agents.new(hosts: 25, intervals: {}, input: JSON.parse(File.read("#{dir}/agents.json")), host: agent_host)
      host! agent_host
      https!
      before = [ InventorySnapshot, ConfigSnapshot, PackageSnapshot, AuditEntry ].map(&:count)
      [ 3, 4, 20, 24 ].product(LoadTest::Agents::PATHS.to_a) do |number, (kind, path)|
        post path, params: agents.body(kind, number).to_json, headers: { "Content-Type" => "application/json", "Authorization" => "Bearer #{FleetBenchmark.credential(number)}" }
        expect(response.status).to eq(200)
      end
      expect([ InventorySnapshot, ConfigSnapshot, PackageSnapshot, AuditEntry ].map(&:count)).to eq(before)
      expect(SolidQueue::Job.count).to eq(0)
    end
  end

  it "leaves no job, evaluation run or request behind" do
    fill(hosts: 2, data: "light")
    expect([ SolidQueue::Job.count, HostJobRequest.count, EvaluationRun.where(finished_at: nil).count ]).to eq([ 0, 0, 0 ])
    expect(EvaluationRun.count).to be_positive
  end

  it "gives realistic hosts the benchmark's findings, history and tasks" do
    fill(hosts: 3, data: "realistic")
    expect(VulnerabilityFinding.group(:host_id).count.values.minmax).to eq([ 4_450, 4_480 ])
    host = Host.find_by!(name: "sim-0000003")
    expect([ InventorySnapshot, ConfigSnapshot, PackageSnapshot, HostStatusEvent, Task ].map { |table| table.where(host_id: host.id).count }).to eq([ 6, 3, 4, 12, 2 ])
    expect(Task.distinct.pluck(:state)).to eq([ "succeeded" ])
  end

  describe "its batches" do
    let(:filling) { described_class.new(hosts: 100, data: "light") }

    before do
      allow(filling).to receive(:template_ids).and_return("1")
      allow(filling).to receive(:sleep) { |seconds| sleeps << seconds }
      %i[current_state packages history results as_reported tasks_and_audit].each { |phase| allow(filling).to receive(phase) }
    end

    # The sizes of the batches when each host takes this long.
    def sizes(seconds_a_host)
      time = 0.0
      allow(FleetBenchmark).to receive(:clock) { time }
      made = []
      allow(filling).to receive(:hosts) { |from, to, &block| made << (to - from + 1); time += (to - from + 1) * seconds_a_host; block.call([ from, to ]) }
      filling.send(:batches)
      made
    end

    it "grow and shrink to about a second each, at most doubling" do
      expect(sizes(0.1)).to eq([ 1, 2, 4, 8 ] + [ 10 ] * 8 + [ 5 ])
      expect(sizes(3)).to eq([ 1 ] * 100)
      expect(sizes(0.001)).to eq([ 1, 2, 4, 8, 16, 32, 37 ])
    end

    it "are each followed by a pause as long, or four times as long while the real server is slow" do
      sizes(3)
      expect(sleeps.drop(1)).to all(eq(3.0))
      sleeps.clear
      File.write("#{dir}/answer-ms", "501")
      sizes(3)
      expect(sleeps.drop(1)).to all(eq(12.0))
    end
  end

  it "turns PostgreSQL's safety on again and writes everything to the disk at the end" do
    filling = described_class.new(hosts: 1, data: "light")
    ran = []
    allow(filling).to receive(:run_sql) { |sql| ran << sql }
    allow(filling).to receive(:system) { |*command, **| ran << command }
    filling.send(:make_safe)
    expect(ran).to eq([ "ALTER SYSTEM SET fsync = on", "ALTER SYSTEM SET full_page_writes = on", "ALTER SYSTEM SET synchronous_commit = on", "SELECT pg_reload_conf()", "CHECKPOINT",
                        [ "sync", "--file-system", "/data/load-test/postgresql" ] ])
  end

  it "is run by a command that does nothing outside the load test's container" do
    output, status = Open3.capture2e({ "LOAD_TEST_COPY" => nil }, Rails.root.join("bin/load-test-fill").to_s, "1", "light")
    expect([ output, status.success? ]).to eq([ "bin/load-test-fill runs in the load test's container only\n", false ])
  end
end
