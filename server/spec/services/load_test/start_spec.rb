require "rails_helper"

# Whether a load test can start (FR-S.8): what the disk or the memory cannot take is refused.
RSpec.describe LoadTest::Start do
  def start(report = {}, received_at: Time.current, **settings)
    described_class.new(LoadTestCheckIn.new(report: load_test_report(**report).as_json, received_at:), **settings)
  end

  it "takes 300 realistic hosts for an hour by default" do
    run = start.call(operator: load_test_operator)
    expect(run).to have_attributes(hosts: 300, data: "realistic", minutes: 60, state: "requested", started_by: load_test_operator, online_at_start: 0)
    expect(run.seed).to be_between(1, 2**53)
    expect(run.sizing).to include("cores" => 4, "memory_bytes" => 16.gigabytes, "limit_bytes" => 8.gigabytes, "web_processes" => 1)
    expect(AuditEntry.where(action: "load_test.started").sole).to have_attributes(actor_id: load_test_operator.id, target_type: "LoadTestRun", target_id: run.id,
                                                                                  changeset: { "simulated_hosts" => 300, "data" => "realistic", "minutes" => 60, "arrival" => "gradual" })
  end

  it "remembers what already failed, and the hosts online" do
    allow(LoadTest::RealServer).to receive_messages(failing: [ "jobs" ], online_hosts: 14)
    expect(start.call(operator: load_test_operator)).to have_attributes(failing_at_start: [ "jobs" ], online_at_start: 14)
  end

  it "refuses when the disk would be left with less than its reserve" do
    needed = LoadTest::Limits.disk_needed(300, "realistic")
    expect(start({ disk_free_bytes: 10.gigabytes + needed }).refused).to be_nil
    short = start({ disk_free_bytes: 10.gigabytes + needed - 1 })
    expect(short.refused).to eq(:disk)
    expect(short.call(operator: load_test_operator)).to be_nil
    expect(short).to have_attributes(disk_needed: needed, disk_room: needed - 1, hosts_that_fit: 299, fits_with_light_data?: true)
    expect(start({ disk_bytes: 500.gigabytes, disk_free_bytes: 50.gigabytes })).to have_attributes(refused: :disk, disk_room: 0, hosts_that_fit: nil, fits_with_light_data?: false)
    expect(start({ disk_free_bytes: 0 }, data: "light").fits_with_light_data?).to be(false)
  end

  it "refuses when less memory is free than a test was measured to need, a margin, and a gigabyte for the server" do
    expect(start({ memory_free_bytes: 3.5.gigabytes.to_i }).refused).to be_nil
    expect(start({ memory_free_bytes: 3.5.gigabytes.to_i - 1 })).to have_attributes(refused: :memory, memory_needed: 3.5.gigabytes)
    # The copy runs as many web and job processes as the real server; two and one are in the 2.5 GB.
    { [ 2, 1 ] => 0, [ 4, 1 ] => 400.megabytes, [ 1, 3 ] => 400.megabytes, [ 3, 2 ] => 400.megabytes }.each do |(web, jobs), more|
      allow(LoadTest::RealServer).to receive(:web_processes).and_return(web)
      allow(ProcessSizing).to receive(:job_processes).and_return(jobs)
      expect(start({}).memory_needed).to eq(3.5.gigabytes + more)
    end
    # No agents and no jobs when the hosts stay offline.
    allow(LoadTest::RealServer).to receive(:web_processes).and_return(4)
    offline = start({ memory_free_bytes: 2.5.gigabytes.to_i + 400.megabytes - 1 }, arrival: "offline")
    expect(offline).to have_attributes(refused: :memory, memory_needed: 2.5.gigabytes + 400.megabytes, smallest_server: 4.gigabytes)
    expect(start({}).smallest_server).to eq(6.gigabytes)
    # Even then the automatic stop at 512 MB is far away: the test may take all it needs.
    expect(LoadTest::Limits::MEMORY_MARGIN).to be >= 2 * LoadTest::Limits::MEMORY_LEFT
  end

  it "says so when the server can never have that much free" do
    sized = ->(bytes) { { memory_bytes: bytes, deploy_memory_bytes: bytes, memory_free_bytes: 1.gigabyte } }
    expect(start(sized.(5.7.gigabytes.to_i)).refused).to eq(:memory) # what a server of 6 GB says
    expect(start(sized.(4.5.gigabytes.to_i - 1)).refused).to eq(:too_small)
  end

  it "refuses after a resize, until the next deploy" do
    expect(start({ cores: 8 }).refused).to eq(:resized)
    expect(start({ deploy_memory_bytes: 8.gigabytes }).refused).to eq(:resized)
    expect(start({ deploy_memory_bytes: 16.gigabytes - 100.megabytes }).refused).to be_nil
  end

  it "does not speak of a resize right after the deploy that has seen it, before the new container is heard from" do
    allow(Rails.configuration.x.load_test).to receive(:booted_at).and_return(5.seconds.ago)
    expect(start({ cores: 8 }, received_at: 6.seconds.ago).refused).to eq(:not_ready)
    expect(start({ cores: 8 }, received_at: 4.seconds.ago).refused).to eq(:resized)
  end

  it "offers sizes up to 10,000 only" do
    expect([ 1, 10_000, "300" ].map { |hosts| start(hosts:).refused }).to eq([ nil, nil, nil ])
    expect([ 0, 10_001, "", "many", "1e3" ].map { |hosts| start(hosts:).refused }.uniq).to eq([ :hosts ])
  end

  it "does not start while the container does not answer, is not ready, or has a test" do
    expect(described_class.new(nil).refused).to eq(:not_ready)
    expect(start(received_at: 31.seconds.ago).refused).to eq(:not_ready)
    expect(start({ state: "leftover" }).refused).to eq(:not_ready)
    load_test_run
    expect(start.refused).to eq(:not_ready)
  end

  it "starts one only when two are asked for at the same moment" do
    second = start
    allow(second).to receive(:refused).and_return(nil)
    load_test_run
    expect(second.call(operator: load_test_operator)).to be_nil
    expect(LoadTestRun.count).to eq(1)
  end

  it "takes no other settings than the page offers" do
    expect { start(data: "huge").call(operator: load_test_operator) }.to raise_error(LoadTest::Start::BadSettings)
    expect { start(minutes: 6_000).call(operator: load_test_operator) }.to raise_error(LoadTest::Start::BadSettings)
  end

  it "takes up to 10,000 hosts, and up to 1,000 at once" do
    expect([ 10_000, 10_001 ].map { |hosts| start({}, hosts:).refused }).to eq([ nil, :hosts ])
    expect([ 1_000, 1_001 ].map { |hosts| start({}, hosts:, arrival: "together").refused }).to eq([ nil, :together ])
  end

  it "expects a set-up as fast as this server's last one with such data" do
    slow = LoadTest::Limits.setup_seconds(1_000, "realistic")
    expect(start({}, hosts: 1_000).setup_seconds).to eq(slow)
    now = Time.current
    { 300 => 0.5, 1 => 9, 100 => 2 }.each { |hosts, share| load_test_run(hosts:, created_at: now, running_at: now + (LoadTest::Limits.setup_seconds(hosts, "realistic") * share), state: "finished", end_reason: "time", ended_at: now) }
    load_test_run(hosts: 300, created_at: now, state: "finished", end_reason: "disk", ended_at: now) # it never ran
    load_test_run(hosts: 300, data: "light", created_at: now, running_at: now + 1.hour, state: "finished", end_reason: "time", ended_at: now)
    expect(start({}, hosts: 1_000).setup_seconds).to be_within(0.1).of(slow * 2)
  end

  it "does not go by a last set-up whose time cannot be right" do
    usual = LoadTest::Limits.setup_seconds(300, "realistic")
    now = Time.current
    { -5 => 1, 0 => 1, 0.09 => 1, 0.11 => 0.11, 9.9 => 9.9, 10.1 => 1, 1_300 => 1 }.each do |took, expected|
      load_test_run(created_at: now, running_at: now + (usual * took), state: "finished", end_reason: "time", ended_at: now)
      expect(start({}).setup_seconds).to be_within(0.1).of(usual * expected), took.to_s
    end
  end
end
