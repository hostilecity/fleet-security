require "rails_helper"
require Rails.root.join("lib/load_test/agents").to_s

# The simulated agents (LT-AGENTS): when each request is due and what is sent. The whole of it runs in Deploy CI.
RSpec.describe LoadTest::Agents do
  let(:dir) { Dir.mktmpdir }
  let(:numbers) { instance_double(LoadTest::AgentNumbers, over: nil, figures: { requests_due: 6.0 }).tap { |numbers| allow(numbers).to receive(:queued) { |due, now| request(due, now) } } }
  let(:now) { [ 1000.0 ] }
  let(:bodies) { %w[heartbeat inventory poll config packages no_packages].index_with { |kind| { "debian" => { "kind" => kind }, "ubuntu" => { "kind" => kind, "ubuntu" => true } } } }
  let(:input) { { "bodies" => bodies, "distributions" => %w[debian ubuntu], "package_hosts" => 100, "hostname" => "sim-%07d.example.lan", "machine" => "m %d", "credential" => "fb_%010d.s-%010d" } }

  before do
    stub_const("LoadTest::Paths::NUMBERS", "#{dir}/numbers.json")
    stub_const("LoadTest::Paths::CERTIFICATE", "#{dir}/certificate.pem")
  end

  after { FileUtils.rm_rf(dir) }

  def request(due, queued = due) = LoadTest::AgentNumbers::Request.new(due:, queued:)

  def agents(hosts: 300, intervals: {})
    described_class.new(hosts:, intervals:, input:, host: "vm.example.com", numbers:).tap do |agents|
      allow(agents).to receive(:clock) { now.first }
      agents.instance_variable_set(:@started, now.first)
    end
  end

  # The requests due in these seconds.
  def due_within(agents, seconds)
    list = []
    loop { request = agents.next_due; break if request.last >= 1000 + seconds; list << request }
    list
  end

  it "has every host send a heartbeat in the first minute, and everything at the real fleet's intervals, spread evenly" do
    list = due_within(agents, 21_600)
    expect(list.map(&:first).tally).to eq("heartbeat" => 300 * 360, "inventory" => 300 * 24, "poll" => 300 * 72, "config" => 300, "packages" => 300)
    heartbeats = list.select { |kind, _, _| kind == "heartbeat" }
    expect(heartbeats.first(300).map { |_, number, _| number }).to eq((1..300).to_a)
    expect(heartbeats.first(300).map(&:last)).to all(be < 1060)
    expect(heartbeats.each_cons(2).map { |a, b| (b.last - a.last).round(3) }.uniq).to eq([ 0.2 ])
    expect(list.map(&:last)).to eq(list.map(&:last).sort)
    expect(list.group_by { |kind, number, _| [ kind, number ] }.transform_values(&:size).select { |(kind, _), _| kind == "inventory" }.values.uniq).to eq([ 24 ])
  end

  it "hands each request over with the time it was due, however late it comes to it" do
    expected = due_within(agents, 5).first(8).map(&:last)
    agents = agents()
    allow(agents).to receive(:sleep) { |seconds| now[0] += seconds }
    6.times { agents.send(:queue_next) }
    now[0] = 1005.0
    2.times { agents.send(:queue_next) }
    queue = agents.instance_variable_get(:@queue)
    given = Array.new(8) { queue.pop }
    expect(given.map { |_, _, request| request.due }).to eq(expected)
    expect(given.map { |_, _, request| request.queued }).to eq(expected.first(6) + [ 1005.0, 1005.0 ])
  end

  it "uses the intervals the server asks for" do
    expect(due_within(agents(hosts: 10, intervals: { "heartbeat" => 120, "poll" => 60, "inventory" => nil }), 900).map(&:first).tally).to include("heartbeat" => 75, "poll" => 150, "inventory" => 10)
  end

  it "has as many requests in flight as are due in a second, and at least 24" do
    expect(agents.in_flight).to eq(24)
    expect(agents(hosts: 10_000).in_flight).to eq(213)
  end

  it "starts from the agent's own intervals" do
    config = Rails.root.join("../agent/src/config.rs").read
    defaults = config.scan(/name: "(\w+)",.*?default_interval: ([\d_]+),/m).to_h.transform_values { |seconds| seconds.delete("_").to_i }
    expect(described_class::INTERVALS).to include("heartbeat" => defaults.fetch("heartbeat"), "inventory" => defaults.fetch("inventory"), "config" => defaults.fetch("config_report"))
  end

  describe "a request" do
    let(:connection) { instance_double(Net::HTTP) }
    let(:sent) { [] }

    before do
      allow(Net::HTTP).to receive(:new).and_return(connection)
      %i[ipaddr= use_ssl= ca_file= open_timeout= read_timeout= write_timeout= ssl_timeout= max_retries=].each { |setting| allow(connection).to receive(setting) }
      allow(connection).to receive(:start).and_yield(connection)
      allow(connection).to receive(:request) { |request| sent << request; now[0] += 0.2; Net::HTTPOK.new("1.1", "200", "OK") }
    end

    it "goes over HTTPS to this container's own loopback, on a connection of its own, as its host" do
      agents.send_one("heartbeat", 7, request(1000.0))
      expect(Net::HTTP).to have_received(:new).with("vm.example.com", 3443, nil)
      expect(connection).to have_received(:ipaddr=).with("127.0.0.1")
      expect(connection).to have_received(:use_ssl=).with(true)
      expect(connection).to have_received(:ca_file=).with("#{dir}/certificate.pem")
      expect([ sent.sole.path, sent.sole["Authorization"], sent.sole["Connection"], JSON.parse(sent.sole.body) ]).to eq([ "/api/v1/heartbeat", "Bearer fb_0000000007.s-0000000007", "close", { "kind" => "heartbeat" } ])
      expect(numbers).to have_received(:over).with(request(1000.0), 1000.2, true)
    end

    it "is compressed when it lists packages" do
      agents.send_one("packages", 2, request(1000.0))
      expect(sent.sole["Content-Encoding"]).to eq("gzip")
      expect(JSON.parse(Zlib.gunzip(sent.sole.body))).to eq("kind" => "packages", "ubuntu" => true)
      agents.send_one("packages", 101, request(1000.2)) # light data: past the first 100, hosts have none
      expect([ sent.last.path, JSON.parse(Zlib.gunzip(sent.last.body)) ]).to eq([ "/api/v1/reports/packages", { "kind" => "no_packages" } ])
    end

    it "is dropped when it could not be sent within 10 seconds of when it was due" do
      agents.send_one("poll", 1, request(990.0))
      expect(sent.size).to eq(1)
      agents.send_one("poll", 1, request(990.0))
      expect(sent.size).to eq(1)
      expect(numbers).to have_received(:over).with(anything, anything, false)
    end

    it "counts as not answered when it fails or is refused" do
      [ Errno::ECONNREFUSED, Net::ReadTimeout, OpenSSL::SSL::SSLError, EOFError ].each do |error|
        allow(connection).to receive(:start).and_raise(error)
        agents.send_one("poll", 1, request(now.first))
      end
      allow(connection).to receive(:start).and_return(false)
      agents.send_one("poll", 1, request(now.first))
      expect(numbers).to have_received(:over).with(anything, anything, false).exactly(5).times
    end
  end

  it "fills in what is a host's own" do
    bodies["inventory"]["debian"] = { "report_id" => "x", "collected_at" => "x", "agent_time" => "x", "hostname" => "x", "machine_id" => "x", "os" => 1 }
    first, second = Array.new(2) { agents.body("inventory", 3) }
    expect(first).to include("hostname" => "sim-0000003.example.lan", "machine_id" => Digest::SHA256.hexdigest("m 3")[0, 32], "os" => 1)
    expect(first["report_id"]).to match(/\A\h{8}-/).and not_eq(second["report_id"])
    expect(Time.iso8601(first["collected_at"])).to be_within(1.minute).of(Time.current)
    expect(Time.iso8601(first["agent_time"])).to be_within(1.minute).of(Time.current)
    expect(bodies["inventory"]["debian"]["hostname"]).to eq("x")
  end

  RSpec::Matchers.define_negated_matcher :not_eq, :eq

  it "waits for the server, then sends each request when it is due and writes the numbers down" do
    agents = agents(hosts: 6_000)
    allow(agents).to receive(:clock).and_call_original
    stub_const("#{described_class}::WRITE_EVERY", 0.05)
    tries = 0
    allow(TCPSocket).to receive(:new).with("127.0.0.1", 3443) { (tries += 1) == 1 ? raise(Errno::ECONNREFUSED) : instance_double(TCPSocket, close: nil) }
    allow(agents).to receive(:post).and_return(true)
    before = Thread.list
    abort_before = Thread.abort_on_exception
    runner = Thread.new { agents.run }
    sleep 1
    (Thread.list - before).each(&:kill)
    runner.join
    Thread.abort_on_exception = abort_before
    expect(tries).to eq(2)
    expect(numbers).to have_received(:over).at_least(20).times
    expect(JSON.parse(File.read("#{dir}/numbers.json"))).to eq("requests_due" => 6.0)
  end

  it "does not mind that the numbers cannot be written" do
    allow(File).to receive(:write).and_raise(Errno::ENOSPC)
    expect(agents.send(:write)).to be_nil
  end
end
