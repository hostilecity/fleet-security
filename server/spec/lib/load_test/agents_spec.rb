require "rails_helper"
require Rails.root.join("lib/load_test/agents").to_s
require Rails.root.join("lib/load_test/reports").to_s

# The simulated agents (LT-HERD): what each host sends, and that it goes on. When is AgentLoop's; the whole runs in Deploy CI.
RSpec.describe LoadTest::Agents do
  let(:dir) { Dir.mktmpdir }
  let(:numbers) { LoadTest::AgentNumbers.new(clock: -> { now.first }) }
  let(:now) { [ 1000.0 ] }
  let(:answers) { Hash.new(LoadTest::AgentClient::Answer.new(status: 200, headers: { "etag" => "\"1\"" }, body: "")) }
  let(:sent) { [] }
  let(:client) do
    instance_double(LoadTest::AgentClient, wait: nil).tap do |client|
      allow(client).to receive(:call) { |method, path, headers, body, &turn| turn.call(-> { }, -> { 0 }); sent << [ method, path, headers, body ]; now[0] += 0.2; answers[path] }
    end
  end
  let(:bodies) { %w[heartbeat inventory poll config packages no_packages].index_with { |kind| { "debian" => { "kind" => kind }, "ubuntu" => { "kind" => kind, "ubuntu" => true } } } }
  let(:input) { { "bodies" => bodies, "distributions" => %w[debian ubuntu], "package_hosts" => 100, "hostname" => "sim-%07d.example.lan", "machine" => "m %d", "credential" => "fb_%010d.s-%010d" } }

  before do |example|
    stub_const("LoadTest::Paths::NUMBERS", "#{dir}/numbers.json")
    stub_const("#{described_class}::CHANGES_A_DAY", {}) unless example.metadata[:changes] # these bodies have nothing to change
  end

  after { FileUtils.rm_rf(dir) }

  def begun(hosts: 3, arrival: "gradual", intervals: {})
    described_class.new(hosts:, arrival:, seed: 7, intervals:, input:, client:, numbers:).tap do |agents|
      allow(agents).to receive(:clock) { now.first }
      agents.begin!(now.first)
    end
  end

  # Every request for so many seconds, one after the other: when each was due, and its loop.
  def play(agents, seconds)
    loops = agents.instance_variable_get(:@loops)
    list = []
    while loops.first.due < 1000 + seconds
      one = loops.shift
      list << [ one.due, one.kind, one.number ]
      now[0] = [ now.first, one.due ].max
      allow(client).to receive(:call) { |_, path, *| answers[path] } # at once
      agents.perform(one)
    end
    list
  end

  it "has every host online within an interval, and sends as much as real agents do, not evenly" do
    list = play(begun(hosts: 300), 3600)
    beats = list.select { |_, kind, _| kind == "heartbeat" }
    expect(beats.take_while { |due, _, _| due < 1060 }.map(&:last).uniq.size).to eq(300)
    counts = list.map { |_, kind, _| kind }.tally
    # An interval is 5% shorter on average.
    expect(counts["heartbeat"]).to be_within(300).of(300 * 60 / 0.95)
    expect(counts["inventory"]).to be_within(60).of(300 * 4 / 0.95)
    expect(counts["poll"]).to eq(300 * 12)
    expect(counts["config"] + counts["packages"]).to be_within(35).of(100)
    each_second = list.map { |due, _, _| due.floor }.tally.values_at(*1000...4600).map(&:to_i)
    expect(each_second.max).to be > 12 # of about 6.7
    expect(list.map(&:first)).to eq(list.map(&:first).sort)
  end

  it "sends every host's heartbeat and poll at once after a power cut" do
    list = play(begun(hosts: 300, arrival: "together"), 1)
    expect(list.first(300).map { |_, kind, number| [ kind, number ] }).to eq((1..300).map { |number| [ "heartbeat", number ] })
    expect(list.count { |due, kind, _| kind == "poll" && due == 1000 }).to eq(300)
  end

  it "uses the intervals the server asks for, or the agent's own" do
    list = play(begun(hosts: 10, intervals: { "heartbeat" => 120, "poll" => 60, "inventory" => nil }), 900)
    expect(list.map { |_, kind, _| kind }.tally).to include("heartbeat" => be_between(75, 85), "poll" => 150, "inventory" => be_between(10, 12))
    config = Rails.root.join("../agent/src/config.rs").read
    defaults = config.scan(/name: "(\w+)",.*?default_interval: ([\d_]+),/m).to_h.transform_values { |seconds| seconds.delete("_").to_i }
    expect(described_class::INTERVALS).to include("heartbeat" => defaults.fetch("heartbeat"), "inventory" => defaults.fetch("inventory"), "config" => defaults.fetch("config_report"))
    expect(Rails.root.join("../agent/src/report/config.rs").read).to include("MANIFEST_PATH: &str = \"#{described_class::MANIFEST}\"")
  end

  describe "a turn" do
    def turn(agents, kind, number = 1)
      loops = agents.instance_variable_get(:@loops)
      agents.perform(loops.delete(loops.find { |one| one.kind == kind && one.number == number }))
      sent.last
    end

    it "is one request as its host, counted from when it was due" do
      agents = begun
      due = agents.instance_variable_get(:@loops).find { |one| one.kind == "heartbeat" && one.number == 2 }.due
      now[0] = due + 1
      expect(turn(agents, "heartbeat", 2)).to eq([ "POST", "/api/v1/heartbeat", { "Content-Type" => "application/json", "Authorization" => "Bearer fb_0000000002.s-0000000002" }, '{"kind":"heartbeat","ubuntu":true}' ])
      expect(numbers.figures(now.first)).to include(response_ms: 1200)
      expect(agents.instance_variable_get(:@loops).count { |one| one.kind == "heartbeat" }).to eq(3) # it goes on
    end

    it "asks what a configuration report must have first, again only whether that changed, and sends none without it" do
      agents = begun
      turn(agents, "config")
      expect(sent.map { |method, path, headers, _| [ method, path, headers["If-None-Match"] ] }).to eq([ [ "GET", "/api/v1/manifest/config", nil ], [ "POST", "/api/v1/reports/config", nil ] ])
      answers["/api/v1/manifest/config"] = LoadTest::AgentClient::Answer.new(status: 304, headers: {}, body: "")
      turn(agents, "config")
      expect(sent[2][2]).to include("If-None-Match" => "\"1\"")
      expect(sent.size).to eq(4)
      answers["/api/v1/manifest/config"] = LoadTest::AgentClient::NONE
      turn(agents, "config") # it goes by what it was told before
      expect(sent.size).to eq(6)
      turn(agents, "config", 2) # and without that it waits
      expect(sent.size).to eq(7)
      expect(agents.instance_variable_get(:@loops).find { |one| one.kind == "config" && one.number == 2 }.due).to be <= now.first + 5
    end

    it "sends a configuration report that was not taken again without asking first" do
      agents = begun
      answers["/api/v1/reports/config"] = LoadTest::AgentClient::NONE
      2.times { turn(agents, "config") }
      expect(sent.map(&:first)).to eq(%w[GET POST POST])
    end

    it "sends a report again with the same id when it was not taken" do
      bodies["inventory"]["debian"] = { "report_id" => "x" }
      answers["/api/v1/reports/inventory"] = LoadTest::AgentClient::NONE
      agents = begun
      first, second = Array.new(2) { turn(agents, "inventory").last }
      expect(first).to eq(second)
      answers.delete("/api/v1/reports/inventory")
      turn(agents, "inventory")
      expect(turn(agents, "inventory").last).not_to eq(first)
      expect(numbers.figures(now.first)).to include(requests_answered: be < numbers.figures(now.first)[:requests_due])
    end

    it "compresses a list of packages, and has none for the hosts without" do
      input["package_hosts"] = 2
      agents = begun
      _, path, headers, body = turn(agents, "packages", 2)
      expect([ path, headers["Content-Encoding"], JSON.parse(Zlib.gunzip(body)) ]).to eq([ "/api/v1/reports/packages", "gzip", { "kind" => "packages", "ubuntu" => true } ])
      expect(JSON.parse(Zlib.gunzip(turn(agents, "packages", 3).last))).to eq("kind" => "no_packages")
    end
  end

  it "fills in what is a host's own" do
    bodies["inventory"]["debian"] = { "report_id" => "x", "collected_at" => "x", "agent_time" => "x", "hostname" => "x", "machine_id" => "x", "os" => 1 }
    agents = begun
    first, second = Array.new(2) { agents.body("inventory", 3) }
    expect(first).to include("hostname" => "sim-0000003.example.lan", "machine_id" => Digest::SHA256.hexdigest("m 3")[0, 32], "os" => 1)
    expect(first["report_id"]).to match(/\A\h{8}-/).and not_eq(second["report_id"])
    expect(Time.iso8601(first["collected_at"])).to be_within(1.minute).of(Time.current)
    expect(Time.iso8601(first["agent_time"])).to be_within(1.minute).of(Time.current)
    expect(bodies["inventory"]["debian"]["hostname"]).to eq("x")
  end

  # The same as the simulator's and the benchmark's own changes, which the server's specs use.
  it "changes what is new in a report as the fill's own reports change" do
    reports = LoadTest::Reports.new({ ubuntu_share: 50, pro_share: 10 }, "sim")
    numbers = { debian: 1, ubuntu: 2 }
    input.merge!(JSON.parse(JSON.generate(LoadTest::Reports.changes)), "package_hosts" => 2)
    bodies.replace(%w[inventory config packages].index_with { |kind| numbers.keys.to_h { |distribution| [ distribution.to_s, JSON.parse(JSON.generate(reports.public_send(kind, 1, distribution:))) ] } })
    agents = begun
    numbers.each do |distribution, number|
      [ 1, 7, 30, 40 ].each { |generation| expect(agents.body("packages", number, generation)["packages"]).to eq(FleetSimulator::Phase2.packages(generation, distribution:)) }
      memory = bodies["inventory"][distribution.to_s]["memory_total_bytes"]
      expect(agents.body("inventory", number, 2)["memory_total_bytes"]).to eq(memory + 2.gigabytes)
      expect((0..2).map { |generation| agents.body("config", number, generation)["facts"]["sshd.permitrootlogin"]["value"] }).to eq(%w[prohibit-password no prohibit-password])
      expect(bodies["inventory"][distribution.to_s]["memory_total_bytes"]).to eq(memory)
    end
  end

  it "has something new as often as a real fleet", :changes do
    agents = begun(hosts: 1)
    changes = agents.instance_variable_get(:@loops).to_h { |one| [ one.kind, one.instance_variable_get(:@changes) ] }
    expect(changes).to match("heartbeat" => 0, "poll" => 0, "inventory" => be_within(0.0001).of(1 / 96.0), "config" => be_within(0.0001).of(1 / 28.0), "packages" => be_within(0.0001).of(3 / 28.0))
  end

  RSpec::Matchers.define_negated_matcher :not_eq, :eq

  it "waits for the server, then sends each request when it is due and writes the numbers down" do
    agents = described_class.new(hosts: 60, arrival: "together", seed: 7, intervals: { "heartbeat" => 0.3 }, input:, client:, numbers:)
    stub_const("#{described_class}::WRITE_EVERY", 0.05)
    lock = Mutex.new
    allow(client).to receive(:call) { |_, path, *| lock.synchronize { sent << path }; answers[path] }
    before = Thread.list
    abort_before = Thread.abort_on_exception
    runner = Thread.new { agents.run }
    sleep 1
    (Thread.list - before).each(&:kill)
    runner.join
    Thread.abort_on_exception = abort_before
    expect(client).to have_received(:wait).once
    expect(sent.count("/api/v1/tasks/poll")).to eq(60)
    expect(sent.count("/api/v1/heartbeat")).to be_between(120, 300)
    expect(JSON.parse(File.read("#{dir}/numbers.json"))).to include("behind" => false, "requests_due" => be > 100)
  end

  # Two places, and a server that answers when it is told to.
  it "has no more requests open than it has places, and one that waits for a place waits for the server" do
    stub_const("#{described_class}::OPEN", 2)
    agents = begun
    answer = Thread::Queue.new
    lock = Mutex.new
    allow(client).to receive(:call) { |_, path, *| lock.synchronize { sent << path }; answer.pop; answers[path] }
    loops = agents.instance_variable_get(:@loops)
    due = loops.select { |one| one.kind == "heartbeat" }.each { |one| loops.delete(one) }
    now[0] = due.map(&:due).max
    due.each { |one| agents.come(one) }
    Timeout.timeout(5) { sleep 0.01 until sent.size == 2 }
    sleep 0.05
    expect(sent.size).to eq(2)
    now[0] += 3
    expect(numbers.figures(now.first)).to include(behind: true, requests_answered: 0.0)
    waited = numbers.instance_variable_get(:@requests).last
    before = waited.agents
    3.times { answer << true }
    Timeout.timeout(5) { sleep 0.01 until loops.count { |one| one.kind == "heartbeat" } == 3 && agents.instance_variable_get(:@open).zero? }
    expect(sent.size).to eq(3)
    expect(waited.agents).to be_within(0.001).of(before)
  end

  it "does not mind that the numbers cannot be written" do
    allow(File).to receive(:write).and_raise(Errno::ENOSPC)
    expect(begun.send(:write)).to be_nil
  end
end
