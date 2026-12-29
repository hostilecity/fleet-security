require "rails_helper"
require Rails.root.join("lib/load_test/supervisor").to_s
require Rails.root.join("lib/load_test/watchdog").to_s

# What the load test's container runs (FR-S.8, ADR 0039). Its container, a real PostgreSQL and every way to end a test are
# Deploy CI's to check (ops/test/load-test-deploy.sh).
RSpec.describe LoadTest::Supervisor do
  let(:dir) { Dir.mktmpdir }
  let(:socket) { File.join(dir, "app.sock") }
  let(:output) { StringIO.new }
  let(:left) { [] }
  let(:supervisor) { described_class.new(socket:, output:, leave: -> { left << :exit; throw :exit }) }
  let(:data) { LoadTest::Paths::DATA }
  let(:ended_file) { LoadTest::Paths::ENDED }
  let(:copy) { instance_double(LoadTest::Copy, start: nil, filled: nil, ended: nil, hosts_done: 40, hosts_seconds: 12, answered: nil, numbers: { hosts_online: 290, requests_due: 6.0, requests_answered: 6.0, own_limit: false, behind: false, agents_seconds: 90 }, last_lines: [ "PANIC: no space" ]) }
  let(:run) { { "id" => 7, "hosts" => 300, "data" => "realistic", "minutes" => 60, "arrival" => "gradual", "seed" => 9 } }
  let(:now) { [ 1_000.0 ] }
  let(:in_time) { instance_double(Process::Status, signaled?: false, exitstatus: 1) } # du says 1 when files went meanwhile
  let(:too_late) { instance_double(Process::Status, signaled?: false, exitstatus: 137) }
  let(:disk) { { free: 64 * LoadTest::Limits::GB } }

  before do |example|
    stub_const("LoadTest::Paths::DATA", File.join(dir, "load-test"))
    { PROGRESS: "progress.json", SAID: "said", ANSWER: "answer-ms" }.each { |name, file| stub_const("LoadTest::Paths::#{name}", File.join(dir, "load-test", file)) } unless example.metadata[:real_paths]
    stub_const("LoadTest::Paths::ENDED", File.join(dir, "ended.json"))
    stub_const("LoadTest::Paths::PAGES", File.join(dir, "copy.sock"))
    stub_const("ENV", ENV.to_h.merge("LOAD_TEST_DEPLOY_CORES" => "4", "LOAD_TEST_DEPLOY_MEMORY_MB" => "16000", "LOAD_TEST_LIMIT_MB" => "8000"))
    limited = [ "timeout", "--signal=KILL", "5" ]
    allow(Open3).to receive(:capture2).with(*limited, "df", "-B1", "--output=size,avail", "/data", err: File::NULL) { [ "1B-blocks Avail\n #{100 * LoadTest::Limits::GB} #{disk[:free]}\n", in_time ] }
    allow(Open3).to receive(:capture2).with(*limited, "du", "-s", "--block-size=1", LoadTest::Paths::DATA, err: File::NULL) { [ "5000\t/x\n", disk[:du] || in_time ] }
    allow(LoadTest::Copy).to receive(:new).with(hosts: 300, data: "realistic", arrival: "gradual", seed: 9, server: { "web_processes" => 2 }).and_return(copy)
    allow(supervisor).to receive(:networks).and_return([])
    allow(supervisor).to receive(:clock) { now.first }
  end

  after { FileUtils.rm_rf(dir) }

  # An app that answers each check-in with the next of these: a hash as JSON, or a string as it is. Yields what it was sent.
  def app_answering(*answers)
    server = UNIXServer.new(socket)
    received = []
    thread = Thread.new do
      answers.each do |answer|
        client = server.accept
        head = client.gets("\r\n\r\n")
        received << [ head, client.read(head[/content-length: (\d+)/i, 1].to_i) ]
        client.write(answer.is_a?(Hash) ? http("200 OK", answer.to_json) : answer)
        client.close
      end
    end
    yield received
  ensure
    thread&.kill&.join
    server&.close
    FileUtils.rm_f(socket)
  end

  def http(status, body) = "HTTP/1.1 #{status}\r\ncontent-length: #{body.bytesize}\r\nconnection: close\r\n\r\n#{body}"

  def told(minutes: 60, id: 7) = { command: "run", run: run.merge("minutes" => minutes, "id" => id), server: { "web_processes" => 2 } }

  # A supervisor that runs the test, having heard of it in one check-in.
  # What the fill writes down.
  def set_up(**progress)
    FileUtils.mkdir_p(data)
    LoadTest::SetupProgress.write(progress)
  end

  def in_test
    app_answering(told) { supervisor.turn }
    expect(copy).to have_received(:start)
  end

  # Runs turns until it exits. True when it did.
  def exits?(turns = 1) = catch(:exit) { turns.times { supervisor.turn }; return false } || true

  def written = JSON.parse(File.read(ended_file))

  describe "with no test" do
    it "deletes what a test left before it does anything else, then checks in every 5 seconds" do
      FileUtils.mkdir_p(File.join(data, "postgresql"))
      did = []
      allow(supervisor).to receive(:turn) { did << File.exist?(data) }
      allow(supervisor).to receive(:sleep) { |seconds| did << seconds; throw :enough if did.size == 4 }
      catch(:enough) { supervisor.run }
      expect(did).to eq([ false, 5, false, 5 ])
    end

    it "shows the watchdog that it goes on, before every turn" do
      watchdog = instance_double(LoadTest::Watchdog, beat: nil)
      did = []
      allow(watchdog).to receive(:beat) { did << :beat }
      watched = described_class.new(socket:, output:, watchdog:)
      allow(watched).to receive(:turn) { did << :turn }
      allow(watched).to receive(:sleep) { throw :enough if did.size == 4 }
      catch(:enough) { watched.run }
      expect(did).to eq(%i[beat turn beat turn])
    end

    it "kills a tool that hangs" do
      allow(Open3).to receive(:capture2).and_call_original
      stub_const("LoadTest::Supervisor::TOOL_SECONDS", 1)
      expect { supervisor.send(:ask, "sleep", "30") }.to raise_error(LoadTest::Supervisor::DiskTooSlow)
      expect(supervisor.send(:ask, "echo", "5")).to eq("5\n")
    end

    it "does not answer for the disk when that is stuck, and goes on" do
      FileUtils.mkdir_p(data)
      allow(FileUtils).to receive(:rm_rf).and_call_original
      allow(FileUtils).to receive(:rm_rf).with(data)
      supervisor.send(:clean_up)
      disk[:du] = too_late
      expect(supervisor.turn).to be_nil
      expect(output.string).to include("no answer from the app: LoadTest::Supervisor::DiskTooSlow du")
      allow(FileUtils).to receive(:rm_rf).and_call_original
    end

    it "sends the server's size, which the app accepts" do
      allow(Socket).to receive(:gethostname).and_return("0123456789ab")
      app_answering({ command: "wait" }) do |received|
        expect(supervisor.check_in).to eq("command" => "wait")
        head, body = received.first
        expect(head).to start_with("POST /load-test/check-in HTTP/1.1\r\n").and include("Host: localhost")
        expect(LoadTest::CheckInReport.parse(body)).to include("state" => "ready", "instance" => "0123456789ab", "cores" => Etc.nprocessors, "disk_free_bytes" => disk[:free],
                                                               "deploy_cores" => 4, "deploy_memory_bytes" => 16_000.megabytes, "limit_bytes" => 8_000.megabytes)
        expect(JSON.parse(body)["memory_bytes"]).to be > JSON.parse(body)["memory_free_bytes"]
      end
    end

    it "has no answer without the app, or with a refusal or nonsense, and logs each change once" do
      2.times { expect(supervisor.check_in).to be_nil }
      app_answering(http("503 Service Unavailable", ""), http("200 OK", "<html>"), "nonsense\r\n\r\n", "", {}, {}) do
        4.times { expect(supervisor.check_in).to be_nil }
        2.times { expect(supervisor.check_in).to eq({}) }
      end
      expect(output.string.lines.map { |line| line[/no answer from the app: \S+|the app answers/] })
        .to eq([ "no answer from the app: Errno::ENOENT", "no answer from the app: LoadTest::Supervisor::Refused",
                 "no answer from the app: JSON::ParserError", "no answer from the app: Net::HTTPBadResponse",
                 "no answer from the app: EOFError", "the app answers" ])
    end

    it "starts no test while it has a network, or while the last one is not gone, and tries that again every minute" do
      allow(supervisor).to receive(:networks).and_return([ "eth0" ])
      app_answering(told) { supervisor.turn }
      allow(supervisor).to receive(:networks).and_return([])
      FileUtils.mkdir_p(data)
      allow(FileUtils).to receive(:rm_rf).and_call_original
      allow(FileUtils).to receive(:rm_rf).with(data)
      allow(supervisor).to receive(:sleep) { throw :enough }
      app_answering(told, told, told) do |received|
        catch(:enough) { supervisor.run }
        now[0] += 59
        supervisor.turn
        expect(FileUtils).to have_received(:rm_rf).with(data).once
        expect(JSON.parse(received.last.last)).to include("state" => "leftover", "left_bytes" => 5000)
        expect(LoadTest::Copy).not_to have_received(:new)
        now[0] += 1
        allow(FileUtils).to receive(:rm_rf).and_call_original
        supervisor.turn
        expect(LoadTest::Copy).to have_received(:new)
      end
    end
  end

  describe "a network, which its container must not have" do
    def interface(name, flags: Socket::IFF_UP, addr: nil) = instance_double(Socket::Ifaddr, name:, flags:, addr:)

    def networks(*interfaces)
      allow(supervisor).to receive(:networks).and_call_original
      allow(Socket).to receive(:getifaddrs).and_return([ interface("lo", addr: Addrinfo.ip("127.0.0.1")), *interfaces ])
      supervisor.networks
    end

    it "is any interface but the loopback that is up or has an address" do
      expect(networks).to eq([])
      expect(networks(interface("eth0"), interface("eth0", addr: Addrinfo.ip("192.0.2.1")))).to eq([ "eth0" ])
      expect(networks(interface("eth1", flags: 0, addr: Addrinfo.ip("192.0.2.1")))).to eq([ "eth1" ])
      expect(networks(interface("tunl0", flags: 0))).to eq([])
    end

    it "is reported" do
      networks(interface("eth0"))
      expect(supervisor.report[:state]).to eq("network")
    end
  end

  RSpec::Matchers.define_negated_matcher :not_include, :include

  describe "a test" do
    it "is reported every 2 seconds, with how fast the app answers" do
      in_test
      allow(copy).to receive(:filled).and_return(nil, nil, true)
      app_answering(told, told) do |received|
        expect(exits?(1)).to be(false)
        expect(LoadTest::CheckInReport.parse(received.first.last)).to include("state" => "setting_up", "run" => 7, "hosts_done" => 40, "disk_used_bytes" => 5000, "answer_ms" => 0).and not_include("hosts_online")
      end
      expect(copy).to have_received(:answered).with(0).at_least(:once)
      allow(copy).to receive(:filled).and_return(true)
      expect(supervisor.report).to include(state: "running", hosts_online: 290, requests_due: 6.0)
      expect(LoadTest::CheckInReport.parse(supervisor.report.to_json)).to include("requests_due" => 6.0)
      allow(supervisor).to receive(:clean_up)
      allow(supervisor).to receive(:turn)
      allow(supervisor).to receive(:sleep) { |seconds| expect(seconds).to eq(2); throw :enough }
      catch(:enough) { supervisor.run }
    end

    it "does not mind that the note on the app's speed cannot be written" do
      in_test
      allow(copy).to receive(:answered).and_raise(Errno::ENOSPC)
      app_answering(told) { expect(exits?).to be(false) }
    end

    it "ends when the app says so: the last check-in and the file say why, and it exits" do
      in_test
      app_answering({ command: "stop", reason: "operator" }, { command: "stop", reason: "operator" }) do |received|
        expect(exits?).to be(true)
        expect(JSON.parse(received.last.last)["ended"]).to include("run" => 7, "reason" => "operator", "hosts_done" => 40, "disk_used_bytes" => 5000, "at" => be_within(5).of(Time.now.to_i))
        expect(LoadTest::CheckInReport.parse(received.last.last)).to be_present
      end
      expect(File.exist?(ended_file)).to be(false) # the app has it
    end

    it "ends when the app knows of no test, or of another" do
      [ { command: "wait" }, told(id: 8) ].each do |answer|
        other = described_class.new(socket:, output:, leave: -> { throw :exit, :left })
        allow(other).to receive(:networks).and_return([])
        app_answering(told, answer) do
          expect(catch(:exit) { 2.times { other.turn } }).to eq(:left)
        end
        expect(written).to include("run" => 7, "reason" => "interrupted")
      end
    end

    it "ends when PostgreSQL cannot be made" do
      allow(copy).to receive(:start).and_raise(Errno::ENOSPC)
      app_answering(told) { expect(exits?).to be(true) }
      expect(written).to include("reason" => "process")
    end

    it "shows the log's end when one of its processes ended" do
      in_test
      allow(copy).to receive(:ended).and_return(:postgres)
      app_answering(told) { expect(exits?).to be(true) }
      expect(written).to include("reason" => "process")
      expect(output.string).to include("postgres ended by itself:\nPANIC: no space")
    end

    it "ends when the disk's reserve is reached, with the figure" do
      in_test
      disk[:free] = 9 * LoadTest::Limits::GB
      app_answering(told) { expect(exits?).to be(true) }
      expect(written).to include("reason" => "disk", "figure" => 9 * LoadTest::Limits::GB)
    end

    it "ends when the disk does not answer, however timeout says that, also while it asks for the last time" do
      in_test
      disk[:du] = too_late
      app_answering(told) { expect(exits?).to be(true) }
      expect(written).to include("run" => 7, "reason" => "disk_slow")
      [ [ true, nil ], [ false, 124 ], [ false, 137 ] ].each do |signaled, exitstatus|
        disk[:du] = instance_double(Process::Status, signaled?: signaled, exitstatus:)
        expect { supervisor.send(:disk_used) }.to raise_error(LoadTest::Supervisor::DiskTooSlow)
      end
    end

    it "counts its time from the end of the set-up, and the set-up's own from the start" do
      in_test
      now[0] += 599
      app_answering(told) { expect(exits?).to be(false) }
      allow(copy).to receive(:filled).and_return(true)
      app_answering(told) { expect(exits?).to be(false) }
      now[0] += 3_599
      app_answering(told) { expect(exits?).to be(false) }
      now[0] += 1
      app_answering(told) { expect(exits?).to be(true) }
      expect(written).to include("reason" => "time", "figure" => 60)
    end

    it "lets a set-up take as long as it needs while it gets on, and ends one that got no further for 10 minutes" do
      in_test
      6.times do |step|
        set_up(hosts: step, of: 300, batches: step, writing: 1, pausing: 1, pausing_slow: 0)
        app_answering(told) { expect(exits?).to be(false) }
        now[0] += 599
        app_answering(told) { expect(exits?).to be(false) }
      end
      now[0] += 1
      app_answering(told) { expect(exits?).to be(true) }
      expect(written).to include("reason" => "setup_stuck", "figure" => 10)
      expect(output.string).to include("set-up: 5 of 300 hosts made in 5 batches")
    end

    it "ends one that never began" do
      in_test
      now[0] += 600
      app_answering(told) { expect(exits?).to be(true) }
      expect(written).to include("reason" => "setup_stuck", "figure" => 10)
    end

    it "says in its log what the set-up spent its time on, once, when it is done" do
      in_test
      set_up(hosts: 300, of: 300, batches: 30, writing: 40, pausing: 41, pausing_slow: 0)
      app_answering(told) { exits? }
      expect(output.string).not_to include("set-up:")
      allow(copy).to receive(:filled).and_return(true)
      2.times { app_answering(told) { exits? } }
      expect(output.string.scan(/set-up: 300 of 300 hosts/).size).to eq(1)
    end

    # The fill reads what is noted here before and during each pause.
    it "notes a check-in without an answer as the slowest, at once, for the pauses and the log" do
      stub_const("LoadTest::Supervisor::TIMEOUT_IN_TEST", 0.05)
      in_test
      noted = []
      allow(copy).to receive(:answered) { |milliseconds| noted << milliseconds }
      app_answering(told) { exits? }
      expect(noted.last).to be < 50
      allow(supervisor).to receive(:post) { sleep }
      exits?
      expect(noted.last).to eq(50)
      { "HTTP 503" => 50, "HTTP 422" => nil }.each do |answer, note|
        noted.clear
        allow(supervisor).to receive(:post).and_raise(LoadTest::Supervisor::Refused, answer)
        exits?
        expect(noted.last).to eq(note)
      end
      allow(supervisor).to receive(:post).and_raise(Errno::ECONNREFUSED)
      exits?
      expect(noted).to eq([ 50 ])
      allow(copy).to receive(:answered).and_raise(Errno::ENOSPC) # the disk's own rule ends the test
      expect { exits? }.not_to raise_error
    end

    it "takes the time limit for longer than what lengthens the pauses most" do
      expect(LoadTest::Supervisor::TIMEOUT_IN_TEST * 1000).to be > Rails.root.join("lib/load_test/fill.rb").read[/SLOW_ANSWER_MS = (\d+)/, 1].to_i
    end

    it "says so at its next start when it was killed" do
      in_test
      set_up(hosts: 7, of: 300, batches: 1, writing: 1, pausing: 1, pausing_slow: 0)
      supervisor.send(:clean_up)
      expect(output.string).to include("set-up: 7 of 300 hosts")
    end

    it "ends 30 seconds after the last answer, whatever the reason there was none" do
      in_test
      now[0] += 29
      expect(exits?).to be(false)
      now[0] += 1
      expect(exits?).to be(true)
      expect(written).to include("reason" => "unanswered")
    end

    it "ends after three answers in a row that took over a second" do
      in_test
      slow = lambda do |seconds|
        allow(supervisor).to receive(:post) { now[0] += seconds; told.deep_stringify_keys }
        exits?
      end
      expect([ slow.(1.1), slow.(1.1), slow.(1), slow.(1.1), slow.(1.1) ]).to eq([ false ] * 5)
      expect(slow.(1.1)).to be(true)
      expect(output.string).to include("test 7 ends: slow")
    end

    it "counts an answer that takes too long to wait for, or an app still busy with the last, as slow" do
      in_test
      stub_const("LoadTest::Supervisor::TIMEOUT_IN_TEST", 0.05)
      server = UNIXServer.new(socket) # takes connections and never answers, as a stopped app does
      expect(exits?(2)).to be(false)
      server.close
      FileUtils.rm_f(socket)
      app_answering(http("503 Service Unavailable", "")) { expect(exits?).to be(true) }
      expect(written).to include("reason" => "slow")
    end
  end

  # AC-5.2: whatever happens at the end, it exits. Only that is sure to end every process of the test.
  describe "the end" do
    it "comes with a full disk and no app" do
      in_test
      disk[:free] = 0
      allow(File).to receive(:write).and_raise(Errno::ENOSPC)
      asked = 0
      allow(copy).to receive(:hosts_done) { (asked += 1) > 2 ? raise(Errno::EIO) : 40 } # once it is ending
      expect(exits?(2)).to be(true)
      expect(left).to eq([ :exit ])
      expect(File.exist?(ended_file)).to be(false)
    end

    it "is told by the next one's first check-in when nobody heard the last, and only then is the file deleted" do
      File.write(ended_file, { run: 7, reason: "unanswered", at: 1 }.to_json)
      allow(supervisor).to receive(:sleep) { throw :enough }
      catch(:enough) { supervisor.run }
      expect(File.exist?(ended_file)).to be(true)
      app_answering({ command: "wait" }, { command: "wait" }) do |received|
        2.times { supervisor.turn }
        expect(received.map { |_, body| JSON.parse(body)["ended"] }).to eq([ { "run" => 7, "reason" => "unanswered", "at" => 1 }, nil ])
      end
      expect(File.exist?(ended_file)).to be(false)
    end

    it "is forgotten when the app cannot read it, so that the next check-ins are answered" do
      File.write(ended_file, { run: "x" }.to_json)
      allow(supervisor).to receive(:sleep) { throw :enough }
      app_answering(http("422 Unprocessable Content", "")) { catch(:enough) { supervisor.run } }
      expect(File.exist?(ended_file)).to be(false)
      expect(supervisor.report).not_to have_key(:ended)
    end

    it "ignores a file cut short by a full disk" do
      File.write(ended_file, '{"run":')
      File.write("#{ended_file}.new", "")
      allow(supervisor).to receive(:sleep) { throw :enough }
      app_answering({ command: "wait" }) do |received|
        catch(:enough) { supervisor.run }
        expect(JSON.parse(received.sole.last)).not_to have_key("ended")
        expect(File.exist?("#{ended_file}.new")).to be(false)
      end
    end
  end

  it "deletes one fixed folder and the copy's socket, and keeps everything else of a test in that folder", :real_paths do
    folder = Rails.root.join("lib/load_test/paths.rb").read
    expect(folder).to include('DATA = "/data/load-test".freeze', 'PAGES = "/run/load-test/copy/copy.sock".freeze')
    expect([ LoadTest::Paths::POSTGRES, LoadTest::Paths::SOCKETS, LoadTest::Paths::PROGRESS, LoadTest::Paths::SAID, LoadTest::Paths::ANSWER, LoadTest::Copy::LOG, LoadTest::Copy::TEMPORARY ]).to all(start_with("/data/load-test/"))
    expect(folder).not_to include("ENV")
  end
end
