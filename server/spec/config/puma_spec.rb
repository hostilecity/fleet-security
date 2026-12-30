require "rails_helper"

# Puma refuses a request body over http_content_length_limit, chunked or not, before Rails sees it. The limit
# is the largest release upload, so an upload is never refused by Puma first, and nothing larger is ever
# buffered (review of #74).
RSpec.describe "config/puma.rb" do
  it "limits request bodies to the largest release upload" do
    puma = Rails.root.join("config/puma.rb").read
    expect(Integer(puma[/^http_content_length_limit (\S+)$/, 1].delete("_"))).to eq(AgentReleasesController::MAX_UPLOAD_BYTES)
  end

  # #677: Solid Queue inside Puma is told to stop only once the requests have ended, so they must not hold that up. Puma adds
  # up to 6 s, and Solid Queue 5: together well within the 30 s before Docker kills the container and its jobs.
  it "ends the requests that hold up a stop" do
    options = Puma::Configuration.new({ config_files: [ Rails.root.join("config/puma.rb").to_s ] }, {}, ENV).tap(&:clamp).options
    expect(options[:force_shutdown_after]).to eq(5)
    expect(SolidQueue.shutdown_timeout).to eq(5.seconds)
    expect(Rails.root.join("../ops/deploy/deploy.sh").read).to match(/^stop_seconds=30$/)
  end

  # #535: Solid Queue's plugin forks its processes from Puma's main process, which has the app in single mode (0) and,
  # because Puma then preloads it, with 2 workers or more. With 1 it has not, and no background job runs.
  describe "with Solid Queue inside Puma" do
    def options(web_concurrency, in_puma: "1", processors: 4)
      allow(Concurrent).to receive(:available_processor_count).and_return(processors)
      settings = { "WEB_CONCURRENCY" => web_concurrency, "SOLID_QUEUE_IN_PUMA" => in_puma }
      stub_const("ENV", ENV.to_h.merge(settings).compact)
      Puma::Configuration.new({ config_files: [ Rails.root.join("config/puma.rb").to_s ] }, {}, ENV).tap(&:clamp).options
    end

    it "never runs one worker, which would start no job process" do
      expect([ nil, "", "  ", "0", "1", " 1 ", "2", "5" ].map { |count| options(count)[:workers] }).to eq([ 0, 0, 0, 0, 0, 0, 2, 5 ])
      expect([ 1, 2, 4 ].map { |processors| options("auto", processors:)[:workers] }).to eq([ 0, 2, 4 ])
    end

    it "has the app in the main process of a cluster" do
      expect(options("2")[:preload_app]).to be(true)
    end

    it "leaves the number to Puma when jobs have their own container" do
      expect([ nil, "1", "2" ].map { |count| options(count, in_puma: nil)[:workers] }).to eq([ 0, 1, 2 ])
    end

    # #677: the first interrupt reached a supervisor that was just forked and had no handler of its own yet.
    it "interrupts a supervisor again that did not take the first interrupt" do
      options(nil)
      ready, started = IO.pipe
      supervisor = fork do
        interrupts = 0
        trap(:INT) { exit!(0) if (interrupts += 1) == 2 }
        started.close
        sleep
      end
      started.close
      ready.read
      waits = []
      plugin = Puma::Plugins.find("solid_queue").new
      allow(plugin).to receive_messages(solid_queue_pid: supervisor, log: nil)
      allow(plugin).to receive(:sleep) { |seconds| waits << seconds; Kernel.sleep(0.2) }

      Timeout.timeout(10) { plugin.send(:stop_solid_queue_fork) }

      expect(waits.uniq).to eq([ 8 ])
      expect { Process.wait(supervisor) }.to raise_error(Errno::ECHILD) # it has ended
    ensure
      Process.kill(:KILL, supervisor) rescue nil
    end

    it "refuses what Puma refuses" do
      expect { options("many") }.to raise_error(ArgumentError)
    end
  end

  # FR-S.8, ADR 0039: the load test's socket. Whatever its folder is like, Puma must start.
  describe "with load testing on" do
    let(:dir) { Dir.mktmpdir }
    let(:socket) { File.join(dir, "app.sock") }
    let(:tcp) { options(nil)[:binds].sole } # [::] where there is IPv6

    after do
      FileUtils.chmod_R(0o755, dir)
      FileUtils.rm_rf(dir)
    end

    def options(path = socket)
      stub_const("ENV", ENV.to_h.except("SOLID_QUEUE_IN_PUMA", "WEB_CONCURRENCY", "PORT").merge("LOAD_TEST_SOCKET" => path).compact)
      Puma::Configuration.new({ config_files: [ Rails.root.join("config/puma.rb").to_s ] }, {}, ENV).tap(&:clamp).options
    end

    it "listens on the socket too, and only then" do
      expect(options[:binds]).to contain_exactly(tcp, "unix://#{socket}")
      expect(tcp).to start_with("tcp://").and end_with(":3000")
      expect(options("")[:binds]).to eq([ tcp ])
      expect(Dir.children(dir)).to be_empty
    end

    it "clears away what is there and is no socket" do
      [ -> { FileUtils.mkdir_p(File.join(socket, "x")) }, -> { File.write(socket, "x") }, -> { File.symlink("/nowhere", socket) },
        -> { FileUtils.mkdir_p("#{socket}.try/x") } ].each do |obstacle|
        obstacle.call
        expect(options[:binds]).to include("unix://#{socket}")
        expect(Dir.children(dir)).to be_empty
      end
    end

    it "clears away a link to a socket that is in use, on which Puma would end" do
      other = UNIXServer.new(File.join(dir, "other.sock"))
      File.symlink(other.path, socket)
      expect(options[:binds]).to include("unix://#{socket}")
      expect(Dir.children(dir)).to eq([ "other.sock" ])
    ensure
      other&.close
    end

    it "starts without the socket, with a warning, when it cannot be made" do
      cannot = lambda do |path, error|
        expected = [ tcp ]
        binds = nil
        expect { binds = options(path)[:binds] }.to output("[load test] no check-in socket, so load testing does not work until the next deploy: #{error}\n").to_stderr
        expect(binds).to eq(expected)
      end
      cannot.(File.join(dir, "missing", "app.sock"), "Errno::ENOENT")
      cannot.(File.join(dir, "x" * 200), "ArgumentError") # longer than a socket's path may be
      { "Errno::EACCES" => Errno::EACCES, "Errno::ENOSPC" => Errno::ENOSPC }.each do |name, error|
        allow(UNIXServer).to receive(:new).and_raise(error)
        cannot.(socket, name)
      end
    end

    # A real Puma with the file's own settings, on the socket and on a TCP port.
    describe "a running server" do
      def serving(app)
        settings = options
        settings[:log_writer] = Puma::LogWriter.null
        server = Puma::Server.new(app, nil, settings)
        server.add_unix_listener(socket)
        port = server.add_tcp_listener("127.0.0.1", 0).addr[1]
        server.run
        yield port
      ensure
        server&.stop(true)
      end

      # Sends what it can: the server may close the connection before it has read everything.
      def answer(connection, head, body)
        connection.write("POST /load-test/check-in HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n#{head}\r\n\r\n")
        begin
          connection.write(body)
        rescue SystemCallError
          nil
        end
        connection.gets.to_s[/\d{3}/]
      ensure
        connection.close
      end

      it "takes at most 16 KB in a request on the socket, and as much as before elsewhere" do
        read = Thread::Queue.new
        serving(->(env) { read << env["rack.input"].read.bytesize; [ 200, {}, [] ] }) do |port|
          length = ->(bytes) { [ "Content-Length: #{bytes}", "x" * bytes ] }
          expect(answer(UNIXSocket.new(socket), *length.(16_384))).to eq("200")
          expect(answer(UNIXSocket.new(socket), *length.(16_385))).to eq("413")
          expect(answer(UNIXSocket.new(socket), "Content-Length: 60000000", "")).to eq("413") # nothing of the body was sent
          expect(answer(UNIXSocket.new(socket), "Transfer-Encoding: chunked", "5000\r\n#{'x' * 0x5000}\r\n0\r\n\r\n")).to eq("413")
          expect(answer(TCPSocket.new("127.0.0.1", port), *length.(1_000_000))).to eq("200")
          expect(Array.new(read.size) { read.pop }).to eq([ 16_384, 1_000_000 ])
        end
      end

      it "tells the two apart: the check-in is on the socket only, and nothing else is" do
        require Rails.root.join("lib/load_test/supervisor").to_s
        supervisor = LoadTest::Supervisor.new(socket:, output: StringIO.new)
        allow(supervisor).to receive(:report).and_return({})
        serving(HostSeparation.new(->(_env) { [ 200, {}, [ '{"command":"wait"}' ] ] })) do |port|
          expect(supervisor.check_in).to eq("command" => "wait")
          expect(answer(TCPSocket.new("127.0.0.1", port), "Content-Length: 0", "")).to eq("404")
          client = UNIXSocket.new(socket)
          client.write("GET /up HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-Host: localhost\r\nConnection: close\r\n\r\n")
          expect(client.read).to start_with("HTTP/1.1 404")
          client.close
        end
      end
    end
  end
end
