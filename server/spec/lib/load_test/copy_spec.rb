require "rails_helper"
require Rails.root.join("lib/load_test/copy").to_s

# A test's own processes (FR-S.8), with stand-ins for PostgreSQL and the fill. The real ones run in Deploy CI.
RSpec.describe LoadTest::Copy do
  let(:dir) { Dir.mktmpdir }
  let(:copy) { described_class.new(hosts: 300, data: "light", server:, arrival: "together", seed: 9) }
  let(:server) do
    { "web_processes" => 2, "web_threads" => 5, "job_processes" => 1, "job_threads" => 4, "realtime_threads" => 1, "evaluation_threads" => 2, "poll_seconds" => 60,
      "liveness_seconds" => { "online" => 180, "stale" => 900 }, "agent_intervals" => { "heartbeat_seconds" => 120 } }
  end

  before do
    { "Paths::DATA" => "", "Paths::POSTGRES" => "/postgresql", "Paths::SOCKETS" => "/sockets", "Paths::PROGRESS" => "/progress.json", "Paths::ANSWER" => "/answer-ms", "Paths::NUMBERS" => "/numbers.json", "Paths::CERTIFICATE" => "/certificate.pem", "Paths::KEY" => "/key.pem", "Copy::LOG" => "/log",
      "Copy::TEMPORARY" => "/tmp" }.each { |name, path| stub_const("LoadTest::#{name}", "#{dir}#{path}") }
  end

  after { FileUtils.rm_rf(dir) }

  def wait_for
    Timeout.timeout(10) { sleep 0.02 until (value = yield) || value.is_a?(Symbol) }
  end

  it "makes a PostgreSQL that only its own socket reaches, then fills it, with settings of its own" do
    allow(Dir).to receive(:[]).and_call_original
    allow(Dir).to receive(:[]).with("/usr/lib/postgresql/*/bin").and_return([ "/usr/lib/postgresql/16/bin", "/usr/lib/postgresql/17/bin" ])
    allow(copy).to receive(:system) { FileUtils.mkdir_p("#{dir}/postgresql"); File.write("#{dir}/postgresql/postgresql.conf", "port = 5432\n") }
    spawned = []
    allow(Process).to receive(:spawn) { |environment, *command, **options| spawned << [ environment, command, options ]; 1 }
    copy.start

    expect(copy).to have_received(:system).with(copy.settings, "timeout", "--signal=KILL", "20", "/usr/lib/postgresql/17/bin/initdb", "--pgdata=#{dir}/postgresql", "--username=cmdb", "--auth=trust", "--encoding=UTF8",
                                                "--locale=C.UTF-8", "--no-sync", in: File::NULL, %i[out err] => [ "#{dir}/log", "a" ], exception: true)
    expect(File.read("#{dir}/postgresql/postgresql.conf")).to start_with("port = 5432\n").and include("listen_addresses = ''").and include("fsync = off")
    expect(spawned.map { |_, command, _| command }).to eq([ [ "/usr/lib/postgresql/17/bin/postgres", "-D", "#{dir}/postgresql" ], [ Rails.root.join("bin/load-test-fill").to_s, "300", "light" ] ])
    expect(spawned.map(&:last)).to all(eq(chdir: Rails.root.to_s, in: File::NULL, %i[out err] => [ "#{dir}/log", "a" ]))
    expect(File.stat("#{dir}/sockets").mode & 0o777).to eq(0o700)
    expect(File.read("#{dir}/answer-ms")).to eq("0 0")
    expect([ copy.hosts_done, copy.filled ]).to eq([ 0, nil ])
  end

  it "gives them new keys each time, placeholders, and no feed to ask" do
    settings = copy.settings
    expect(settings).to include("LOAD_TEST_COPY" => "1", "PGHOST" => "#{dir}/sockets", "TMPDIR" => "#{dir}/tmp", "GOOGLE_CLIENT_SECRET" => "none", "LOAD_TEST_SOCKET" => nil,
                                "WEB_CONCURRENCY" => "2", "RAILS_MAX_THREADS" => "5", "JOB_CONCURRENCY" => "1", "JOB_THREADS" => "4",
                                "JOB_REALTIME_THREADS" => "1", "EVALUATION_THREADS" => "2")
    expect(JSON.parse(settings["LOAD_TEST_SERVER"])).to eq(server.slice("liveness_seconds", "agent_intervals"))
    expect(described_class.new(hosts: 1, data: "light", server: { "web_processes" => 1 }).settings["WEB_CONCURRENCY"]).to be_nil # Puma's single mode
    expect(settings.values_at("SECRET_KEY_BASE", "FLEET_ENCRYPTION_KEY").map(&:size)).to eq([ 128, 64 ])
    expect(described_class.new(hosts: 1, data: "light", server: {}).settings["SECRET_KEY_BASE"]).not_to eq(settings["SECRET_KEY_BASE"])
    # Every address the app would fetch from by default is emptied.
    feeds = Rails.root.glob("config/initializers/*.rb").flat_map { |file| file.read.scan(/ENV\.fetch\("(FLEET_\w+)", "https:/).flatten }
    expect(feeds).to match_array(described_class::FEEDS)
    expect(settings.values_at(*feeds).uniq).to eq([ "" ])
  end

  describe "how they end" do
    def running(name, command) = copy.send(:run, name, "sh", "-c", command)

    it "is a failure for PostgreSQL always, and for the fill only when it failed" do
      running(:postgres, "sleep 30")
      running(:fill, "echo filled; exit 0")
      allow(copy).to receive(:run)
      stub_const("ENV", ENV.to_h.merge("FLEET_AGENT_HOST" => agent_host))
      expect(copy.ended).to be_nil
      wait_for { copy.ended; copy.filled }
      expect([ copy.ended, copy.filled ]).to eq([ nil, true ])
      expect(copy.last_lines).to eq([ "filled\n" ])
      # The copy of the server starts when they are all there. It listens on its socket and the loopback, and nowhere else.
      expect(copy).to have_received(:run).exactly(3).times
      expect(copy).to have_received(:run).with(:web, "bundle", "exec", "puma", "--config", "config/puma.rb", "--bind", "unix://#{LoadTest::SimulatedPage::SOCKET}",
                                               "--bind", "ssl://127.0.0.1:3443?cert=#{dir}/certificate.pem&key=#{dir}/key.pem&no_tlsv1=true&no_tlsv1_1=true&verify_mode=none")
      expect(copy).to have_received(:run).with(:jobs, Rails.root.join("bin/jobs").to_s)
      expect(copy).to have_received(:run).with(:agents, Rails.root.join("bin/load-test-agents").to_s, "300", '{"arrival":"together","seed":9,"intervals":{"poll":60,"heartbeat":120}}')
      certificate = OpenSSL::X509::Certificate.new(File.read("#{dir}/certificate.pem"))
      expect(OpenSSL::SSL.verify_certificate_identity(certificate, agent_host)).to be(true)
      expect(certificate.check_private_key(OpenSSL::PKey.read(File.read("#{dir}/key.pem")))).to be(true)
      expect(File.stat("#{dir}/key.pem").mode & 0o777).to eq(0o600)
      Process.kill(:KILL, copy.instance_variable_get(:@processes)[:postgres])
      ended = nil
      wait_for { ended = copy.ended }
      expect(ended).to eq(:postgres)
    end

    it "starts the dashboard alone when the hosts stay offline" do
      copy = described_class.new(hosts: 300, data: "light", arrival: "offline", server:)
      allow(copy).to receive(:run)
      copy.send(:serve)
      expect(copy).to have_received(:run).once.with(:web, "bundle", "exec", "puma", "--config", "config/puma.rb", "--bind", "unix://#{LoadTest::SimulatedPage::SOCKET}")
      File.write("#{dir}/numbers.json", '{"requests_due":6.1}')
      expect(copy.numbers).to eq({})
    end

    it "names a fill that failed" do
      running(:fill, "exit 1")
      ended = nil
      wait_for { ended = copy.ended }
      expect([ ended, copy.filled ]).to eq([ :fill, nil ])
    end
  end

  it "tells the agents' numbers with the hosts online, or what there is of them" do
    ok, failed = [ true, false ].map { |success| instance_double(Process::Status, success?: success) }
    answers = [ [ "", failed ], [ "", failed ], [ "287\n", ok ] ]
    allow(Open3).to receive(:capture2).with(copy.settings, "timeout", "--signal=KILL", "2", "psql", "--username=cmdb", "--dbname=cmdb_production", "--no-psqlrc", "-Atc",
                                            "SELECT count(*) FROM host_liveness WHERE liveness_status = 'online'", err: File::NULL) { answers.shift }
    looks = instance_double(LoadTest::Busy, look: nil)
    allow(LoadTest::Busy).to receive(:new).with(web: 77).once.and_return(looks)
    allow(looks).to receive(:busy).and_return(nil, nil, "web")
    copy.instance_variable_get(:@processes)[:web] = 77
    expect(copy.numbers).to eq({})
    File.write("#{dir}/numbers.json", '{"requests_due":6.1,"own_limit":false}')
    expect(copy.numbers).to eq(requests_due: 6.1, own_limit: false)
    expect(copy.numbers).to eq(hosts_online: 287, requests_due: 6.1, own_limit: false, busy: "web")
  end

  it "reads how many hosts are done and how long they took, and notes how fast the real server answers" do
    expect([ copy.hosts_done, copy.hosts_seconds ]).to eq([ 0, 0 ])
    LoadTest::SetupProgress.write(hosts: 120, writing: 20.4, pausing: 30.3)
    expect([ copy.hosts_done, copy.hosts_seconds ]).to eq([ 120, 51 ])
    [ 640, 900, 20 ].each { |milliseconds| copy.answered(milliseconds) }
    expect(File.read("#{dir}/answer-ms")).to eq("20 900")
  end
end
