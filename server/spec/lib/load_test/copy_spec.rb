require "rails_helper"
require Rails.root.join("lib/load_test/copy").to_s

# A test's own processes (FR-S.8), with stand-ins for PostgreSQL and the fill. The real ones run in Deploy CI.
RSpec.describe LoadTest::Copy do
  let(:dir) { Dir.mktmpdir }
  let(:copy) { described_class.new(hosts: 300, data: "light", server: { "web_processes" => 2, "web_threads" => 5 }) }

  before do
    { "Paths::DATA" => "", "Paths::POSTGRES" => "/postgresql", "Paths::SOCKETS" => "/sockets", "Paths::PROGRESS" => "/hosts-done", "Paths::ANSWER" => "/answer-ms", "Copy::LOG" => "/log",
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
    expect(File.read("#{dir}/answer-ms")).to eq("0")
    expect([ copy.hosts_done, copy.filled ]).to eq([ 0, nil ])
  end

  it "gives them new keys each time, placeholders, and no feed to ask" do
    settings = copy.settings
    expect(settings).to include("LOAD_TEST_COPY" => "1", "PGHOST" => "#{dir}/sockets", "TMPDIR" => "#{dir}/tmp", "GOOGLE_CLIENT_SECRET" => "none", "LOAD_TEST_SOCKET" => nil,
                                "WEB_CONCURRENCY" => "2", "RAILS_MAX_THREADS" => "5")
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
      expect(copy.ended).to be_nil
      wait_for { copy.ended; copy.filled }
      expect([ copy.ended, copy.filled ]).to eq([ nil, true ])
      expect(copy.last_lines).to eq([ "filled\n" ])
      # What shows the hosts starts when they are all there, on a socket and no port.
      expect(copy).to have_received(:run).once.with(:dashboard, "bundle", "exec", "puma", "--config", "config/puma.rb", "--bind", "unix://#{LoadTest::SimulatedPage::SOCKET}")
      Process.kill(:KILL, copy.instance_variable_get(:@processes)[:postgres])
      ended = nil
      wait_for { ended = copy.ended }
      expect(ended).to eq(:postgres)
    end

    it "names a fill that failed" do
      running(:fill, "exit 1")
      ended = nil
      wait_for { ended = copy.ended }
      expect([ ended, copy.filled ]).to eq([ :fill, nil ])
    end
  end

  it "reads how many hosts are done, and notes how fast the real server answers" do
    File.write("#{dir}/hosts-done", "120")
    expect(copy.hosts_done).to eq(120)
    copy.answered(640)
    expect(File.read("#{dir}/answer-ms")).to eq("640")
  end
end
