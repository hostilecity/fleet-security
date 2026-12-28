require "fileutils"
require "securerandom"
require_relative "paths"

module LoadTest
  # A test's own processes: a PostgreSQL server, the fill (bin/load-test-fill), and once that is done the dashboard that
  # shows its hosts (LoadTest::ReadOnly), with as many processes and threads as the real one (server:). They are the
  # supervisor's children, all in the one container, and every file of theirs but the dashboard's socket is in the test's
  # folder. Nothing here ends them: a test ends by the supervisor's exit, with which the kernel ends every process in the
  # container.
  class Copy
    # Safe to lose, so as fast as can be while it fills. LoadTest::Fill turns the first three on again when it is done.
    POSTGRES_SETTINGS = <<~CONF.freeze
      fsync = off
      full_page_writes = off
      synchronous_commit = off
      wal_level = minimal
      max_wal_senders = 0
      listen_addresses = ''
      unix_socket_directories = '#{Paths::SOCKETS}'
      shared_buffers = 512MB
      max_connections = 200
      log_min_messages = warning
    CONF
    # No feed may be asked for: there is no network, and the jobs would only fail.
    FEEDS = %w[FLEET_ADVISORY_FEED_URL FLEET_UBUNTU_ADVISORY_FEED_URL FLEET_UBUNTU_TRIAGE_URL FLEET_DEBIAN_TRACKER_URL FLEET_KEV_URL FLEET_EPSS_URL].freeze
    INITDB_SECONDS = "20" # it takes about one
    LOG = "#{Paths::DATA}/log".freeze
    TEMPORARY = "#{Paths::DATA}/tmp".freeze
    ROOT = File.expand_path("../..", __dir__).freeze

    # Whether the hosts are all there.
    attr_reader :filled

    def initialize(hosts:, data:, server:)
      @hosts = hosts
      @data = data
      @server = server
      @processes = {}
    end

    def start
      [ Paths::SOCKETS, TEMPORARY ].each { |folder| FileUtils.mkdir_p(folder, mode: 0o700) }
      answered(0)
      bin = Dir["/usr/lib/postgresql/*/bin"].max
      system(settings, "timeout", "--signal=KILL", INITDB_SECONDS, "#{bin}/initdb", "--pgdata=#{Paths::POSTGRES}", "--username=cmdb", "--auth=trust", "--encoding=UTF8", "--locale=C.UTF-8", "--no-sync",
             in: File::NULL, %i[out err] => [ LOG, "a" ], exception: true)
      File.write("#{Paths::POSTGRES}/postgresql.conf", POSTGRES_SETTINGS, mode: "a")
      run(:postgres, "#{bin}/postgres", "-D", Paths::POSTGRES)
      run(:fill, "#{ROOT}/bin/load-test-fill", @hosts.to_s, @data)
    end

    # The process that ended by itself, or nil. The fill ends when it is done, which is no failure.
    def ended
      @processes.to_a.each do |name, pid|
        _, status = Process.wait2(pid, Process::WNOHANG)
        next unless status
        return name unless name == :fill && status.success?

        @processes.delete(name)
        @filled = true
        run(:dashboard, "bundle", "exec", "puma", "--config", "config/puma.rb", "--bind", "unix://#{Paths::PAGES}")
      end
      nil
    end

    def hosts_done = File.exist?(Paths::PROGRESS) ? File.read(Paths::PROGRESS).to_i : 0

    # How long the real server's last answer took: the fill pauses for longer while it is slow.
    def answered(milliseconds) = File.write(Paths::ANSWER, milliseconds.to_s)

    # The end of its log, for the container's own.
    def last_lines = File.readlines(LOG).last(30)

    # Its own keys, new for each test, and placeholders where the app insists on a value.
    def settings
      @settings ||= {
        "LOAD_TEST_COPY" => "1", "LOAD_TEST_SOCKET" => nil, "PGHOST" => Paths::SOCKETS, "DATABASE_PASSWORD" => "none",
        "SECRET_KEY_BASE" => SecureRandom.hex(64), "FLEET_ENCRYPTION_KEY" => SecureRandom.hex(32),
        "GOOGLE_CLIENT_ID" => "none", "GOOGLE_CLIENT_SECRET" => "none", "RAILS_LOG_LEVEL" => "warn",
        "WEB_CONCURRENCY" => @server["web_processes"].to_s, "RAILS_MAX_THREADS" => @server["web_threads"].to_s,
        "TMPDIR" => TEMPORARY, "FLEET_RELEASES_DIR" => "#{Paths::DATA}/releases", "FLEET_BACKUP_STATUS_FILE" => "#{Paths::DATA}/backup",
        **FEEDS.to_h { |name| [ name, "" ] }
      }
    end

    private

    def run(name, *command)
      @processes[name] = Process.spawn(settings, *command, chdir: ROOT, in: File::NULL, %i[out err] => [ LOG, "a" ])
    end
  end
end
