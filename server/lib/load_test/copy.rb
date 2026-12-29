require "fileutils"
require "json"
require "open3"
require "openssl"
require "securerandom"
require_relative "busy"
require_relative "paths"
require_relative "setup_progress"

module LoadTest
  # A test's own processes: a PostgreSQL server, the fill (bin/load-test-fill), and once that is done a copy of the server
  # with as many processes and threads as the real one (server:): the web server, which has the dashboard that shows the
  # hosts (LoadTest::ReadOnly) and the agent API, and the job workers. Then the simulated agents. When
  # the hosts stay offline, there is the dashboard alone. They are the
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
    LISTEN = "127.0.0.1:3443".freeze
    ONLINE = "SELECT count(*) FROM host_liveness WHERE liveness_status = 'online'".freeze
    INITDB_SECONDS = "20" # it takes about one
    LOG = "#{Paths::DATA}/log".freeze
    TEMPORARY = "#{Paths::DATA}/tmp".freeze
    ROOT = File.expand_path("../..", __dir__).freeze

    # Whether the hosts are all there.
    attr_reader :filled

    def initialize(hosts:, data:, server:, arrival: "gradual", seed: 0)
      @hosts = hosts
      @data = data
      @arrival = arrival
      @seed = seed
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
        serve
      end
      nil
    end

    def hosts_done = SetupProgress.read.fetch(:hosts, 0)

    # How long these hosts took with the pauses, the templates left out.
    def hosts_seconds = SetupProgress.read.values_at(:writing, :pausing).sum(&:to_f).round

    # How long the real server's last answer took: the fill pauses for longer while it is slow.
    def answered(milliseconds) = SetupProgress.answered(milliseconds)

    # The end of its log, for the container's own.
    def last_lines = File.readlines(LOG).last(30)

    # Its own keys, new for each test, and placeholders where the app insists on a value.
    def settings
      @settings ||= {
        "LOAD_TEST_COPY" => "1", "LOAD_TEST_SOCKET" => nil, "PGHOST" => Paths::SOCKETS, "DATABASE_PASSWORD" => "none",
        "SECRET_KEY_BASE" => SecureRandom.hex(64), "FLEET_ENCRYPTION_KEY" => SecureRandom.hex(32),
        "GOOGLE_CLIENT_ID" => "none", "GOOGLE_CLIENT_SECRET" => "none", "RAILS_LOG_LEVEL" => "warn",
        "WEB_CONCURRENCY" => (@server["web_processes"].to_s if @server["web_processes"].to_i > 1), "RAILS_MAX_THREADS" => @server["web_threads"].to_s, "JOB_CONCURRENCY" => @server["job_processes"].to_s,
        "JOB_THREADS" => @server["job_threads"].to_s, "JOB_REALTIME_THREADS" => @server["realtime_threads"].to_s, "EVALUATION_THREADS" => @server["evaluation_threads"].to_s,
        "LOAD_TEST_SERVER" => JSON.generate(@server.slice("liveness_seconds", "agent_intervals")),
        "TMPDIR" => TEMPORARY, "FLEET_RELEASES_DIR" => "#{Paths::DATA}/releases", "FLEET_BACKUP_STATUS_FILE" => "#{Paths::DATA}/backup",
        **FEEDS.to_h { |name| [ name, "" ] }
      }
    end

    # What came of the agents' requests in the last minute (AgentNumbers), and how many hosts are online.
    def numbers
      return {} if offline?

      online, status = Open3.capture2(settings, "timeout", "--signal=KILL", "2", "psql", "--username=cmdb", "--dbname=cmdb_production", "--no-psqlrc", "-Atc", ONLINE, err: File::NULL)
      @busy ||= Busy.new(web: @processes[:web])
      @busy.look(Process.clock_gettime(Process::CLOCK_MONOTONIC))
      { **(status.success? ? { hosts_online: online.to_i } : {}), **JSON.parse(File.read(Paths::NUMBERS), symbolize_names: true), busy: @busy.busy }.compact
    rescue SystemCallError, JSON::ParserError # none yet
      {}
    end

    private

    def offline? = @arrival == "offline"

    # The agent API only on the loopback. Command-line listeners replace those of config/puma.rb.
    def serve
      return run(:web, "bundle", "exec", "puma", "--config", "config/puma.rb", "--bind", "unix://#{Paths::PAGES}") if offline?

      make_certificate
      run(:web, "bundle", "exec", "puma", "--config", "config/puma.rb", "--bind", "unix://#{Paths::PAGES}",
          "--bind", "ssl://#{LISTEN}?cert=#{Paths::CERTIFICATE}&key=#{Paths::KEY}&no_tlsv1=true&no_tlsv1_1=true&verify_mode=none")
      run(:jobs, "#{ROOT}/bin/jobs")
      intervals = { "poll" => @server["poll_seconds"], **@server["agent_intervals"].to_h.transform_keys { |name| name.delete_suffix("_seconds") } }.compact
      run(:agents, "#{ROOT}/bin/load-test-agents", @hosts.to_s, JSON.generate(arrival: @arrival, seed: @seed, intervals:))
    end

    # RSA with 2,048 bits, as the real server's certificate usually is, so a new connection costs as much.
    def make_certificate
      name = OpenSSL::X509::Name.new([ [ "CN", "load test" ] ])
      key = OpenSSL::PKey::RSA.new(2048)
      certificate = OpenSSL::X509::Certificate.new
      certificate.version = 2
      certificate.serial = 1
      certificate.subject = certificate.issuer = name
      certificate.public_key = key.public_key
      certificate.not_before = Time.now - 3600
      certificate.not_after = Time.now + (7 * 24 * 3600)
      certificate.add_extension(OpenSSL::X509::ExtensionFactory.new.create_extension("subjectAltName", "DNS:#{ENV.fetch('FLEET_AGENT_HOST')}"))
      certificate.sign(key, "SHA256")
      File.write(Paths::KEY, key.to_pem, perm: 0o600)
      File.write(Paths::CERTIFICATE, certificate.to_pem)
    end

    def run(name, *command)
      @processes[name] = Process.spawn(settings, *command, chdir: ROOT, in: File::NULL, %i[out err] => [ LOG, "a" ])
    end
  end
end
