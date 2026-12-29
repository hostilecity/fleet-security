require "etc"
require "fileutils"
require "json"
require "net/http"
require "open3"
require "securerandom"
require "socket"
require "timeout"
require_relative "../../app/services/load_test/limits"
require_relative "copy"
require_relative "paths"
require_relative "setup_progress"

module LoadTest
  # Runs in the load test's own container (FR-S.8, ADR 0039; bin/load-test-supervisor), and nowhere else. Plain Ruby without
  # Rails, so it needs no database.
  #
  # It checks in with the app over the app's Unix socket, its only way out: every 5 seconds, and every 2 during a test. It
  # says how things are and hears what to do. It ends a test when it is told to, and by itself when the real server, the
  # disk or the memory suffer, or time is up (LoadTest::Limits.broken).
  #
  # Every test ends the same way: it says how the test ended, writes that down too, and exits, whether or not either
  # worked. The kernel then ends every process in the container, Docker starts it again, and it deletes what the test
  # left before it does anything else. So a crash ends the same way as well, and so does a supervisor that hangs: it has
  # to show LoadTest::Watchdog that it goes on, after the clean-up and after every turn.
  class Supervisor
    PATH = "/load-test/check-in".freeze
    EVERY = 5
    EVERY_IN_TEST = 2
    TIMEOUT = 10
    TIMEOUT_IN_TEST = 2 # an answer that takes longer is a slow one, and the disk is looked at again
    CLEAN_AGAIN = 60
    TOOL_SECONDS = 5 # for df and du
    Refused = Class.new(StandardError)
    DiskTooSlow = Class.new(StandardError)
    # What a check-in without an answer raises.
    UNANSWERED = [ SystemCallError, IOError, Timeout::Error, Net::HTTPBadResponse, JSON::ParserError, Refused, DiskTooSlow ].freeze

    def initialize(socket: ENV.fetch("LOAD_TEST_SOCKET"), output: $stdout, watchdog: nil, leave: -> { exit!(0) })
      @socket = socket
      @watchdog = watchdog
      @boot = SecureRandom.hex(8)
      @output = output
      @leave = leave
    end

    def run
      clean_up
      @ended = ended_before
      loop do
        @watchdog&.beat
        turn
        sleep(@run ? EVERY_IN_TEST : EVERY)
      end
    end

    # One check-in and what follows from it.
    def turn
      clean_up if @left && clock - @cleaned_at >= CLEAN_AGAIN
      obey(check_in)
      return unless @run

      reason, figure = Limits.broken(**readings)
      end_test(reason, figure) if reason
    rescue DiskTooSlow
      end_test("disk_slow")
    end

    # The app's answer to one check-in, or nil when there was none. The log says it when that changes, not every time.
    def check_in(ended: @ended)
      body = JSON.generate(report(ended))
      started = clock
      answer = Timeout.timeout(@run ? TIMEOUT_IN_TEST : TIMEOUT) { post(body) }
      took(clock - started)
      forget_ended if ended
      say "the app answers"
      answer
    rescue *UNANSWERED => e
      raise if e.is_a?(DiskTooSlow) && @run && !ended # which ends the test
      # Too slow for the time limit, or still busy with the check-in before: slow. A socket nobody listens on is not.
      @slow = @slow.to_i + 1 if e.is_a?(Timeout::Error) || e.message == "HTTP 503"
      forget_ended if ended && e.message == "HTTP 422" # the app cannot read it, and never will
      note(TIMEOUT_IN_TEST * 1000) unless e.is_a?(DiskTooSlow) || e.message == "HTTP 422" # none is worse than a slow one: the fill pauses for longest
      say "no answer from the app: #{e.class} #{e.message}"
      nil
    end

    def report(ended = nil, numbers: @copy&.filled)
      disk, free = ask("df", "-B1", "--output=size,avail", "/data").lines.last.split.map(&:to_i)
      {
        state:, instance: Socket.gethostname, boot: @boot, cores: Etc.nprocessors, memory_bytes: memory.fetch("MemTotal"), memory_free_bytes: memory.fetch("MemAvailable"),
        disk_bytes: disk, disk_free_bytes: free, deploy_cores: ENV["LOAD_TEST_DEPLOY_CORES"].to_i, deploy_memory_bytes: ENV["LOAD_TEST_DEPLOY_MEMORY_MB"].to_i * Limits::MB,
        limit_bytes: ENV["LOAD_TEST_LIMIT_MB"].to_i * Limits::MB, answer_ms: @answer_ms, left_bytes: (disk_used if @left),
        **(@run ? { run: @run.fetch("id"), hosts_done: @copy.hosts_done, hosts_seconds: @copy.hosts_seconds, disk_used_bytes: disk_used, **(numbers ? @copy.numbers : {}) } : {}), ended:
      }.compact
    end

    # Network interfaces that could reach something: up, or with an address, other than the loopback. There must be none
    # (--network none). Some kernels put tunnels in every container; they are down and nothing in it can bring them up.
    def networks
      Socket.getifaddrs.select { |interface| interface.addr&.ip? || interface.flags.anybits?(Socket::IFF_UP) }.map(&:name).uniq - [ "lo" ]
    end

    private

    def state
      if @run then @copy.filled ? "running" : "setting_up"
      elsif networks.any? then "network"
      elsif @left then "leftover"
      else "ready"
      end
    end

    # What the app wants. A test it does not know, or no longer does, ends: a backup was restored, for example.
    def obey(answer)
      return unless answer

      wanted = answer["run"]
      if @run.nil?
        start(wanted, answer["server"]) if wanted && state == "ready"
      elsif answer["command"] == "stop" then end_test(answer["reason"])
      elsif wanted.nil? || wanted["id"] != @run["id"] then end_test("interrupted")
      else @run = wanted
      end
    end

    def start(run, server)
      say "test #{run['id']} starts: #{run['hosts']} hosts, #{run['data']}, #{run['arrival']}"
      @slow = 0
      @answered_at = @step_at = clock
      @copy = Copy.new(hosts: run["hosts"], data: run["data"], arrival: run["arrival"], seed: run["seed"], server:)
      @run = run
      @copy.start
    rescue SystemCallError, RuntimeError => e # no room for it, or PostgreSQL's own tool failed
      say "the test's PostgreSQL could not be made: #{e.message}"
      end_test("process")
    end

    def readings
      now = clock
      ended = @copy.ended
      @output.puts("[load test] #{ended} ended by itself:", @copy.last_lines) if ended
      if @copy.filled && @running_at.nil?
        @running_at = now
        say_set_up
      end
      figures = report(numbers: false)
      {
        unanswered: now - @answered_at, slow: @slow, ended:, disk_bytes: figures[:disk_bytes], disk_free_bytes: figures[:disk_free_bytes],
        disk_used_bytes: figures[:disk_used_bytes], disk_needed_bytes: Limits.disk_needed(@run["hosts"], @run["data"]), memory_free_bytes: figures[:memory_free_bytes],
        stuck: (minutes_since(last_step(now), now) unless @running_at),
        running: (minutes_since(@running_at, now) if @running_at), minutes: @run["minutes"]
      }
    end

    # When the set-up got on last.
    def last_step(now)
      step = SetupProgress.last_step
      @step, @step_at = step, now if step != @step
      @step_at
    end

    def say_set_up = whatever_happens { SetupProgress.line&.then { |line| say(line) } }

    # The last check-in tells how it ended, and so does the file, which the next first check-in brings if this one found
    # nobody. Then it exits, whatever happened: the disk may be full and the app gone.
    def end_test(reason, figure = nil)
      say "test #{@run['id']} ends: #{reason}"
      say_set_up
      ended = { run: @run["id"], reason:, at: Time.now.to_i, figure: }.compact
      whatever_happens { ended.update(hosts_done: @copy.hosts_done, disk_used_bytes: disk_used) }
      whatever_happens do
        File.write("#{Paths::ENDED}.new", JSON.generate(ended))
        File.rename("#{Paths::ENDED}.new", Paths::ENDED)
      end
      whatever_happens { check_in(ended:) }
    ensure
      @leave.call
    end

    def whatever_happens
      yield
    rescue StandardError => e
      say "while ending: #{e.class}"
    end

    # The result of the test before, if the app has not had it.
    def ended_before
      FileUtils.rm_f("#{Paths::ENDED}.new") # one that a full disk cut short
      JSON.parse(File.read(Paths::ENDED))
    rescue SystemCallError, JSON::ParserError
      nil
    end

    def forget_ended
      FileUtils.rm_f(Paths::ENDED)
      @ended = nil
    end

    # Deletes everything of a test. Tried again every minute until it is gone; no test starts before that.
    def clean_up
      say_set_up # of a test that ended with this process
      FileUtils.rm_rf(Paths::DATA)
      FileUtils.rm_rf(Paths::PAGES)
      @cleaned_at = clock
      @left = File.exist?(Paths::DATA)
      say "#{Paths::DATA} could not be deleted; trying again every minute" if @left
    end

    def took(seconds)
      @answered_at = clock
      @answer_ms = (seconds * 1000).round
      @slow = seconds > Limits::SLOW_SECONDS ? @slow.to_i + 1 : 0
      note(@answer_ms)
    end

    # For the fill's pauses, and its line in the log.
    def note(milliseconds)
      @copy&.answered(milliseconds)
    rescue SystemCallError # no room for the note: the disk's own rule ends the test
      nil
    end

    def memory = File.read("/proc/meminfo").scan(/^(MemTotal|MemAvailable): +(\d+) kB$/).to_h.transform_values { |kb| kb.to_i * 1024 }

    # Files come and go while it counts, so its exit status says nothing.
    def disk_used = ask("du", "-s", "--block-size=1", Paths::DATA).to_i

    # What a tool says about the disk. One that does not answer in time is killed.
    def ask(*command)
      answer, status = Open3.capture2("timeout", "--signal=KILL", TOOL_SECONDS.to_s, *command, err: File::NULL)
      raise DiskTooSlow, command.first if status.signaled? || [ 124, 137 ].include?(status.exitstatus) # as timeout's versions say it

      answer
    end

    def minutes_since(time, now) = (now - time) / 60.0

    def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    def post(body)
      UNIXSocket.open(@socket) do |socket|
        connection = Net::BufferedIO.new(socket, read_timeout: TIMEOUT, write_timeout: TIMEOUT)
        request = Net::HTTP::Post.new(PATH, "host" => "localhost", "content-type" => "application/json", "connection" => "close")
        request.body = body
        request.exec(connection, "1.1", PATH)
        response = Net::HTTPResponse.read_new(connection)
        response.reading_body(connection, true) { response.body }
        raise Refused, "HTTP #{response.code}" unless response.code == "200"

        JSON.parse(response.body)
      end
    end

    def say(line)
      return if line == @said

      @said = line
      @output.puts "[load test] #{line}"
      @output.flush
    end
  end
end
