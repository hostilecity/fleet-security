require "digest"
require "json"
require "net/http"
require "openssl"
require "securerandom"
require "time"
require "zlib"
require_relative "agent_numbers"
require_relative "paths"

module LoadTest
  # The simulated hosts' agents (FR-S.8, ADR 0039, docs/backlog/specs/lt-agents.md): plain Ruby without Rails, in the load
  # test's container, started by bin/load-test-agents. They send what real agents send, as they send it: HTTPS, a new
  # connection each time, the host's own credential. The bodies are in the file that the fill wrote (LoadTest::Fill).
  #
  # For each kind of request the next host in turn is due every interval / hosts seconds, so all of them are spread evenly
  # and no list of hosts is kept. What is due does not wait for what was sent before: a server that slows down gets no
  # fewer requests, and the time a request waits here counts as its response time (AgentNumbers).
  class Agents
    ADDRESS = "127.0.0.1".freeze
    PORT = 3443
    # A real agent's own intervals, in seconds. The server's settings replace the first three.
    INTERVALS = { "heartbeat" => 60, "inventory" => 900, "poll" => 300, "config" => 21_600, "packages" => 21_600 }.freeze
    PATHS = { "heartbeat" => "/api/v1/heartbeat", "inventory" => "/api/v1/reports/inventory", "poll" => "/api/v1/tasks/poll", "config" => "/api/v1/reports/config",
              "packages" => "/api/v1/reports/packages" }.freeze
    IN_FLIGHT = 24 # at least; more when more are due in a second
    TOO_LATE = 10  # one that could not be sent within these seconds is dropped
    TIMEOUT = 10
    WRITE_EVERY = 2

    # intervals: those of INTERVALS that the server sets. input: what the fill wrote.
    def initialize(hosts:, intervals:, input:, host: ENV.fetch("FLEET_AGENT_HOST"), numbers: AgentNumbers.new)
      @hosts = hosts
      @intervals = INTERVALS.merge(intervals.compact).transform_values { |seconds| seconds.fdiv(hosts) }
      @input = input
      @host = host
      @numbers = numbers
      @sent = @intervals.transform_values { 0 }
      @queue = Thread::Queue.new
    end

    def run
      wait_for_the_server
      @started = clock
      Thread.abort_on_exception = true
      in_flight.times { Thread.new { loop { send_one(*@queue.pop) } } }
      Thread.new { loop { sleep WRITE_EVERY; write } }
      loop { queue_next }
    end

    # The most requests at the same time.
    def in_flight = [ @intervals.values.sum { |seconds| 1 / seconds }.ceil, IN_FLIGHT ].max

    # The next request due: its kind, its host's number, and when.
    def next_due
      kind, due = @sent.map { |name, count| [ name, @started + (count * @intervals.fetch(name)) ] }.min_by(&:last)
      number = (@sent[kind] % @hosts) + 1
      @sent[kind] += 1
      [ kind, number, due ]
    end

    # One request, unless it is too late for it.
    def send_one(kind, number, due, queued)
      began = clock
      answered = began - due <= TOO_LATE && post(kind, number)
      @numbers.record(due:, queued:, began:, ended: clock, answered:)
    end

    # The body a host's agent sends: the example of its distribution, with what is its own.
    def body(kind, number)
      kind = "no_packages" if kind == "packages" && number > @input.fetch("package_hosts")
      distributions = @input.fetch("distributions")
      body = @input.fetch("bodies").fetch(kind).fetch(distributions[(number - 1) % distributions.size]).dup
      now = Time.now.utc
      body["report_id"] = SecureRandom.uuid if body.key?("report_id")
      body["collected_at"] = now.iso8601 if body.key?("collected_at")
      body["agent_time"] = now.iso8601(3) if body.key?("agent_time")
      body["hostname"] = format(@input.fetch("hostname"), number) if body.key?("hostname")
      body["machine_id"] = Digest::SHA256.hexdigest(format(@input.fetch("machine"), number))[0, 32] if body.key?("machine_id")
      body
    end

    private

    def queue_next
      kind, number, due = next_due
      wait = due - clock
      sleep(wait) if wait.positive?
      @queue << [ kind, number, due, clock ]
    end

    # Whether it was answered with success.
    def post(kind, number)
      request = Net::HTTP::Post.new(PATHS.fetch(kind), "Content-Type" => "application/json", "Authorization" => "Bearer #{format(@input.fetch('credential'), number, number)}", "Connection" => "close")
      request.body = JSON.generate(body(kind, number))
      if kind == "packages"
        request["Content-Encoding"] = "gzip"
        request.body = Zlib.gzip(request.body)
      end
      connection.start { |http| http.request(request).is_a?(Net::HTTPSuccess) }
    rescue SystemCallError, IOError, Timeout::Error, OpenSSL::SSL::SSLError, Net::HTTPBadResponse
      false
    end

    # To this container's own loopback, whatever the hostname means elsewhere.
    def connection
      Net::HTTP.new(@host, PORT, nil).tap do |http|
        http.ipaddr = ADDRESS
        http.use_ssl = true
        http.ca_file = Paths::CERTIFICATE
        http.open_timeout = http.read_timeout = http.write_timeout = http.ssl_timeout = TIMEOUT
        http.max_retries = 0
      end
    end

    def wait_for_the_server
      TCPSocket.new(ADDRESS, PORT).close
    rescue SystemCallError
      sleep 0.5
      retry
    end

    def write
      File.write("#{Paths::NUMBERS}.new", JSON.generate(@numbers.figures(clock, Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID))))
      File.rename("#{Paths::NUMBERS}.new", Paths::NUMBERS)
    rescue SystemCallError # a full disk ends the test by its own rule
      nil
    end

    def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end
