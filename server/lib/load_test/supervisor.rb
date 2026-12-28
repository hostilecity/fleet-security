require "etc"
require "fileutils"
require "json"
require "net/http"
require "open3"
require "socket"
require "timeout"

module LoadTest
  # Runs in the load test's own container (FR-S.8, ADR 0039; bin/load-test-supervisor), and nowhere else. Plain Ruby without
  # Rails, so it needs no database. Whenever it starts it deletes what a test left. Then it checks in with the app every 5
  # seconds, over the app's Unix socket, its only way out. It cannot run a test yet (LT-FILL).
  class Supervisor
    # Everything of a test is in this folder. It cannot be set, so a wrong setting can never delete another one.
    DATA = "/data/load-test".freeze
    PATH = "/load-test/check-in".freeze
    EVERY = 5
    TIMEOUT = 10
    Refused = Class.new(StandardError)

    def initialize(socket: ENV.fetch("LOAD_TEST_SOCKET"), output: $stdout)
      @socket = socket
      @output = output
    end

    def run
      FileUtils.rm_rf(DATA)
      raise "#{DATA} could not be deleted" if File.exist?(DATA)

      loop do
        check_in
        sleep EVERY
      end
    end

    # One check-in: the app's answer, or nil when there was none. The log says it when that changes, not every time.
    def check_in
      answer = Timeout.timeout(TIMEOUT) { post(JSON.generate(report)) }
      say "the app answers"
      answer
    rescue SystemCallError, IOError, Timeout::Error, Net::HTTPBadResponse, JSON::ParserError, Refused => e
      say "no answer from the app: #{e.class} #{e.message}"
      nil
    end

    def report
      memory = File.read("/proc/meminfo").scan(/^(MemTotal|MemAvailable): +(\d+) kB$/).to_h.transform_values { |kb| kb.to_i * 1024 }
      disk, free = Open3.capture2("df", "-B1", "--output=size,avail", "/data").first.lines.last.split.map(&:to_i)
      { state: networks.empty? ? "ready" : "network", cores: Etc.nprocessors, memory_bytes: memory["MemTotal"],
        memory_free_bytes: memory["MemAvailable"], disk_bytes: disk, disk_free_bytes: free }
    end

    # Network interfaces that could reach something: up, or with an address, other than the loopback. There must be none
    # (--network none). Some kernels put tunnels in every container; they are down and nothing in it can bring them up.
    def networks
      Socket.getifaddrs.select { |interface| interface.addr&.ip? || interface.flags.anybits?(Socket::IFF_UP) }.map(&:name).uniq - [ "lo" ]
    end

    private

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
