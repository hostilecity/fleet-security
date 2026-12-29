require "digest"
require "json"
require "securerandom"
require "time"
require "zlib"
require_relative "agent_client"
require_relative "agent_loop"
require_relative "agent_numbers"
require_relative "paths"

module LoadTest
  # The simulated hosts' agents (FR-S.8, ADR 0039, docs/backlog/specs/lt-herd.md): plain Ruby without Rails, in the load
  # test's container, started by bin/load-test-agents. Each host has the real agent's five loops (AgentLoop), and each loop
  # sends its own requests, one at a time, on a new connection each (AgentClient). So requests bunch up by chance as in a
  # real fleet, and a server that is slow or refuses is asked again when real agents would.
  #
  # The bodies are in the file that the fill wrote (LoadTest::Fill). A request counts from when it was due (AgentNumbers), and
  # none waits here for another.
  class Agents
    # A real agent's own intervals, in seconds. The server's settings replace the first three.
    INTERVALS = { "heartbeat" => 60, "inventory" => 900, "poll" => 300, "config" => 21_600, "packages" => 21_600 }.freeze
    PATHS = { "heartbeat" => "/api/v1/heartbeat", "inventory" => "/api/v1/reports/inventory", "poll" => "/api/v1/tasks/poll", "config" => "/api/v1/reports/config",
              "packages" => "/api/v1/reports/packages" }.freeze
    MANIFEST = "/api/v1/manifest/config".freeze
    # How often something in a host's reports is new, in days: its packages by a security update three times a week (ADR
    # 0028's model), a configuration fact once a week and an inventory fact once a day (FleetSimulator::Options).
    CHANGES_A_DAY = { "inventory" => 1.0, "config" => 1.0 / 7, "packages" => 3.0 / 7 }.freeze
    DAY = 86_400
    GIB = 1024**3
    WRITE_EVERY = 1
    TICK_EVERY = 0.1
    # Requests at once at the most, each with a thread and a connection. One that comes later waits for a place. A server that
    # keeps up with 10,000 hosts has some 400 of them open when every answer takes 2 seconds, so only slow answers fill it, and
    # the wait counts as the server's.
    OPEN = 2_500

    # arrival: gradual or together. intervals: those of INTERVALS that the server sets. input: what the fill wrote.
    def initialize(hosts:, arrival:, seed:, intervals:, input:, client: AgentClient.new(host: ENV.fetch("FLEET_AGENT_HOST")), numbers: AgentNumbers.new)
      @hosts = hosts
      @together = arrival == "together"
      @seed = seed
      @intervals = INTERVALS.merge(intervals.compact)
      @input = input
      @client = client
      @numbers = numbers
      @loops = []
      @lock = Mutex.new
      @changed = ConditionVariable.new
      @open = 0
      @waiting = []
    end

    def run
      @client.wait
      Thread.abort_on_exception = true
      begin!(clock)
      Thread.new { loop { @numbers.tick(clock); sleep TICK_EVERY } }
      Thread.new { loop { sleep WRITE_EVERY; write } }
      loop { next_due.then { |agent_loop| come(agent_loop) } }
    end

    # Every host's loops, with when each sends first.
    def begin!(now)
      @numbers.begin!(now)
      AgentLoop::KINDS.each do |kind|
        interval = @intervals.fetch(kind)
        changes = CHANGES_A_DAY.fetch(kind, 0) * interval / DAY
        (1..@hosts).each { |number| add(AgentLoop.new(kind:, number:, seed: @seed, interval:, now:, together: @together, changes:)) }
      end
    end

    # The loop that sends next, once it is due.
    def next_due
      @lock.synchronize do
        loop do
          wait = @loops.empty? ? nil : @loops.first.due - clock
          return @loops.shift if wait && wait <= 0

          @changed.wait(@lock, wait)
        end
      end
    end

    # One turn of a loop: a request, and before a new configuration report the look at what the server wants in it. Without an
    # answer to that, the agent goes by what it was told last, if it ever was.
    def perform(agent_loop, request = @numbers.begun(agent_loop.due, clock))
      began = clock
      first = -> { request.tap { request = nil } || @numbers.begun(clock, clock) }
      answer = manifest(agent_loop, first.call) if agent_loop.kind == "config" && !agent_loop.waiting?(began)
      answer = counted(first.call) { |sent| post(agent_loop, sent) } if answer.nil? || answer.success? || agent_loop.etag
      agent_loop.over(answer, clock, began: agent_loop.due)
      add(agent_loop)
    end

    # The agents come to a loop that is due: it goes on in a thread of its own, or waits for one.
    def come(agent_loop)
      turn = [ agent_loop, @numbers.begun(agent_loop.due, clock) ]
      free = @lock.synchronize { @open < OPEN ? @open += 1 : @waiting << turn && nil }
      return unless free

      Thread.new do
        @numbers.late(turn.last, clock) # the time that the thread took to begin is the agents'
        work(turn)
      end
    end

    # What a host's agent sends: the example of its distribution, with what is its own.
    def body(kind, number, generation = 0)
      distributions = @input.fetch("distributions")
      distribution = distributions[(number - 1) % distributions.size]
      kind = "no_packages" if kind == "packages" && number > @input.fetch("package_hosts")
      body = @input.fetch("bodies").fetch(kind).fetch(distribution).dup
      now = Time.now.utc
      body["report_id"] = SecureRandom.uuid if body.key?("report_id")
      body["collected_at"] = now.iso8601 if body.key?("collected_at")
      body["agent_time"] = now.iso8601(3) if body.key?("agent_time")
      body["hostname"] = format(@input.fetch("hostname"), number) if body.key?("hostname")
      body["machine_id"] = Digest::SHA256.hexdigest(format(@input.fetch("machine"), number))[0, 32] if body.key?("machine_id")
      change(kind, distribution, body, generation) if generation.positive?
      body
    end

    private

    # One turn after the other, as long as some wait.
    def work(turn)
      while turn
        perform(*turn)
        turn = @lock.synchronize { @waiting.shift || (@open -= 1) && nil }
      end
    end

    # In the order in which they are due.
    def add(agent_loop)
      @lock.synchronize do
        @loops.insert(@loops.bsearch_index { |other| other.due > agent_loop.due } || @loops.size, agent_loop)
        @changed.signal
      end
    end

    # What is new after so many changes: more memory, one setting to and fro, or the next security updates.
    def change(kind, distribution, body, generation)
      case kind
      when "inventory" then body["memory_total_bytes"] += generation * GIB
      when "config" then body["facts"] = body["facts"].merge(@input.fetch("changed_facts")) if generation.odd?
      when "packages"
        updates = @input.fetch("updates")
        updated = updates.fetch("sources").first(generation * updates.fetch("step")).to_h { |source| [ source, true ] }
        version = updates.fetch("versions").fetch(distribution)
        body["packages"] = body["packages"].map { |package| updated[package["source"]] ? package.merge("version" => version) : package }
      end
    end

    def manifest(agent_loop, request)
      answer = counted(request) { send_one(request, "GET", MANIFEST, { **credential(agent_loop.number), "If-None-Match" => agent_loop.etag }.compact) }
      agent_loop.etag = answer.headers["etag"] if answer.status == 200
      answer
    end

    def post(agent_loop, request)
      kind, number = agent_loop.kind, agent_loop.number
      sent = @numbers.turn(request) { agent_loop.report? ? agent_loop.report(clock) { packed(kind, body(kind, number, agent_loop.generation)) } : packed(kind, body(kind, number)) }
      send_one(request, "POST", PATHS.fetch(kind), { "Content-Type" => "application/json", **credential(number), **("packages" == kind ? { "Content-Encoding" => "gzip" } : {}) }, sent)
    end

    def send_one(request, method, path, headers, body = nil) = @client.call(method, path, headers, body) { |work, ready| @numbers.turn(request, ready:, &work) }

    def packed(kind, body) = JSON.generate(body).then { |json| kind == "packages" ? Zlib.gzip(json) : json }

    def credential(number) = { "Authorization" => "Bearer #{format(@input.fetch('credential'), number, number)}" }

    # Counts the request that the block sends.
    def counted(request)
      yield(request).tap { |answer| @numbers.over(request, clock, answer.success?) }
    end

    def write
      File.write("#{Paths::NUMBERS}.new", JSON.generate(@numbers.figures(clock)))
      File.rename("#{Paths::NUMBERS}.new", Paths::NUMBERS)
    rescue SystemCallError # a full disk ends the test by its own rule
      nil
    end

    def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end
end
