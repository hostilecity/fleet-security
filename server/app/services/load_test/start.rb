module LoadTest
  # Whether a test can start on this server now, and starting it (FR-S.8). Everything is worked out from the last check-in.
  class Start
    # An impossible choice of settings, which the page never offers.
    BadSettings = Class.new(StandardError)

    LIKELY = 0.1..10     # of the time that a slow server takes
    MEASURED_HOSTS = 100 # a smaller set-up says little about how long a host takes

    attr_reader :hosts, :data, :minutes, :arrival

    def initialize(check_in, hosts: 300, data: Limits::DATA.first, minutes: Limits::MINUTES.first, arrival: Limits::ARRIVALS.first)
      @check_in = check_in
      @hosts = Integer(hosts.to_s, 10, exception: false)
      @data = data.to_s
      @minutes = Integer(minutes.to_s, 10, exception: false)
      @arrival = arrival.to_s
    end

    # Why it cannot start, or nil: :not_ready, :hosts, :together, :resized, :too_small, :disk or :memory.
    def refused
      return :not_ready unless @check_in&.answering? && report["state"] == "ready" && LoadTestRun.unfinished.none?
      return :hosts unless Limits::HOSTS.cover?(hosts)
      return :together if arrival == "together" && hosts > Limits::TOGETHER
      return check_in_from_before? ? :not_ready : :resized if resized?
      return :too_small if too_small?
      return :disk if disk_needed > disk_room

      :memory if report["memory_free_bytes"] < memory_needed
    end

    # The run, or nil when it is refused or another one started at the same moment.
    def call(operator:)
      raise BadSettings unless Limits::DATA.include?(data) && Limits::MINUTES.include?(minutes) && Limits::ARRIVALS.include?(arrival)
      return if refused

      LoadTestRun.transaction do
        run = LoadTestRun.create!(hosts:, data:, minutes:, arrival:, seed: SecureRandom.random_number(1..(2**53)), started_by: operator, sizing: report.slice("cores", "memory_bytes", "limit_bytes").merge(RealServer.settings.as_json),
                                  online_at_start: RealServer.online_hosts, failing_at_start: RealServer.failing)
        Audit.record(actor: operator, action: Audit::Actions::LOAD_TEST_STARTED, target: run, changes: { simulated_hosts: hosts, data:, minutes:, arrival: })
        run
      end
    rescue ActiveRecord::RecordNotUnique
      nil
    end

    def disk_needed = Limits.disk_needed(hosts, data)

    # What a test may use: the free disk less what must stay free.
    def disk_room = [ report["disk_free_bytes"] - Limits.disk_reserve(report["disk_bytes"]), 0 ].max

    def disk_free = report["disk_free_bytes"]

    def hosts_that_fit = Limits.hosts_that_fit(data, disk_bytes: report["disk_bytes"], disk_free_bytes: disk_free)

    def fits_with_light_data? = data != "light" && Limits.disk_needed(hosts, "light") <= disk_room

    def memory_free = report["memory_free_bytes"]

    def memory = report["memory_bytes"]

    # What a test needs, and a margin for the real server.
    def memory_needed = Limits.memory_needed(arrival, RealServer.web_processes, ProcessSizing.job_processes) + Limits::MEMORY_MARGIN

    # The least memory a server should have for it.
    def smallest_server = Limits::SMALLEST_SERVER.fetch(arrival)

    # As fast as this server's last set-up with such data was, or as a slow one until there was one. A time that cannot be
    # right, from a clock that was set for example, says nothing.
    def setup_seconds
      last = LoadTestRun.where(data:, hosts: MEASURED_HOSTS..).where.not(running_at: nil).newest_first.first
      share = last ? (last.running_at - last.created_at) / Limits.setup_seconds(last.hosts, data) : 1
      Limits.setup_seconds(hosts, data) * (LIKELY.cover?(share) ? share : 1)
    end

    private

    def report = @check_in.report

    # However little else runs, this server never has that much free: the system, the app and its PostgreSQL take 1 GB.
    def too_small? = memory < memory_needed + Limits::GB

    # Told to the app that ran before this one, by the container before this one. The deploy that brought both has seen the
    # server's new size.
    def check_in_from_before? = @check_in.received_at < Rails.configuration.x.load_test.booted_at

    # The container keeps the limits of the last deploy. Memory reads a little differently after some reboots.
    def resized?
      report["cores"] != report["deploy_cores"] || (report["memory_bytes"] - report["deploy_memory_bytes"]).abs > report["deploy_memory_bytes"] * 0.05
    end
  end
end
