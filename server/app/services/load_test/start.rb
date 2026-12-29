module LoadTest
  # Whether a test can start on this server now, and starting it (FR-S.8). Everything is worked out from the last check-in.
  class Start
    # An impossible choice of settings, which the page never offers.
    BadSettings = Class.new(StandardError)

    attr_reader :hosts, :data, :minutes

    def initialize(check_in, hosts: 300, data: Limits::DATA.first, minutes: Limits::MINUTES.first)
      @check_in = check_in
      @hosts = Integer(hosts.to_s, 10, exception: false)
      @data = data.to_s
      @minutes = Integer(minutes.to_s, 10, exception: false)
    end

    # Why it cannot start, or nil: :not_ready, :hosts, :resized, :too_small, :disk or :memory.
    def refused
      return :not_ready unless @check_in&.answering? && report["state"] == "ready" && LoadTestRun.unfinished.none?
      return :hosts unless Limits::HOSTS.cover?(hosts)
      return check_in_from_before? ? :not_ready : :resized if resized?
      return :too_small if too_small?
      return :disk if disk_needed > disk_room

      :memory if report["memory_free_bytes"] < memory_needed
    end

    # The run, or nil when it is refused or another one started at the same moment.
    def call(operator:)
      raise BadSettings unless Limits::DATA.include?(data) && Limits::MINUTES.include?(minutes)
      return if refused

      LoadTestRun.transaction do
        run = LoadTestRun.create!(hosts:, data:, minutes:, started_by: operator, sizing: report.slice("cores", "memory_bytes", "limit_bytes", "limit_cores").merge(RealServer.settings.as_json),
                                  online_at_start: RealServer.online_hosts, failing_at_start: RealServer.failing)
        Audit.record(actor: operator, action: Audit::Actions::LOAD_TEST_STARTED, target: run, changes: { simulated_hosts: hosts, data:, minutes: })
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
    def memory_needed = Limits.memory_needed(RealServer.web_processes) + Limits::MEMORY_MARGIN

    # Whether the server is large enough for it. The memory is the last deploy's, which the limits were worked out from.
    def sizing
      @sizing ||= Sizing.new(hosts:, cores: report["cores"], memory: report["deploy_memory_bytes"], limit_cores: report["limit_cores"], limit_memory: report["limit_bytes"],
                             web_processes: RealServer.web_processes)
    end

    def setup_seconds = Limits.setup_seconds(hosts, data)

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
