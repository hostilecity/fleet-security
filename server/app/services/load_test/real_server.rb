require "puma/cli" # Puma.cli_config

module LoadTest
  # The real server, as a load test must know it (FR-S.8, ADR 0039): how it is set up, so that a test's copy runs the same
  # way, and whether it is well, so that a test ends when it is not.
  module RealServer
    # The checks of /health that a test could make fail. The others it cannot cause.
    CHECKS = { "database" => "database", "jobs" => "job_liveness", "live_updates" => "live_updates" }.freeze

    module_function

    def settings
      {
        web_processes:, web_threads: ProcessSizing.web_threads,
        job_processes: ProcessSizing.job_processes, job_threads: ProcessSizing.job_threads,
        realtime_threads: ProcessSizing.realtime_threads, evaluation_threads: ProcessSizing.evaluation_threads,
        liveness_seconds: Setting.liveness_thresholds.transform_values(&:to_i),
        agent_intervals: Setting.agent_intervals # only those set: agents have their own defaults
      }
    end

    # The number Puma runs, never "auto". 0 is Puma's single mode, which is one process.
    def web_processes = [ Puma.cli_config&.options&.fetch(:workers, 0).to_i, 1 ].max

    # Which of CHECKS fail now, by name.
    def failing = CHECKS.reject { |_, check| HealthController.passes?(check) }.keys

    def online_hosts = HostLiveness.joins(:host).where(liveness_status: "online", hosts: { enrollment_state: "active" }).count

    # Hosts that went from online to stale or offline since then and are not back.
    def gone_offline_since(time)
      left = HostStatusEvent.where(from_status: "online", occurred_at: time..).select(:host_id)
      HostLiveness.joins(:host).where(host_id: left, hosts: { enrollment_state: "active" }).where.not(liveness_status: "online").count
    end
  end
end
