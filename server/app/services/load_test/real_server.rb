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
        poll_seconds: Setting.get("tasks.poll_seconds"),
        agent_intervals: Setting.agent_intervals # only those set: agents have their own defaults
      }
    end

    # How often each host reports that it is there. Agents have their own default.
    def heartbeat_seconds = Setting.agent_intervals.symbolize_keys.fetch(:heartbeat_seconds, 60)

    # The number Puma runs, never "auto". 0 is Puma's single mode, which is one process.
    def web_processes = [ Puma.cli_config&.options&.fetch(:workers, 0).to_i, 1 ].max

    # Which of CHECKS fail now, by name.
    def failing = CHECKS.reject { |_, check| HealthController.passes?(check) }.keys

    def online_hosts = HostLiveness.joins(:host).where(liveness_status: "online", hosts: { enrollment_state: "active" }).count

    # Hosts that were online then and are not now: the first change since then was from online, and they are not back.
    def gone_offline_since(time)
      first = HostStatusEvent.where(occurred_at: time..).select("DISTINCT ON (host_id) host_id, from_status").order(:host_id, :occurred_at, :id)
      left = HostStatusEvent.from(first, :first_changes).where("first_changes.from_status = 'online'").select("first_changes.host_id")
      HostLiveness.joins(:host).where(host_id: left, hosts: { enrollment_state: "active" }).where.not(liveness_status: "online").count
    end
  end
end
