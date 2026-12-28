require "puma/cli" # Puma.cli_config

module LoadTest
  # How this server is set up, sent to the load test's container with every answer, so that a test's copy runs the same way
  # (FR-S.8, ADR 0039).
  module RealServer
    def self.settings
      {
        web_processes:, web_threads: ProcessSizing.web_threads,
        job_processes: ProcessSizing.job_processes, job_threads: ProcessSizing.job_threads,
        realtime_threads: ProcessSizing.realtime_threads, evaluation_threads: ProcessSizing.evaluation_threads,
        liveness_seconds: Setting.liveness_thresholds.transform_values(&:to_i),
        agent_intervals: Setting.agent_intervals # only those set: agents have their own defaults
      }
    end

    # The number Puma runs, never "auto". 0 is Puma's single mode, which is one process.
    def self.web_processes = [ Puma.cli_config&.options&.fetch(:workers, 0).to_i, 1 ].max
  end
end
