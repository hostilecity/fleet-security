module FleetDemo
  # What the agent of a demo host does with one task, through the service its API requests go to (AgentTasks): it polls, starts, and reports a
  # result. So a task's page and its audit entries are those of a real one.
  class Agent
    def initialize(seed, machine, task, day)
      @seed = seed
      @machine = machine
      @task = task
      @day = day
    end

    # Sends its reports now, and says so.
    def reports
      run(after: 20.seconds, outcome: "succeeded", exit_status: 0, output: "inventory sent\nconfiguration sent\npackages sent\n", details: { "reports_sent" => ReportRequest::TYPES }) do
        @seed.report(@machine, @day, every: true)
      end
    end

    # Its packages are upgraded: the day's report, sent minutes later, has the new versions.
    def upgraded
      names = @machine.upgraded(@day)
      raise "#{@machine.name} has nothing to upgrade #{@day} days ago" if names.empty?

      run(after: 95.seconds, outcome: "succeeded", exit_status: 0, details: { "packages_upgraded" => names.size, "reboot_required" => @machine.kernels(@day).last != @machine.running(@day) },
          output: "Reading package lists...\nThe following packages will be upgraded:\n  #{names.join(' ')}\n#{names.size} upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
    end

    def too_slow
      run(after: 60.minutes, outcome: "timed_out", output: "Reading package lists...\nGet:1 http://security.debian.org/debian-security trixie-security/main amd64 openssl\n2% [1 openssl 37.6 kB/2,300 kB]\n")
    end

    def restarted = run(after: 3.seconds, outcome: "succeeded", exit_status: 0, output: "", details: { "unit_active" => true })

    def not_restarted
      run(after: 3.seconds, outcome: "failed", reason: "nonzero_exit", exit_status: 1, details: { "unit_active" => false },
          output: "Job for nginx.service failed because the control process exited with error code.\nnginx: [emerg] host not found in upstream \"shop-app-03\" in /etc/nginx/conf.d/shop.conf:12\n")
    end

    # Its own configuration no longer allows the type.
    def refused
      claimed
      result(outcome: "refused", reason: "not_enabled_locally")
    end

    def claimed = as_host { |host| AgentTasks.poll!(host:) == @task || raise("#{@machine.name} was not given its task") }

    def running
      claimed
      @started = Time.current + 2.seconds
      @seed.later(2.seconds) { as_host { |host| AgentTasks.start!(host:, task: host.tasks.find(@task.id), agent_started_at: @started) } }
    end

    private

    # From the poll to the result, `after` later. The block is what the task does.
    def run(after:, **answer)
      running
      @seed.later(after) do
        yield if block_given?
        result(**answer)
      end
    end

    def result(outcome:, reason: nil, exit_status: nil, output: nil, details: nil)
      payload = { "schema_version" => 1, "agent_version" => @machine.agent_version, "report_id" => SecureRandom.uuid, "outcome" => outcome, "reason" => reason, "exit_status" => exit_status,
                  "started_at" => @started&.utc&.iso8601, "finished_at" => Time.current.utc.iso8601, "output" => output, "output_truncated" => false, "details" => details }
      done = as_host { |host| AgentTasks.record_result!(host:, task: host.tasks.find(@task.id), payload:) }
      raise "#{@machine.name}'s result was refused: #{done.conflict}" unless done.applied
    end

    def as_host = Host.transaction { yield AgentHostLock.lock!(host_id: @machine.host.id, credential_id: @machine.credential_id) }
  end
end
