module LoadTest
  # One check-in (FR-S.8, docs/backlog/specs/lt-fill.md): brings the unfinished test up to date with what the container says,
  # ends it when the real server suffers, and answers what the container has to do.
  #
  # The container runs a test only while the app names it in its answers. A test is given to one start of the supervisor
  # only, told by its boot id: whatever becomes of that one, no other ever starts the test again. And none learns of a test
  # that was requested over a minute ago, so none starts when nobody expects it any more: after a restored backup, or a
  # long time without answers.
  class Exchange
    START_WITHIN = 1.minute
    DEPLOY_WITHIN = 1.hour # a new container that long after the last word of a test is no sign of a deploy

    def self.call(report) = new(report).call

    def initialize(report)
      @report = report.symbolize_keys
    end

    def call
      LoadTestRun.transaction do
        run = LoadTestRun.unfinished.lock.first
        LoadTestCheckIn.record!(@report.except(:ended))
        run ? answer(run) : { command: "wait" }
      end
    end

    private

    def answer(run)
      ended(run)
      return absent(run) unless @report[:run]
      return { command: "wait" } if @report[:run] != run.id # it ends the one it has

      progress(run)
      watch_real_server(run) unless run.end_reason
      run.end_reason ? { command: "stop", reason: run.end_reason } : go(run)
    end

    # How the container says the test ended. It may be the last check-in of the one, or the first of the next. A reason of
    # the app's own is recorded already when the container repeats it, and is not the container's to give.
    def ended(run)
      result = @report[:ended]
      return unless result && result["run"] == run.id

      run.update!(result.slice("hosts_done", "disk_used_bytes"))
      return unless CheckInReport::REASONS.include?(result["reason"])

      run.stop!(result["reason"], at: Time.zone.at(result["at"]).clamp(run.created_at, Time.current), figure: result["figure"])
    end

    # The container runs no test: it has not begun this one yet, or it started afresh since. The test is finished once
    # nothing of it is left.
    def absent(run)
      return give(run) if startable?(run)

      run.stop!(deployed?(run) ? "deploy" : "interrupted")
      run.update!(state: "finished") unless @report[:left_bytes]
      { command: "wait" }
    end

    # The same start may be told twice: its first answer may have been lost.
    def startable?(run)
      run.state == "requested" && run.end_reason.nil? && run.created_at > START_WITHIN.ago && [ nil, @report[:boot] ].include?(run.boot)
    end

    def give(run)
      run.update!(boot: @report[:boot], instance: @report[:instance])
      go(run)
    end

    # A deploy makes a new container; anything else starts the same one again. So does a restored backup find another one.
    def deployed?(run) = run.instance && run.instance != @report[:instance] && run.updated_at > DEPLOY_WITHIN.ago

    def progress(run)
      run.assign_attributes(updated_at: Time.current, **@report.slice(:hosts_done, :disk_used_bytes))
      run.state = @report[:state] unless run.end_reason
      run.begin!(RealServer.heartbeat_seconds) if run.state == "running"
      run.measured(@report) unless run.end_reason
      run.save!
    end

    def watch_real_server(run)
      failed = (RealServer.failing - run.failing_at_start).first
      gone = RealServer.gone_offline_since(run.created_at)
      if failed then run.stop!(failed)
      elsif Limits.hosts_gone?(gone, run.online_at_start) then run.stop!("hosts_offline", figure: gone)
      end
    end

    def go(run) = { command: "run", run: { id: run.id, hosts: run.hosts, data: run.data, minutes: run.minutes, arrival: run.arrival, seed: run.seed } }
  end
end
