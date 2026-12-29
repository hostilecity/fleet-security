module Alerts
  # The conditions no transaction of the app's makes true (FR-6.5, ADR 0042): data that went stale because nothing
  # happened, and jobs that failed (Solid Queue's rows, in another database). AlertWatchJob looks every 5 minutes. A kind
  # no rule takes, with no event left to clear, is not looked at.
  module Watch
    # A job class counts as failing until it has had no failure for this long, so a job that fails every minute is told
    # once, and one that fails again tomorrow is told again.
    JOB_QUIET = 1.hour

    module_function

    def run!(now: Time.current)
      Alerts.sync!(DATA_STALE, stale_data(now), now:) if watched?(DATA_STALE)
      Alerts.sync!(JOB_FAILED, failed_jobs(now), now:) if watched?(JOB_FAILED)
      clear_retired!(now)
    end

    def watched?(kind) = !Alerts.threshold(kind).nil? || AlertEvent.uncleared.exists?(kind:, host_id: nil)

    # { source => details } of the stale sources: each distribution's advisory data, CISA KEV and FIRST EPSS, as Data
    # sources says it. A source never imported counts only where it is missed: advisory data for a release the fleet has,
    # a signal that is turned on. Stale KEV data matters most here: no known-exploited alert comes without it.
    def stale_data(now)
      advisories = Advisories::Freshness.statuses(now:, refused: false).select(&:stale)
      used = advisories.any?(&:never?) ? HostVulnerabilityEvaluation.distinct.pluck(:ecosystem).compact.to_set { |profile| Ecosystems.primary(profile) } : Set.new
      stale = advisories.select { |status| !status.never? || used.include?(status.ecosystem) }.to_h { |status| [ "advisories:#{status.ecosystem}", status.updated_at ] }
      Signals::Freshness.statuses(now:).each do |status|
        stale["signal:#{status.signal}"] = status.updated_at if status.stale && (status.updated_at || status.configured)
      end
      stale.transform_values { |at| { updated_at: at&.utc&.iso8601 } }
    end

    # { job class => details } of the jobs that failed every try within JOB_QUIET, from the failed-jobs page's rows. The
    # error's class only: its message can quote anything. Each class's newest failure is found first and only those are
    # read: an error carries its backtrace, and a job of every host can fail at once.
    def failed_jobs(now)
      recent = SolidQueue::FailedExecution.joins(:job).where(created_at: (now - JOB_QUIET)..)
      newest = recent.order("solid_queue_jobs.class_name", created_at: :desc, id: :desc).pluck(Arel.sql("DISTINCT ON (solid_queue_jobs.class_name) solid_queue_failed_executions.id"))
      SolidQueue::FailedExecution.joins(:job).where(id: newest).pluck("solid_queue_jobs.class_name", :created_at, :error).to_h do |name, at, error|
        [ name.to_s.first(200), { failed_at: at.utc.iso8601, error_class: (error["exception_class"].to_s.first(200) if error.is_a?(Hash)) } ]
      end
    end

    # A retired host's conditions are over: nothing will report on it again.
    def clear_retired!(now)
      retired = AlertEvent.uncleared.where(host_id: Host.where(enrollment_state: "retired").select(:id))
      AlertEvent.where(id: retired.order(:id).lock.select(:id)).update_all(cleared_at: now) # in id order, as every other lock of events
    end
  end
end
