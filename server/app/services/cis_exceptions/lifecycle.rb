module CisExceptions
  # How exceptions end or are suspended without an operator (CIS-EXCEPTIONS #550, ADR 0044), each audited as the system.
  module Lifecycle
    # Exceptions per transaction.
    BATCH = 100

    module_function

    # Called by CisRule#revise! in the edit's transaction, under the rule's lock: the rule's exceptions made for a lower
    # severity are suspended with the edit, so none is ever in force on a severity nobody accepted.
    def severity_raised!(rule, now: Time.current)
      severity = rule.current_version.severity
      lower = CisException::SEVERITIES.take(CisException.rank(severity))
      exceptions = CisException.current.where(cis_rule_id: rule.id, suspended_at: nil, severity: lower).order(:id).lock.to_a
      exceptions.each { |exception| suspend!(exception, severity, now:) }
      Recount.later if exceptions.any?
    end

    # The hourly pass: ends those past their last day or on a retired host, and returns how many. Suspends any that an edit
    # did not, such as one made by an older server version after a rollback: it covers nothing, and must say so.
    def sweep!(now: Time.current)
      raised = CisException.current.where(suspended_at: nil).joins(cis_rule: :current_version)
                           .where("array_position(ARRAY[:ranks], cis_rule_versions.severity::text) > array_position(ARRAY[:ranks], cis_exceptions.severity::text)", ranks: CisException::SEVERITIES)
      CisRule.where(id: raised.select(:cis_rule_id)).order(:id).pluck(:id).each do |rule_id|
        CisRule.transaction { severity_raised!(CisRule.lock("FOR NO KEY UPDATE").find(rule_id), now:) }
      end
      today = now.to_date
      ended = 0
      due = CisException.current.left_joins(:host).where("cis_exceptions.expires_on < ? OR hosts.enrollment_state = 'retired'", today)
      due.order(:id).pluck(:id).each_slice(BATCH) do |ids|
        CisException.transaction do
          CisException.current.where(id: ids).order(:id).lock.includes(:cis_rule).each do |exception|
            finish!(exception, exception.lapsed?(today) ? "expired" : "retired", now:)
            ended += 1
          end
          Recount.later
        end
      end
      ended
    end

    def finish!(exception, why, now:)
      exception.update!(ended_at: now, ended_why: why)
      action = why == "expired" ? Audit::Actions::RULE_EXCEPTION_EXPIRED : Audit::Actions::RULE_EXCEPTION_ENDED
      CisExceptions.audit(exception, action, actor: Audit::SYSTEM, changes: { "ended_why" => CisException::ENDINGS.fetch(why), "until" => exception.expires_on.iso8601 }, request_id: nil)
    end

    def suspend!(exception, severity, now:)
      exception.update!(suspended_at: now, suspended_severity: severity)
      CisExceptions.audit(exception, Audit::Actions::RULE_EXCEPTION_SUSPENDED, actor: Audit::SYSTEM, changes: { "severity" => [ exception.severity, severity ] })
    end
    private_class_method :suspend!
  end
end
