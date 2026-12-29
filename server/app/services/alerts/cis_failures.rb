module Alerts
  # CIS failures and the exceptions to them (FR-6.5, FR-6.6, ADR 0042 and 0044). A failure an exception covers is known, so it
  # raises no alert; it is told when no exception covers it any more and the check still fails.
  module CisFailures
    # Hosts held at once while their failures are told, as an evaluation holds them (CisEvaluation::LOCK_CHUNK).
    BATCH = 100
    LOCK_KEY = "alerts:cis_exceptions".freeze
    LOCK_TIMEOUT = "5s".freeze
    RANKS = "ARRAY['low', 'medium', 'high', 'critical']".freeze

    # The stored failures the ended or suspended exceptions (:ids) named, with the severity they count at now and when the
    # last of those exceptions stopped covering them: its end, its suspension, or the end of its last day. A failure counted
    # above an exception's severity was never covered by it, and was told when it came.
    UNCOVERED = <<~SQL.squish.freeze
      SELECT r.host_id, r.cis_rule_id, cv.severity, max(LEAST(e.ended_at, e.suspended_at, (e.expires_on + 1)::timestamp)) AS since
        FROM cis_exceptions e
        JOIN cis_rules ru ON ru.id = e.cis_rule_id AND ru.enabled
        JOIN cis_rule_versions cv ON cv.id = ru.current_version_id
        JOIN cis_results r ON r.cis_rule_id = e.cis_rule_id AND r.result = 'fail'
        LEFT JOIN cis_rule_versions rv ON rv.id = r.cis_rule_version_id
        JOIN hosts h ON h.id = r.host_id AND h.enrollment_state <> 'retired' AND (h.id = e.host_id OR h.tags @> ARRAY[e.tag])
       WHERE e.id IN (:ids) AND (e.ended_at IS NOT NULL OR e.suspended_at IS NOT NULL)
         AND (e.suspended_at IS NOT NULL
              OR array_position(#{RANKS}, COALESCE(rv.severity, cv.severity)::text) <= array_position(#{RANKS}, e.severity::text))
    SQL

    module_function

    # The failures ([{ host_id:, subject: rule id, ... }]) without those an exception covers now. Call it in an evaluation's
    # transaction, once the results are stored: cis_excepted_failures reads them. Its lock, shared and held to the commit, lets
    # tell_uncovered! wait for an evaluation that still saw an exception in force. Read only when an alert rule takes failures.
    def not_excepted(failures)
      return failures if failures.empty? || Alerts.threshold(CIS_FAILED).nil?

      connection.execute("SELECT pg_advisory_xact_lock_shared(hashtext('#{LOCK_KEY}'))")
      covered = covered(failures.pluck(:host_id).uniq)
      failures.reject { |failure| covered.include?(failure.values_at(:host_id, :subject)) }
    end

    # Raises an event for each failure that these exceptions no longer cover and no other does (CisExceptions::Recount, after
    # one ended or was suspended). What was told before the exception stopped covering it is over, so it is told again; what
    # was told since is not. So a second run adds nothing. Each batch locks its hosts first, as an evaluation does, so it
    # never tells of a check that passes meanwhile. Returns how many failures it found.
    def tell_uncovered!(exception_ids, now: Time.current)
      return 0 if exception_ids.empty? || Alerts.threshold(CIS_FAILED).nil?

      ScopedLockTimeout.within(connection, LOCK_TIMEOUT) { |locked| locked.execute("SELECT pg_advisory_xact_lock(hashtext('#{LOCK_KEY}'))") }
      hosts = select("SELECT DISTINCT host_id FROM (#{UNCOVERED} GROUP BY 1, 2, 3) u ORDER BY 1", ids: exception_ids).flatten
      hosts.each_slice(BATCH).sum do |slice|
        AlertEvent.transaction do
          locked = Host.lock.where(id: slice).order(:id).pluck(:id)
          failures = select("#{UNCOVERED} AND r.host_id IN (:hosts) GROUP BY 1, 2, 3 ORDER BY 1, 2", ids: exception_ids, hosts: locked)
          covered = covered(locked)
          failures.reject! { |host_id, rule_id, *| covered.include?([ host_id, rule_id ]) }
          tell!(failures, now)
          failures.size
        end
      end
    end

    def tell!(failures, now)
      return if failures.empty?

      told = AlertEvent.uncleared.where(kind: CIS_FAILED, host_id: failures.map(&:first)).pluck(:host_id, :subject, :occurred_at).to_h { |host_id, subject, at| [ [ host_id, subject ], at ] }
      over = failures.filter_map { |host_id, rule_id, _, since| [ host_id, rule_id ] if told[[ host_id, rule_id.to_s ]]&.before?(since) }
      Alerts.clear!(CIS_FAILED, over, now:)
      Alerts.record!(CIS_FAILED, failures.map { |host_id, rule_id, severity, _| { host_id:, subject: rule_id, severity:, details: { Message::EXCEPTION_ENDED => true } } }, now:)
    end

    # The [host id, rule id] pairs an exception covers now.
    def covered(host_ids) = select("SELECT DISTINCT host_id, cis_rule_id FROM cis_excepted_failures(ARRAY[:hosts]::bigint[])", hosts: host_ids).to_set

    def select(sql, **values) = connection.select_all(AlertEvent.sanitize_sql_array([ sql, values ])).cast_values
    def connection = AlertEvent.connection

    private_class_method :tell!, :covered, :select, :connection
  end
end
