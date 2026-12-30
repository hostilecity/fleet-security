module Deadlines
  # The fleet's open deadlines now, in one statement over the hosts' counts (SLA-POLICY #551, ADR 0051), for the operator API,
  # the command line and the daily totals. Active hosts only. It says of each finding what State does: what cannot be relied on
  # is in unknown, with the first reason that holds (because), never in due. A finding without a fix is in none of them, and
  # those of a host that was not worked out by this policy yet cannot be counted: the host is in hosts_not_worked_out.
  class Totals
    COUNTS = %i[hosts hosts_unknown hosts_not_worked_out hosts_overdue overdue overdue_known_exploited due].freeze
    # A host's own reason, in State::UNKNOWN's order, as its place there; NULL when its data can be relied on.
    HOST_REASON = <<~SQL.squish.freeze
      CASE WHEN d.host_id IS NULL OR w.host_id IS NOT NULL
                OR s.vuln_evaluated AND (e.package_set_id IS DISTINCT FROM p.package_set_id OR e.retriage_requested_at IS NOT NULL) THEN 1
           WHEN NOT s.vuln_evaluated THEN 2
           WHEN p.received_at IS NULL OR p.received_at < :reported_since THEN 3
           WHEN e.ecosystem IS NULL OR e.ecosystem = ANY (ARRAY[:stale]::text[]) THEN 4 END
    SQL
    # - late: findings that CISA's list names and a triage run has yet to flag: not worked out, whatever else holds for
    #   their host. Looked for only while a run or a change
    #   waits, in one pass over the advisories: overlapping their aliases with the whole list took 1.4 s for 20,000 of them.
    # - passed: the counts taken again of the hosts one of whose days has passed since they were written (a minute at most).
    # - due_open, none_open: of a host's deadlines to come, and of its findings without days, those that an old or missing CISA list
    #   leaves open.
    # hosts is MATERIALIZED: inlined, its reason is worked out once for each sum, and compiling that took 0.9 s.
    HOSTS = <<~SQL.squish.freeze
      WITH names AS MATERIALIZED (SELECT n.name FROM kev_entries k CROSS JOIN LATERAL unnest(#{AdvisoryCves.forms_sql('k.cve_id')}) n(name) WHERE :flags_pending),
      listed AS MATERIALIZED (SELECT DISTINCT a.id FROM advisories a CROSS JOIN LATERAL unnest(a.aliases || a.advisory_id) u(name) JOIN names n ON n.name = u.name WHERE :flags_pending),
      late AS MATERIALIZED (
        SELECT f.host_id, count(*) FILTER (WHERE o.start_exact AND o.due_at >= :now AND h.exploited_days < o.days) AS due,
               count(*) FILTER (WHERE NOT o.start_exact AND o.due_at >= :now AND h.exploited_days < o.days) AS start, count(*) FILTER (WHERE o.id IS NULL) AS without
          FROM listed l JOIN vulnerability_findings f ON f.advisory_id = l.id AND f.bucket = 1 AND NOT f.kev
          JOIN host_deadlines h ON h.host_id = f.host_id AND h.policy_id = :policy AND h.exploited_days IS NOT NULL
          LEFT JOIN finding_deadlines o ON o.finding_id = f.id AND o.ended_at IS NULL GROUP BY f.host_id),
      passed AS MATERIALIZED (
        SELECT d.host_id, count(*) FILTER (WHERE o.due_at < :now) AS overdue, count(*) FILTER (WHERE o.due_at < :now AND o.known_exploited) AS overdue_known_exploited,
               count(*) FILTER (WHERE o.due_at >= :now AND o.start_exact) AS due,
               count(*) FILTER (WHERE o.due_at >= :now AND o.start_exact AND NOT o.known_exploited AND d.exploited_days < o.days) AS due_unless_listed,
               count(*) FILTER (WHERE o.due_at >= :now AND NOT o.start_exact) AS start_unknown
          FROM host_deadlines d JOIN finding_deadlines o ON o.host_id = d.host_id AND o.ended_at IS NULL WHERE d.policy_id = :policy AND d.next_due_at < :now GROUP BY d.host_id),
      waiting AS MATERIALIZED (SELECT DISTINCT q.host_id FROM deadline_queue q WHERE q.kind > 0),
      hosts AS MATERIALIZED (
        SELECT s.host_id, COALESCE(c.overdue, d.overdue) AS overdue, COALESCE(c.overdue_known_exploited, d.overdue_known_exploited) AS overdue_known_exploited, COALESCE(c.due, d.due) AS due,
               COALESCE(c.start_unknown, d.start_unknown) AS start_unknown, #{HOST_REASON} AS reason,
               CASE WHEN :exploited_stale THEN COALESCE(c.due_unless_listed, d.due_unless_listed, 0) ELSE 0 END AS due_open, CASE WHEN :exploited_stale THEN COALESCE(d.none_unless_listed, 0) ELSE 0 END AS none_open,
               COALESCE(l.due, 0) AS late_due, COALESCE(l.start, 0) AS late_start, COALESCE(l.due + l.start + l.without, 0) AS late
          FROM host_compliance_summaries s
          LEFT JOIN host_deadlines d ON d.host_id = s.host_id AND d.policy_id = :policy
          LEFT JOIN host_vulnerability_evaluations e ON e.host_id = s.host_id
          LEFT JOIN host_package_sets p ON p.host_id = s.host_id
          LEFT JOIN late l ON l.host_id = s.host_id
          LEFT JOIN passed c ON c.host_id = d.host_id
          LEFT JOIN waiting w ON w.host_id = s.host_id
         WHERE s.enrollment_state = 'active')
    SQL
    SQL = <<~SQL.squish.freeze
      #{HOSTS}
      SELECT count(*), count(reason), count(*) FILTER (WHERE reason = 1), count(*) FILTER (WHERE overdue > 0), sum(overdue), sum(overdue_known_exploited),
             sum(due - due_open - late_due) FILTER (WHERE reason IS NULL),
             COALESCE(sum(due + start_unknown + none_open) FILTER (WHERE reason = 1), 0) + COALESCE(sum(late) FILTER (WHERE reason IS DISTINCT FROM 1), 0) + COALESCE(sum(late - late_due - late_start) FILTER (WHERE reason = 1), 0),
             #{(2..4).map { |place| "sum(due + start_unknown + none_open - late_due - late_start) FILTER (WHERE reason = #{place})" }.join(', ')},
             sum(start_unknown - late_start) FILTER (WHERE reason IS NULL), sum(due_open + none_open) FILTER (WHERE reason IS NULL)
        FROM hosts
    SQL

    # The hosts with a deadline that is not known: those behind unknown and hosts_unknown.
    UNKNOWN_HOSTS = "#{HOSTS} SELECT host_id FROM hosts WHERE reason IS NOT NULL OR start_unknown + due_open + none_open + late > 0".freeze

    # The hosts with findings counted under host_not_evaluated and package_report_old.
    NO_DATA_HOSTS = "#{HOSTS} SELECT host_id FROM hosts WHERE reason IN (2, 3) AND due + start_unknown + none_open - late_due - late_start > 0".freeze

    # A count each; because: { reason => how many of unknown }, every reason of State::UNKNOWN. stale: a source the deadlines
    # depend on is old or missing for some host.
    Result = Data.define(*COUNTS, :because, :stale) do
      def unknown = because.values.sum
    end

    def self.load(policy, now: Time.current)
      binds = binds(policy, now:)
      values = ApplicationRecord.connection.select_rows(ApplicationRecord.sanitize_sql_array([ SQL, binds ])).first.map(&:to_i)
      because = State::UNKNOWN.zip(values.drop(COUNTS.size)).to_h
      Result.new(**COUNTS.zip(values).to_h, because:, stale: binds[:exploited_stale] || HostComplianceSummary.exists?(enrollment_state: "active", distribution: binds[:stale]))
    end

    # What SQL and UNKNOWN_HOSTS are asked with.
    def self.binds(policy, now:)
      old = Advisories::Freshness.statuses(now:, refused: false).select(&:stale).map(&:ecosystem)
      exploited_stale = policy.exploited_days? && Deadlines.exploited_stale?(now:)
      { policy: policy.id, now:, reported_since: now - Setting.vulnerability_badges[:report_max_age], stale: old.presence || [ "" ], exploited_stale:,
        flags_pending: policy.exploited_days? && !exploited_stale && flags_pending? }
    end

    # Whether a finding can be on CISA's list without its flag saying so.
    def self.flags_pending? = TriageSignalChange.exists?(kind: %w[kev kev_all]) || EvaluationRun.exists?(kind: %w[triage advisories], state: %w[queued running failed])
    private_class_method :flags_pending?
  end
end
