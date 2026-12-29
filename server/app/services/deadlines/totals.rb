module Deadlines
  # The fleet's open deadlines now, in one statement over the hosts' counts (SLA-POLICY #551, ADR 0051), for the operator API,
  # the command line and the daily totals. Active hosts only. It says of each finding what State does: what cannot be relied on
  # is in unknown, with the first reason that holds (because), never in due. A finding without a fix is in none of them, and
  # those of a host that was not worked out by this policy yet cannot be counted: the host is in hosts_not_worked_out.
  class Totals
    COUNTS = %i[hosts hosts_unknown hosts_not_worked_out hosts_overdue overdue overdue_known_exploited due].freeze
    # A host's own reason, in State::UNKNOWN's order, as its place there; NULL when its data can be relied on.
    HOST_REASON = <<~SQL.squish.freeze
      CASE WHEN d.host_id IS NULL OR EXISTS (SELECT 1 FROM deadline_queue q WHERE q.host_id = s.host_id AND q.kind > 0)
                OR s.vuln_evaluated AND (e.package_set_id IS DISTINCT FROM p.package_set_id OR e.retriage_requested_at IS NOT NULL) THEN 1
           WHEN NOT s.vuln_evaluated THEN 2
           WHEN p.received_at IS NULL OR p.received_at < :reported_since THEN 3
           WHEN e.ecosystem IS NULL OR e.ecosystem = ANY (ARRAY[:stale]::text[]) THEN 4 END
    SQL
    # - late: findings that CISA's list names and a triage run has yet to flag. Looked for only while a run or a change waits.
    # - c: the host's counts, taken again for a host one of whose days has passed since they were written (a minute at most).
    # - x: of its deadlines to come, and of its findings without days, those that CISA's list leaves open.
    SQL = <<~SQL.squish.freeze
      WITH names AS MATERIALIZED (SELECT array_agg(n) AS list FROM kev_entries k CROSS JOIN LATERAL unnest(#{AdvisoryCves.forms_sql('k.cve_id')}) n WHERE :flags_pending),
      listed AS MATERIALIZED (SELECT a.id FROM advisories a WHERE :flags_pending AND (a.advisory_id = ANY ((SELECT list FROM names)::varchar[]) OR a.aliases && (SELECT list FROM names)::varchar[])),
      late AS MATERIALIZED (
        SELECT f.host_id, count(*) FILTER (WHERE o.start_exact AND o.due_at >= :now AND h.exploited_days < o.days) AS due, count(*) FILTER (WHERE o.id IS NULL) AS without
          FROM listed l JOIN vulnerability_findings f ON f.advisory_id = l.id AND f.bucket = 1 AND NOT f.kev
          JOIN host_deadlines h ON h.host_id = f.host_id AND h.policy_id = :policy AND h.exploited_days IS NOT NULL
          LEFT JOIN finding_deadlines o ON o.finding_id = f.id AND o.ended_at IS NULL GROUP BY f.host_id),
      hosts AS (
        SELECT d.host_id, c.*, #{HOST_REASON} AS reason,
               COALESCE(CASE WHEN :exploited_stale THEN c.due_unless_listed ELSE l.due END, 0) AS due_open, COALESCE(CASE WHEN :exploited_stale THEN d.none_unless_listed ELSE l.without END, 0) AS none_open
          FROM host_compliance_summaries s
          LEFT JOIN host_deadlines d ON d.host_id = s.host_id AND d.policy_id = :policy
          LEFT JOIN host_vulnerability_evaluations e ON e.host_id = s.host_id
          LEFT JOIN host_package_sets p ON p.host_id = s.host_id
          LEFT JOIN late l ON l.host_id = s.host_id
          CROSS JOIN LATERAL (
            SELECT d.overdue, d.overdue_known_exploited, d.due, d.due_unless_listed, d.start_unknown WHERE d.next_due_at >= :now OR d.next_due_at IS NULL
            UNION ALL
            SELECT count(*) FILTER (WHERE o.due_at < :now), count(*) FILTER (WHERE o.due_at < :now AND o.known_exploited), count(*) FILTER (WHERE o.due_at >= :now AND o.start_exact),
                   count(*) FILTER (WHERE o.due_at >= :now AND o.start_exact AND NOT o.known_exploited AND d.exploited_days < o.days), count(*) FILTER (WHERE o.due_at >= :now AND NOT o.start_exact)
              FROM finding_deadlines o WHERE o.host_id = d.host_id AND o.ended_at IS NULL AND d.next_due_at < :now HAVING d.next_due_at < :now) c
         WHERE s.enrollment_state = 'active')
      SELECT count(*), count(reason), count(*) FILTER (WHERE reason = 1), count(*) FILTER (WHERE overdue > 0), sum(overdue), sum(overdue_known_exploited),
             sum(due - due_open) FILTER (WHERE reason IS NULL),
             #{(1..4).map { |place| "sum(due + start_unknown + none_open) FILTER (WHERE reason = #{place})" }.join(', ')},
             sum(start_unknown) FILTER (WHERE reason IS NULL), sum(due_open + none_open) FILTER (WHERE reason IS NULL)
        FROM hosts
    SQL

    # A count each; because: { reason => how many of unknown }, every reason of State::UNKNOWN. stale: a source the deadlines
    # depend on is old or missing for some host.
    Result = Data.define(*COUNTS, :because, :stale) do
      def unknown = because.values.sum
    end

    def self.load(policy, now: Time.current)
      old = Advisories::Freshness.statuses(now:, refused: false).select(&:stale).map(&:ecosystem)
      exploited_stale = policy.exploited_days? && Deadlines.exploited_stale?(now:)
      binds = { policy: policy.id, now:, reported_since: now - Setting.vulnerability_badges[:report_max_age], stale: old.presence || [ "" ], exploited_stale:,
                flags_pending: policy.exploited_days? && !exploited_stale && flags_pending? }
      values = ApplicationRecord.connection.select_rows(ApplicationRecord.sanitize_sql_array([ SQL, binds ])).first.map(&:to_i)
      because = State::UNKNOWN.zip(values.drop(COUNTS.size)).to_h
      # Listed and not flagged yet is a finding not worked out; without a fresh list nothing is known of it.
      unless exploited_stale
        because["not_worked_out"] += because["known_exploited_data_stale"]
        because["known_exploited_data_stale"] = 0
      end
      Result.new(**COUNTS.zip(values).to_h, because:, stale: exploited_stale || HostComplianceSummary.exists?(enrollment_state: "active", distribution: old))
    end

    # Whether a finding can be on CISA's list without its flag saying so.
    def self.flags_pending? = TriageSignalChange.exists?(kind: %w[kev kev_all]) || EvaluationRun.exists?(kind: %w[triage advisories], state: %w[queued running failed])
    private_class_method :flags_pending?
  end
end
