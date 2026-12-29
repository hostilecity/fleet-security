module Deadlines
  # The fleet's open deadlines now, in one statement over the hosts' counts (SLA-POLICY #551, ADR 0051), for the operator API,
  # the command line and the daily totals. Active hosts only. A host whose data does not allow it (State::UNKNOWN) adds
  # nothing to due: its deadlines still to come are counted as unknown, and the host in hosts_unknown.
  class Totals
    COUNTS = %i[hosts hosts_unknown hosts_overdue overdue overdue_known_exploited due unknown start_unknown].freeze
    SQL = <<~SQL.squish.freeze
      SELECT count(*), count(*) FILTER (WHERE NOT k.yes), count(*) FILTER (WHERE d.overdue > 0), COALESCE(sum(d.overdue), 0), COALESCE(sum(d.overdue_known_exploited), 0),
             COALESCE(sum(u.due) FILTER (WHERE k.yes), 0), COALESCE(sum(d.start_unknown + d.due - CASE WHEN k.yes THEN u.due ELSE 0 END), 0),
             COALESCE(sum(d.start_unknown), 0)
        FROM host_compliance_summaries s
        LEFT JOIN host_deadlines d ON d.host_id = s.host_id AND d.policy_id = :policy
        LEFT JOIN host_vulnerability_evaluations e ON e.host_id = s.host_id
        LEFT JOIN host_package_sets p ON p.host_id = s.host_id
        CROSS JOIN LATERAL (SELECT s.vuln_evaluated AND d.host_id IS NOT NULL AND COALESCE(d.next_due_at >= :now, true) AND COALESCE(p.received_at >= :reported_since, false)
                                   AND e.package_set_id IS NOT DISTINCT FROM p.package_set_id AND e.retriage_requested_at IS NULL
                                   AND COALESCE(NOT e.ecosystem = ANY (ARRAY[:stale]::text[]), false)
                                   AND NOT EXISTS (SELECT 1 FROM deadline_queue q WHERE q.host_id = s.host_id) AS yes) k
        CROSS JOIN LATERAL (SELECT d.due - CASE WHEN :exploited_unsure THEN d.due_unless_listed ELSE 0 END AS due) u
       WHERE s.enrollment_state = 'active'
    SQL

    # A count each, and stale: a source the deadlines depend on is old or missing for some host.
    Result = Data.define(*COUNTS, :stale)

    def self.load(policy, now: Time.current)
      stale = Advisories::Freshness.statuses(now:, refused: false).select(&:stale).map(&:ecosystem)
      unsure = policy.days.key?("known_exploited") || policy.tag_days.values.any? { |days| days.key?("known_exploited") } ? Deadlines.exploited_unsure?(now:) : false
      binds = { policy: policy.id, now:, reported_since: now - Setting.vulnerability_badges[:report_max_age], stale: stale.presence || [ "" ], exploited_unsure: unsure }
      values = ApplicationRecord.connection.select_rows(ApplicationRecord.sanitize_sql_array([ SQL, binds ])).first
      Result.new(**COUNTS.zip(values.map(&:to_i)).to_h, stale: unsure || HostComplianceSummary.exists?(enrollment_state: "active", distribution: stale))
    end
  end
end
