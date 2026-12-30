# A host's counts of its open deadlines, under the policy in policy_id (SLA-POLICY #551, ADR 0051). Derived: Deadlines::Sync
# writes it with the deadlines. A host without a row, or with another policy than the one in force, has not been worked out.
class HostDeadlines < ApplicationRecord
  self.table_name = "host_deadlines"

  # Counted again where a day has passed since the counts were written, a minute at most.
  OVERDUE_SQL = "CASE WHEN next_due_at < :now THEN (SELECT count(*) FROM finding_deadlines o WHERE o.host_id = host_deadlines.host_id AND o.ended_at IS NULL AND o.due_at < :now) ELSE overdue END".freeze

  # { host id => overdue findings } of the hosts that have any.
  def self.overdue(host_ids, policy, now:)
    where(host_id: host_ids, policy_id: policy.id).pluck(:host_id, Arel.sql(sanitize_sql([ OVERDUE_SQL, { now: } ]))).to_h.select { |_, count| count.positive? }
  end
end
