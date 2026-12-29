# A host's counts of its open deadlines, under the policy in policy_id (SLA-POLICY #551, ADR 0051). Derived: Deadlines::Sync
# writes it with the deadlines. A host without a row, or with another policy than the one in force, has not been worked out.
class HostDeadlines < ApplicationRecord
  self.table_name = "host_deadlines"
end
