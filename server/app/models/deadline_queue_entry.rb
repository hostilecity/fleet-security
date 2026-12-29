# A host whose deadlines DeadlineJob has to work out again (SLA-POLICY #551, ADR 0051). Appended by finding_deadlines_queue
# and Deadlines, so a host can be in it more than once.
class DeadlineQueueEntry < ApplicationRecord
  self.table_name = "deadline_queue"
end
