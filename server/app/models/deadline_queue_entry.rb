# A host whose deadlines DeadlineJob has to work out again (SLA-POLICY #551, ADR 0051). Appended by finding_deadlines_queue
# and Deadlines, so a host can be in it more than once.
class DeadlineQueueEntry < ApplicationRecord
  self.table_name = "deadline_queue"

  ROUTINE = 0 # looked at again though nothing is known to have changed
  CHANGED = 1 # findings entered or left Fix available
  MOVED = 2   # what the days depend on changed

  # A change waits, so what is stored for the host may no longer hold.
  scope :waiting, -> { where(kind: CHANGED..) }
end
