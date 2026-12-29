# One deadline of a finding: since when it counts, how many days, when it is due and how it ended (SLA-POLICY #551, ADR 0051).
# Written only by Deadlines::Sync. A finding has at most one that has not ended; one that ended is never changed. Kept for the
# retention window after it ended. No foreign keys: a finding is deleted before its last deadline.
class FindingDeadline < ApplicationRecord
  OUTCOMES = %w[met missed unknown none].freeze

  scope :open, -> { where(ended_at: nil) }
end
