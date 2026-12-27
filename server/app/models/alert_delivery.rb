# One message to one destination, and what became of it (FR-6.5, ADR 0042, Alerts::Deliver). body is exactly what is
# signed and sent; uid is the delivery id the receiver sees, the same on every try.
#
# States: pending (next_attempt_at says when it is tried), sending (a try has started; next_attempt_at is when it counts
# as lost, and is made again), delivered, failed.
class AlertDelivery < ApplicationRecord
  FINISHED = %w[delivered failed].freeze

  belongs_to :alert_destination
  belongs_to :alert_rule, optional: true # none for a test, or once the rule was deleted
  belongs_to :alert_batch, optional: true

  scope :due, ->(now) { joins(:alert_destination).where(next_attempt_at: ..now, alert_destinations: { paused_at: nil }) }
end
