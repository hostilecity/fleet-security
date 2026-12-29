# One message to one destination, and what became of it (FR-6.5, ADR 0042, Alerts::Deliver). body is exactly what is
# signed and sent to a webhook, and what the message to a chat or an email is written from (ADR 0050); uid is the delivery id the receiver sees, the same on every try.
#
# States: pending (next_attempt_at says when it is tried), sending (a try has started; next_attempt_at is when it counts
# as lost, and is made again), delivered, failed.
class AlertDelivery < ApplicationRecord
  FINISHED = %w[delivered failed].freeze

  belongs_to :alert_destination
  belongs_to :alert_rule, optional: true # none for a test, or once the rule was deleted
  belongs_to :alert_batch, optional: true # none for a test or a message sent again
  belongs_to :sent_by_operator, class_name: "Operator", optional: true # who sent a test, or a message again, from the dashboard

  belongs_to :resent_from, class_name: "AlertDelivery", optional: true # the first message, for one sent again

  # Too old to be sent (Alerts::Deliver gives it up unsent), though it may still be waiting.
  def expired? = state == "pending" && created_at < Alerts::Deliver::EXPIRES.ago

  # The message as the receiver got it.
  def message = @message ||= JSON.parse(body)

  # A time to wait for holds only if it was set in what is still the past: one set before the clock was set back would not come
  # for as long as it was set back.
  DUE = <<~SQL.squish.freeze
    alert_deliveries.next_attempt_at IS NOT NULL
    AND (alert_deliveries.next_attempt_at <= :now OR coalesce(alert_deliveries.last_attempt_at, alert_deliveries.created_at) > :ahead)
    AND (alert_destinations.rests_until IS NULL OR alert_destinations.rests_until <= :now OR alert_destinations.last_attempt_at > :ahead)
  SQL
  scope :due, ->(now) { joins(:alert_destination).where(alert_destinations: { paused_at: nil }).where(DUE, now:, ahead: now + Alerts::AHEAD) }
end
