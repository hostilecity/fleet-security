# The events of one kind that were raised within one window, and so are told in one message (FR-6.5, ADR 0042,
# Alerts::Dispatch).
class AlertBatch < ApplicationRecord
  has_many :alert_events, dependent: nil
  has_many :alert_deliveries, dependent: nil

  scope :not_dispatched, -> { where(dispatched_at: nil) }
  # Nothing refers to it any more (Retention deletes events and deliveries first).
  UNUSED = <<~SQL.squish.freeze
    alert_batches.dispatched_at IS NOT NULL
    AND NOT EXISTS (SELECT 1 FROM alert_events e WHERE e.alert_batch_id = alert_batches.id)
    AND NOT EXISTS (SELECT 1 FROM alert_deliveries d WHERE d.alert_batch_id = alert_batches.id)
    AND NOT EXISTS (SELECT 1 FROM alert_digest_entries g WHERE g.alert_batch_id = alert_batches.id)
  SQL
end
