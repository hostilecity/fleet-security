# One change worth an alert (FR-6.5, ADR 0042): its kind, the host and subject it is about, and when. Written by
# Alerts.record! in the change's own transaction. The unique index on (host, kind, subject) of uncleared rows allows one
# event for each condition until Alerts.clear! says it is over. host_id has no foreign key (see the migration).
class AlertEvent < ApplicationRecord
  belongs_to :host, optional: true

  scope :uncleared, -> { where(cleared_at: nil) }
  # Not yet part of a message.
  scope :waiting, -> { where(alert_batch_id: nil) }
end
