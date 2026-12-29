# A batch of events that a rule which sends once a day tells in its next digest (FR-6.5, ADR 0050, Alerts::Digests).
class AlertDigestEntry < ApplicationRecord
  belongs_to :alert_rule
  belongs_to :alert_batch
end
