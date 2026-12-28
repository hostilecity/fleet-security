# Which alert events go to which destination (FR-6.5, ADR 0042): event kinds, host tags (any of them; none for every
# host), and a minimum severity. Changed only through Alerts::Setup, which audits.
class AlertRule < ApplicationRecord
  belongs_to :alert_destination

  validates :name, presence: true, length: { maximum: AlertDestination::NAME_MAX }, format: { without: /[[:cntrl:]]/, message: "has characters that cannot be shown" }

  # The rules that send now: neither they nor their destination is paused.
  scope :sending, -> { joins(:alert_destination).where(paused_at: nil, alert_destinations: { paused_at: nil }) }
  scope :of_kind, ->(kind) { where("alert_rules.kinds @> ARRAY[?]::varchar[]", kind) }
end
