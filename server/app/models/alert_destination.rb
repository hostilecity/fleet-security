# Where alerts are sent (FR-6.5, ADR 0042): a webhook. Its URL (often a secret itself) and signing secret are encrypted
# (FLEET_ENCRYPTION_KEY) and never shown, logged, or audited; address, the URL's host and port, is what is shown.
# Changed only through Alerts::Setup, which checks the address and audits.
class AlertDestination < ApplicationRecord
  NAME_MAX = 100

  encrypts :url, :secret

  has_many :alert_rules, dependent: nil
  has_many :alert_deliveries, dependent: nil

  validates :name, presence: true, length: { maximum: NAME_MAX }, format: { without: /[[:cntrl:]]/, message: "has characters that cannot be shown" }

  scope :enabled, -> { where(enabled: true) }
end
