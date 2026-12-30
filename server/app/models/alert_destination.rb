# Where alerts are sent (FR-6.5, ADR 0042, ADR 0050): a webhook, a Slack or Microsoft Teams channel (through its webhook), or
# an email address. A URL (often a secret itself) and a webhook's signing secret are encrypted (FLEET_ENCRYPTION_KEY) and never
# shown, logged, or audited; address, the URL's host and port or the email address, is what is shown and audited.
# Changed only through Alerts::Setup, which checks the address and audits.
class AlertDestination < ApplicationRecord
  NAME_MAX = 100
  CHANNELS = %w[slack teams email webhook].freeze

  encrypts :url, :secret

  has_many :alert_rules, dependent: nil
  has_many :alert_deliveries, dependent: nil

  validates :channel, inclusion: { in: CHANNELS }
  validates :name, presence: true, length: { maximum: NAME_MAX }, format: { without: /[[:cntrl:]]/, message: "has characters that cannot be shown" }

  # Only a webhook is signed, so only it has a secret.
  def webhook? = channel == "webhook"
  def email? = channel == "email"

  # Chats and mail servers take only so many messages (Alerts::Deliver::GAP).
  def paced? = !webhook?
end
