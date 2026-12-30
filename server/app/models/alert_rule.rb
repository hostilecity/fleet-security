# Which alert events go to which destination (FR-6.5, ADR 0042): event kinds, host tags (any of them; none for every
# host), and a minimum severity; at once, or once a day at an hour of a time zone (ADR 0050). Changed only through Alerts::Setup, which audits.
class AlertRule < ApplicationRecord
  belongs_to :alert_destination

  validates :name, presence: true, length: { maximum: AlertDestination::NAME_MAX }, format: { without: /[[:cntrl:]]/, message: "has characters that cannot be shown" }

  # The rules that send now: neither they nor their destination is paused.
  scope :sending, -> { joins(:alert_destination).where(paused_at: nil, alert_destinations: { paused_at: nil }) }
  scope :of_kind, ->(kind) { where("alert_rules.kinds @> ARRAY[?]::varchar[]", kind) }

  # The IANA names this server knows.
  def self.time_zones = @time_zones ||= [ "UTC", *TZInfo::Timezone.all_identifiers.grep(%r{\A(?!Etc/|SystemV/|US/)[A-Z][A-Za-z_]+/}).sort ].freeze
  def self.time_zone?(name) = time_zones.include?(name)

  def digest? = !digest_hour.nil?

  # When the first digest after a time is due, or nil for a rule that sends at once. An hour that the clocks skip that day is
  # the next one, and one that comes twice is the first.
  def digest_after(time)
    return unless digest?

    zone = ActiveSupport::TimeZone[digest_time_zone]
    today = time.in_time_zone(zone).to_date
    (0..2).lazy.map { |days| (today + days).then { |day| zone.local(day.year, day.month, day.day, digest_hour) } }.find { |at| at > time }.utc
  end
end
