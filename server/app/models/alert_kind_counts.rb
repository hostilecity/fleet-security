# How often each kind of alert came up this calendar month (UTC), for the rule form (ALERT-UI #548). An event is recorded only
# while a rule takes it (ADR 0042), so a count is whole only when one rule took every event of the kind, on every host, since
# the month began. Without that, a low count or none says nothing about the fleet, and the form says so.
class AlertKindCounts
  Count = Data.define(:number, :whole)

  def initialize(now: Time.current)
    @since = now.utc.beginning_of_month
    @counts = AlertEvent.where(occurred_at: @since..).group(:kind).count
    @whole = now - @since <= Setting.retention_window ? whole_kinds : []
  end

  def [](kind) = Count.new(number: @counts.fetch(kind, 0), whole: @whole.include?(kind))

  private

  # A change or a pause since then sets updated_at, so a rule that has none sent the whole month as it is now.
  def whole_kinds
    rules = AlertRule.sending.where("cardinality(alert_rules.tags) = 0")
                     .where(alert_rules: { updated_at: ...@since }, alert_destinations: { updated_at: ...@since }).pluck(:kinds, :min_severity)
    Alerts::KINDS.filter_map do |kind, about|
      lowest = about.severity ? Alerts::SEVERITIES.fetch(about.severity) : Alerts::SEVERITIES.values.min
      kind if rules.any? { |kinds, minimum| kinds.include?(kind) && minimum <= lowest }
    end
  end
end
