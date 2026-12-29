# Helpers for alert specs (FR-6.5, ADR 0042).
module AlertHelpers
  # A destination made without looking its name up (AddressGuard and Setup have their own specs).
  def alert_destination(name: "Hooks", url: "https://hooks.example.com/fleet?token=t0psecret", secret: "fleet_whs_test")
    AlertDestination.create!(name:, url:, secret:, address: "hooks.example.com:443")
  end

  def alert_rule(kinds: Alerts::KINDS.keys, tags: [], min_severity: "low", destination: alert_destination, **)
    AlertRule.create!(name: "Rule", kinds: Array(kinds), tags:, min_severity: Alerts::SEVERITIES.fetch(min_severity), alert_destination: destination, **)
  end

  # The events of a kind, oldest first, as [host id, subject].
  def alert_events(kind) = AlertEvent.where(kind:).order(:id).pluck(:host_id, :subject)

  # Closes the open windows and returns the messages made, parsed.
  def dispatched_alerts(now: Alerts::Dispatch::WINDOW.from_now + 1.second)
    before = AlertDelivery.maximum(:id) || 0
    Alerts::Dispatch.run!(now:)
    AlertDelivery.where(id: (before + 1)..).order(:id).map { |delivery| JSON.parse(delivery.body) }
  end

  # What a name resolves to, for the guard.
  def resolve_alert_hosts_to(*addresses) = allow(Alerts::AddressGuard).to receive(:lookup).and_return(addresses)
end

RSpec.configure { |config| config.include AlertHelpers }
