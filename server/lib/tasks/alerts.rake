# Alerts from a shell on the server (FR-6.5, ADR 0042, docs/operations/alerts.md): where they go, which are sent, and what
# became of them. Audited with the system actor. No second factor: these need a shell on the server; the dashboard's own
# pages will ask for it (ALERT-UI). A signing secret is printed once, to standard output only.
# Rake files load before the app, so the descriptions name the kinds and severities as text; the service checks them.
namespace :alerts do
  desc "Add a destination; a webhook's signing secret is printed once: NAME=\"Chat relay\" URL=https://hooks.example.com/fleet [CHANNEL=webhook|slack|teams], or CHANNEL=email EMAIL=ops@example.com"
  task create_destination: :environment do
    issued = AlertsTask.setup { Alerts::Setup.create_destination!(name: AlertsTask.need("NAME"), **AlertsTask.place, actor: Audit::SYSTEM) }
    puts "Created destination #{issued.record.id}, #{issued.record.name} (#{issued.record.address})."
    AlertsTask.print_secret(issued) if issued.secret
    puts "Send a test with: bin/rails alerts:test DESTINATION=#{issued.record.id}"
  end

  desc "Replace a destination's signing secret, and print the new one once: DESTINATION=1"
  task replace_secret: :environment do
    issued = AlertsTask.setup { Alerts::Setup.replace_secret!(AlertsTask.destination!, actor: Audit::SYSTEM) }
    puts "Replaced the signing secret of #{issued.record.name}. The old one signs nothing from now on."
    AlertsTask.print_secret(issued)
  end

  desc "Add a rule: NAME=\"Exploited\" DESTINATION=1 KINDS=all|vulnerability.known_exploited,host.offline,cis.failed,advisory_data.stale,rollout.halted,job.failed [TAGS=prod,web] [MIN_SEVERITY=low|medium|high|critical] [DAILY_AT=8 TIME_ZONE=Europe/Berlin]"
  task create_rule: :environment do
    rule = AlertsTask.setup do
      Alerts::Setup.create_rule!(name: AlertsTask.need("NAME"), destination: AlertsTask.destination!, kinds: AlertsTask.list("KINDS"), tags: AlertsTask.list("TAGS"),
                                 min_severity: ENV["MIN_SEVERITY"].presence || "low", digest_hour: ENV["DAILY_AT"].presence, time_zone: ENV["TIME_ZONE"].presence || "UTC", actor: Audit::SYSTEM)
    end
    puts "Created rule #{rule.id}: #{AlertsTask.words(rule)}."
  end

  desc "List alert destinations and rules"
  task list: :environment do
    destinations = AlertDestination.order(:id).to_a
    puts destinations.any? ? "Destinations:" : "No destinations. Add one with bin/rails alerts:create_destination."
    destinations.each { |d| puts "  #{d.id}  #{d.name} (#{d.channel}, #{d.address})#{', paused' if d.paused_at}, last tried #{d.last_attempt_at&.utc&.iso8601 || 'never'}" }
    rules = AlertRule.includes(:alert_destination).order(:id).to_a
    puts rules.any? ? "Rules:" : "No rules, so no alert is raised. Add one with bin/rails alerts:create_rule."
    rules.each { |rule| puts "  #{rule.id}  #{AlertsTask.words(rule)}#{', paused' if rule.paused_at}" }
  end

  desc "Pause a destination or a rule: DESTINATION=1 or RULE=1"
  task(pause: :environment) { AlertsTask.enable(false) }

  desc "Resume a paused destination or rule: DESTINATION=1 or RULE=1"
  task(resume: :environment) { AlertsTask.enable(true) }

  desc "Delete a rule, or a destination no rule uses and its deliveries: DESTINATION=1 or RULE=1"
  task delete: :environment do
    record = AlertsTask.record!
    AlertsTask.setup { record.is_a?(AlertRule) ? Alerts::Setup.delete_rule!(record, actor: Audit::SYSTEM) : Alerts::Setup.delete_destination!(record, actor: Audit::SYSTEM) }
    puts "Deleted #{record.name}."
  end

  desc "Send a test message now and show the result: DESTINATION=1"
  task test: :environment do
    delivery = Alerts::Setup.test!(AlertsTask.destination!, actor: Audit::SYSTEM)
    abort "Not delivered: #{delivery.error}." unless delivery.state == "delivered"
    puts "Delivered: #{AlertsTask.answer(delivery)}, delivery id #{delivery.uid}."
  end

  desc "List the newest deliveries: [DESTINATION=1] [STATE=pending|sending|delivered|failed] [LIMIT=20]"
  task deliveries: :environment do
    scope = AlertDelivery.includes(:alert_destination).order(created_at: :desc, id: :desc).limit(AlertsTask.limit)
    scope = scope.where(alert_destination: AlertsTask.destination!) if ENV["DESTINATION"].present?
    scope = scope.where(state: ENV["STATE"]) if ENV["STATE"].present?
    rows = scope.to_a
    puts "No deliveries." if rows.empty?
    rows.each { |delivery| puts AlertsTask.line(delivery) }
  end
end

# Helpers for the tasks above.
module AlertsTask
  module_function

  def need(name) = ENV[name].presence || abort("Set #{name}. bin/rails -T alerts shows each task's settings.")

  def list(name) = ENV.fetch(name, "").split(",").map(&:strip).compact_blank

  def limit = ENV["LIMIT"].present? ? Integer(ENV["LIMIT"], 10, exception: false)&.clamp(1, 1_000) || abort("LIMIT must be a whole number.") : 20

  # What Alerts::Setup takes: the channel, and its URL or email address.
  def place
    channel = ENV["CHANNEL"].presence || "webhook"
    { channel:, url: need(channel == "email" ? "EMAIL" : "URL") }
  end

  def setup
    yield
  rescue Alerts::Setup::Invalid => e
    abort "Nothing was changed: #{e.message}."
  end

  def destination! = find!(AlertDestination, "DESTINATION")

  # The rule or destination named, exactly one of them.
  def record!
    abort "Set DESTINATION or RULE, not both." if [ ENV["DESTINATION"], ENV["RULE"] ].compact_blank.size != 1
    ENV["RULE"].present? ? find!(AlertRule, "RULE") : destination!
  end

  def find!(model, name) = model.find_by(id: Integer(need(name), 10, exception: false)) || abort("No alert #{name.downcase} has that id. bin/rails alerts:list shows them.")

  def enable(enabled)
    record = record!
    done = Alerts::Setup.enable!(record, enabled, actor: Audit::SYSTEM)
    puts "#{record.name} #{done ? 'is' : 'was already'} #{enabled ? 'sending' : 'paused'}."
  end

  def print_secret(issued)
    puts "Signing secret, shown once (the receiver checks each message with it, docs/api/alerts/README.md):"
    puts issued.secret
  end

  def words(rule)
    kinds = rule.kinds.sort == Alerts::KINDS.keys.sort ? "every kind" : rule.kinds.join(", ")
    tags = rule.tags.any? ? ", hosts tagged #{rule.tags.join(' or ')}" : ""
    "#{rule.name}: #{kinds}#{tags}, #{Alerts::SEVERITIES.key(rule.min_severity)} or worse, to #{rule.alert_destination.name}#{", once a day at #{format("%02d:00", rule.digest_hour)} #{rule.digest_time_zone}" if rule.digest?}"
  end

  # A mail server says only that it took the message.
  def answer(delivery) = delivery.alert_destination.email? ? "the mail server took it (#{delivery.response_code})" : "HTTP #{delivery.response_code}"

  def line(delivery)
    result = delivery.error || (delivery.response_code && answer(delivery))
    again = "next try #{delivery.next_attempt_at.utc.iso8601}" if delivery.state == "pending"
    [ delivery.created_at.utc.iso8601, delivery.uid, delivery.kind, "to #{delivery.alert_destination.name}", delivery.state, "tries #{delivery.attempts}", result, again ].compact.join("  ")
  end
end
