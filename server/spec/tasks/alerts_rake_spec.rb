require "rails_helper"
require "rake"

# Alerts from a shell on the server (FR-6.5, ADR 0042), audited as the system.
RSpec.describe "alerts rake tasks" do
  before(:all) { Rails.application.load_tasks if Rake::Task.tasks.none? { |task| task.name == "alerts:list" } }

  before { resolve_alert_hosts_to("203.0.113.9") }

  let(:url) { "https://hooks.example.com/fleet?token=t0psecret" }

  def run(task, **env)
    Rake::Task[task].reenable
    env = env.transform_keys(&:to_s)
    saved = env.keys.to_h { |key| [ key, ENV.fetch(key, nil) ] }
    env.each { |key, value| ENV[key] = value.to_s }
    output, errors = StringIO.new, StringIO.new
    $stdout, $stderr = output, errors
    Rake::Task[task].invoke
    [ output.string, errors.string, 0 ]
  rescue SystemExit => e
    [ output.string, errors.string, e.status ]
  ensure
    $stdout, $stderr = STDOUT, STDERR
    saved&.each { |key, value| ENV[key] = value }
  end

  it "sets alerts up, tests them, and lists what was sent, showing the secret once and the URL never" do
    created, = run("alerts:create_destination", NAME: "Chat relay", URL: url)
    destination = AlertDestination.sole
    expect(created).to include("Created destination #{destination.id}, Chat relay (hooks.example.com:443).", destination.secret)
    rule, = run("alerts:create_rule", NAME: "Exploited", DESTINATION: destination.id, KINDS: "vulnerability.known_exploited, cis.failed", TAGS: "prod,web", MIN_SEVERITY: "high")
    expect(rule).to include("Exploited: vulnerability.known_exploited, cis.failed, hosts tagged prod or web, high or worse, to Chat relay")

    stub_request(:post, url).to_return(status: 200).then.to_return(status: 500)
    tested, = run("alerts:test", DESTINATION: destination.id)
    expect(tested).to include("Delivered: HTTP 200, delivery id #{AlertDelivery.sole.uid}")
    _, errors, status = run("alerts:test", DESTINATION: destination.id)
    expect([ errors, status ]).to eq([ "Not delivered: HTTP 500.\n", 1 ])
    expect(AlertDelivery.order(:id).last).to have_attributes(state: "failed", attempts: 1) # a test is not tried again

    listed, = run("alerts:list")
    deliveries, = run("alerts:deliveries", STATE: "failed", LIMIT: 5)
    expect(deliveries.lines.sole).to include("test", "to Chat relay", "failed", "tries 1", "HTTP 500")
    expect([ listed, deliveries, tested, rule ].join).not_to match(/t0psecret|#{Regexp.escape(destination.secret)}/)
    expect(AuditEntry.where("action LIKE 'alert_%'").order(:id).pluck(:actor_type, :action)).to eq(
      %w[alert_destination.created alert_rule.created alert_destination.tested alert_destination.tested].map { |action| [ "system", action ] })
  end

  it "pauses, resumes, replaces a secret, and deletes" do
    run("alerts:create_destination", NAME: "Chat relay", URL: url)
    id = AlertDestination.sole.id
    run("alerts:create_rule", NAME: "Everything", DESTINATION: id, KINDS: "all")
    expect(run("alerts:pause", RULE: AlertRule.sole.id).first).to eq("Everything is paused.\n")
    expect(run("alerts:pause", RULE: AlertRule.sole.id).first).to eq("Everything was already paused.\n")
    expect(run("alerts:list").first).to include("Everything: every kind, low or worse, to Chat relay, paused")
    expect(run("alerts:resume", RULE: AlertRule.sole.id).first).to eq("Everything is sending.\n")
    expect(run("alerts:replace_secret", DESTINATION: id).first).to include(AlertDestination.sole.secret)
    expect(run("alerts:delete", DESTINATION: id)[1]).to include("Nothing was changed: Chat relay is used by Everything")
    run("alerts:delete", RULE: AlertRule.sole.id)
    expect(run("alerts:delete", DESTINATION: id).first).to eq("Deleted Chat relay.\n")
    expect(run("alerts:list").first).to include("No destinations", "No rules, so no alert is raised")
  end

  # ALERT-CHANNELS #549.
  it "adds a chat and a mailbox, which have no secret, and a rule that sends once a day" do
    allow(Rails.configuration.x.alerts).to receive(:smtp).and_return(Alerts::Email::Settings.new(host: "mail.example.com", port: 587, tls: "starttls", username: nil, password: nil, from: "fleet@example.com"))
    allow(Alerts::Email).to receive(:post).and_return(Alerts::Webhook::Result.new(code: 250, error: nil, unreachable: false))
    chat, = run("alerts:create_destination", NAME: "Chat", CHANNEL: "slack", URL: url)
    expect(chat).to include("Created destination").and(satisfy { |text| text.exclude?("ecret") })
    expect(run("alerts:create_destination", NAME: "Ops", CHANNEL: "email", URL: url)[1]).to include("Set EMAIL.")
    run("alerts:create_destination", NAME: "Ops", CHANNEL: "email", EMAIL: "ops@example.com")
    id = AlertDestination.find_by!(channel: "email").id
    expect(run("alerts:create_rule", NAME: "Morning", DESTINATION: id, KINDS: "all", DAILY_AT: 8, TIME_ZONE: "Europe/Berlin").first).to include("to Ops, once a day at 08:00 Europe/Berlin.")
    expect(run("alerts:test", DESTINATION: id).first).to start_with("Delivered: the mail server took it (250)")
    expect(run("alerts:list").first).to include("Chat (slack, hooks.example.com:443)", "Ops (email, ops@example.com)")
    expect(run("alerts:replace_secret", DESTINATION: id)[1]).to include("Nothing was changed: Ops is no webhook")
  end

  it "says what is missing or wrong, and changes nothing" do
    expect(run("alerts:create_destination", NAME: "x")[1]).to include("Set URL.")
    expect(run("alerts:pause")[1]).to include("Set DESTINATION or RULE, not both.")
    expect(run("alerts:test", DESTINATION: 99)[1]).to include("No alert destination has that id.")
    resolve_alert_hosts_to("127.0.0.1")
    expect(run("alerts:create_destination", NAME: "x", URL: url)[1]).to include("Nothing was changed: hooks.example.com resolves to 127.0.0.1 (loopback)")
    expect(AlertDestination.count).to eq(0)
  end
end
