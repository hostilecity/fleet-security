require "rails_helper"

# The Alerts pages (ALERT-UI #548, FR-6.5, mockups alerts, alert-rule, alert-destinations and alert-deliveries).
RSpec.describe "Alerts", :signed_in, type: :request do
  let(:url) { "https://hooks.example.com/fleet?token=t0psecret" }
  let(:secret) { @secret }

  before do
    @secret = enrol_second_factor(operator).first
    resolve_alert_hosts_to("10.0.0.5")
  end

  def code(offset: 0) = { second_factor_code: totp_code(secret, offset:) }
  def audits = AuditEntry.where("action LIKE 'alert_%'").order(:id).to_a
  def words(node) = node.text.squish
  def row(record) = page.at_css("##{ActionView::RecordIdentifier.dom_id(record)}")
  def cells(record) = row(record).css("th, td").map { |cell| words(cell) }
  def flash_words = words(page.at_css(".notice.flash"))

  def delivery(destination: @destination ||= alert_destination, kind: "host.offline", state: "delivered", content: {}, **attributes)
    now = Time.current
    body = { id: SecureRandom.uuid, rule: { id: 1, name: "Web tier" }, kind:, host_count: 1, hosts: [ { name: "Web 07" } ], subject_count: 0, subjects: [], **content }.to_json
    done = { "delivered" => { response_code: 200, last_attempt_at: now - 0.3, delivered_at: now, attempts: 1 }, "failed" => { error: "HTTP 503", last_attempt_at: now, attempts: 8 },
             "pending" => { next_attempt_at: now }, "sending" => { next_attempt_at: now + 1.minute, attempts: 1, last_attempt_at: now } }.fetch(state)
    AlertDelivery.create!(uid: SecureRandom.uuid, kind:, alert_destination: destination, body:, state:, created_at: now, **done, **attributes)
  end

  describe "rules" do
    it "says that nothing is sent without one, and offers three that are off until one is saved" do
      get "/alerts"
      expect(words(page.at_css("#no_rules"))).to include("No rules, so no alert is sent.")
      expect(page.css(".offers .what").map(&:text)).to eq([ "A check fails at critical severity", "An update rollout stops", "A background job fails" ])
      expect(AlertRule.count).to eq(0)
      get page.at_css(".offers a")["href"]
      expect(words(page.at_css("#no_destination"))).to include("Add a destination first.")

      destination = alert_destination
      get "/alerts/rules/new", params: { ready: "checks" }
      expect(AlertRule.count).to eq(0)
      expect(page.at_css("#name")["value"]).to eq("A check fails at critical severity")
      expect(page.css(".when input[checked]").map { |box| box["value"] }).to eq(%w[cis.failed])
      expect(page.at_css("#min_severity option[selected]").text).to eq("Critical")
      post "/alerts/rules", params: { name: "Checks", kinds: %w[cis.failed], min_severity: "critical", destination: destination.id }
      expect(response).to redirect_to("/alerts")
      follow_redirect!
      expect(flash_words).to eq("Rule added: Checks. It sends what changes from now on.")
      expect(page.css(".offers .what").map(&:text)).to eq([ "An update rollout stops", "A background job fails" ])
      expect(audits.sole).to have_attributes(action: "alert_rule.created", actor_id: operator.id)
    end

    it "lists each rule in words, with when it last sent something and whether it sends now" do
      web = alert_rule(kinds: %w[host.offline cis.failed], tags: %w[web], min_severity: "high")
      delivery(destination: web.alert_destination, alert_rule: web, delivered_at: Time.current.change(hour: 6, min: 11), last_attempt_at: Time.current.change(hour: 6, min: 11))
      data = alert_rule(kinds: %w[advisory_data.stale], paused_at: Time.current)
      all = alert_rule(destination: alert_destination(name: "Operations").tap { |to| to.update!(paused_at: Time.current) }, created_at: 1.year.ago)
      older = alert_rule(kinds: %w[vulnerability.known_exploited cis.failed job.failed])
      delivery(destination: older.alert_destination, alert_rule: older, delivered_at: Time.utc(2025, 12, 19, 22, 4), last_attempt_at: Time.utc(2025, 12, 19, 22, 4))
      get "/alerts"
      expect(cells(older)[0..2]).to eq([ "RuleA flaw on CISA’s list is found, a check fails or a background job fails, on any host", "Hooks", "19 December 2025" ])
      expect(cells(web)).to eq([ "RuleA host goes offline or a check fails, tag web, high and above", "Hooks", "Today, 06:11 UTC", "On" ])
      expect(cells(data)).to eq([ "RuleAdvisories, CISA KEV or EPSS go stale", "Hooks", "Never", "Paused" ])
      expect(cells(all)).to eq([ "RuleEverything there is an alert for, on any host", "Operations", "Not in the last 90 days", "Not sendingOperations is paused" ])
      expect(page.css("nav.tabs a").map(&:text)).to eq(%w[Rules4 Destinations4 Deliveries])
    end

    it "refuses what could never be sent, each problem beside its field in the form's own words, with everything typed kept" do
      create(:host, tags: %w[web])
      destination = alert_destination
      post "/alerts/rules", params: { name: " ", kinds: %w[host.offline advisory_data.stale], tags: "web", min_severity: "critical", destination: destination.id }
      expect(response).to have_http_status(:unprocessable_content)
      expect(words(page.at_css("#rule_problems"))).to eq("Nothing was saved.There are 3 problems below.")
      expect(words(page.at_css("#name_error"))).to eq("Name can't be blank.")
      expect(words(page.at_css("#tags_error"))).to eq("“Data goes out of date” is not about a host. Choose all hosts, or make another rule for it.")
      expect(words(page.at_css("#min_severity_error"))).to eq("“A host goes offline” and “Data goes out of date” are never this severe, so the rule would not send them.")
      expect(page.at_css("#tags option[selected]").text).to eq("Tag web, 1 host")
      expect(page.at_css("#tags")).to have_attributes(name: "select")
      expect(page.at_css("#tags")["aria-describedby"]).to eq("tags_error")
      expect(page.css(".when input[checked]").size).to eq(2)
      post "/alerts/rules", params: { name: "x", kinds: "host.offline", min_severity: "worst", tags: "no/tag" }
      expect(%w[kinds tags min_severity destination].map { |field| words(page.at_css("##{field}_error")) })
        .to eq([ "Choose at least one.", "Not a tag: no/tag.", "Choose a severity.", "Choose a destination." ])
      expect([ AlertRule.count, audits.size ]).to eq([ 0, 0 ])
    end

    it "stops at the limit, and says so above the form" do
      stub_const("Alerts::Setup::MAX_RULES", 0)
      post "/alerts/rules", params: { name: "x", kinds: %w[host.offline], min_severity: "low", destination: alert_destination.id }
      expect(words(page.at_css("#rule_problems"))).to eq("Nothing was saved.There can be at most 0 rules.")
    end

    it "changes one, audits what differs, and says when nothing did" do
      rule = alert_rule(kinds: %w[host.offline], tags: %w[prod web])
      other = alert_destination(name: "Operations")
      get "/alerts/rules/#{rule.id}"
      expect(page.at_css("#tags option[selected]")).to have_attributes(text: "Tags prod or web")
      kept = { name: "Rule", kinds: %w[host.offline], tags: "prod,web", min_severity: "low", destination: rule.alert_destination_id }
      post "/alerts/rules/#{rule.id}", params: kept
      follow_redirect!
      expect(flash_words).to eq("Nothing was different, so nothing was changed.")
      expect(audits).to be_empty
      post "/alerts/rules/#{rule.id}", params: kept.merge(kinds: %w[cis.failed host.offline], tags: "", destination: other.id)
      expect(rule.reload).to have_attributes(kinds: %w[host.offline cis.failed], tags: [], alert_destination: other)
      expect(audits.sole).to have_attributes(action: "alert_rule.updated", actor_id: operator.id)
      expect(audits.sole.changeset).to eq("name" => "Rule", "destination" => %w[Hooks Operations], "kinds" => [ %w[host.offline], %w[host.offline cis.failed] ], "tags" => [ %w[prod web], [] ])
      post "/alerts/rules/#{rule.id}", params: kept.merge(kinds: [])
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.at_css("h1").text).to eq("Rule")
    end

    it "saves nothing when the destination is deleted while the rule is saved" do
      destination = alert_destination
      allow(AlertRule).to receive(:count).and_wrap_original do |original|
        AlertDestination.where(id: destination.id).delete_all # another operator, after this form was checked
        original.call
      end
      post "/alerts/rules", params: { name: "x", kinds: %w[host.offline], min_severity: "low", destination: destination.id }
      expect(response).to have_http_status(:unprocessable_content)
      expect(words(page.at_css("#destination_error"))).to eq("That destination was deleted.")
      expect([ AlertRule.count, audits.size ]).to eq([ 0, 0 ])
    end

    it "sends a test to the destination chosen, shows the result over the form, and saves nothing" do
      rule = alert_rule
      stub_request(:post, url).to_return(status: 204).then.to_return(status: 403)
      post "/alerts/rules", params: { name: "New one", kinds: %w[host.offline], destination: rule.alert_destination_id, send_test: "1" }
      expect(response).to have_http_status(:ok)
      expect(words(page.at_css("#test_result"))).to eq("Hooks took the test message. It answered 204.The rule is not saved yet.")
      expect(page.at_css("#name")["value"]).to eq("New one")
      post "/alerts/rules/#{rule.id}", params: { name: "Rule", destination: rule.alert_destination_id, send_test: "1" }
      expect(words(page.at_css("#test_result.error"))).to start_with("The test message did not reach Hooks. Answered 403.")
      post "/alerts/rules", params: { name: "x", send_test: "1" }
      expect(words(page.at_css("#destination_error"))).to eq("Choose a destination.")
      expect([ AlertRule.count, audits.map(&:action).uniq ]).to eq([ 1, %w[alert_destination.tested] ])
    end

    it "pauses, resumes and deletes one, with a page before it is deleted" do
      rule = alert_rule
      get "/alerts/rules/#{rule.id}/pause"
      expect(page.at_css("h1").text).to eq("Pause Rule?")
      post "/alerts/rules/#{rule.id}/pause", params: code
      get "/alerts/rules/#{rule.id}/pause"
      expect(words(page.at_css(".confirm"))).to include("It is already paused.")
      get "/alerts/rules/#{rule.id}"
      expect(words(page.at_css("#paused"))).to include("What happens while a rule is paused is not sent later either.")
      post "/alerts/rules/#{rule.id}/resume"
      expect(rule.reload.paused_at).to be_nil
      get "/alerts/rules/#{rule.id}/delete"
      expect(page.at_css("h1").text).to eq("Delete Rule?")
      post "/alerts/rules/#{rule.id}/delete"
      expect(AlertRule.count).to eq(0)
      expect(audits.map(&:action)).to eq(%w[alert_rule.paused alert_rule.resumed alert_rule.deleted])
      get "/alerts/rules/#{rule.id}"
      follow_redirect!
      expect(flash_words).to eq("That rule does not exist any more.")
    end

    # It silences alerts, as pausing a destination does (review of #632).
    it "asks for the second factor to pause or delete one, on the server, and accepts the open window; resuming needs none" do
      rule = alert_rule
      %w[pause delete].each do |change|
        post "/alerts/rules/#{rule.id}/#{change}"
        expect(response).to have_http_status(:forbidden), change
        expect(page.at_css("#second_factor_code")).to be_present, change
      end
      expect([ rule.reload.paused_at, audits.size ]).to eq([ nil, 0 ])
      5.times { post "/alerts/rules/#{rule.id}/delete", params: { second_factor_code: "000000" } }
      expect(response).to have_http_status(:too_many_requests)
      SecondFactor.update_all(locked_until: nil, failed_attempts: 0)
      post "/alerts/rules/#{rule.id}/pause", params: code
      expect(second_factor_audits.last.changeset).to include("purpose" => "silence_alert_rule")
      travel 6.minutes
      post "/alerts/rules/#{rule.id}/resume"
      expect(rule.reload.paused_at).to be_nil
    end

    it "sends once a day when that is chosen, and says so" do
      travel_to Time.utc(2026, 12, 28, 10)
      kept = { name: "Every morning", kinds: %w[host.offline], min_severity: "low", destination: alert_destination.id }
      get "/alerts/rules/new"
      expect(page.at_css("#digest_hour option[selected]")["value"]).to eq("")
      post "/alerts/rules", params: { **kept, digest_hour: "8", time_zone: "Europe/Berlin" }
      rule = AlertRule.sole
      expect(rule).to have_attributes(digest_hour: 8, digest_time_zone: "Europe/Berlin", next_digest_at: Time.utc(2026, 12, 29, 7))
      get "/alerts"
      expect(cells(rule)[0]).to eq("Every morningA host goes offline, on any host, once a day at 08:00 (Europe/Berlin)")
      get "/alerts/rules/#{rule.id}"
      expect(page.css("#digest_hour option[selected], #time_zone option[selected]").map(&:text)).to eq([ "Once a day at 08:00", "Europe/Berlin" ])
      get "/alerts/rules/#{rule.id}/pause"
      expect(words(page.at_css(".confirm"))).to include("What it has collected for its next daily message is not sent.")
      post "/alerts/rules/#{rule.id}", params: { **kept, digest_hour: "8", time_zone: "Mars/Olympus" }
      expect(words(page.at_css("#digest_error"))).to eq("Choose an hour and a time zone from the lists.")
      post "/alerts/rules/#{rule.id}", params: { **kept, digest_hour: "", time_zone: "Europe/Berlin" }
      expect(rule.reload.digest_hour).to be_nil
    end

    it "lists a digest by what is in it" do
      message = JSON.parse(Rails.root.join("../docs/api/alerts/examples/digest.json").read)
      sent = delivery(kind: "digest", content: message.symbolize_keys)
      get "/alerts/deliveries", params: { q: "vm-04" }
      expect(cells(sent)[1]).to eq("Daily digest: 3 alertsEvery morning: 2 hosts went offline; A background job failed")
    end

    it "says when the newest message did not arrive, and when one last did" do
      down, back, retried, unsent = Array.new(4) { alert_rule }
      failed = delivery(destination: down.alert_destination, alert_rule: down, state: "failed")
      at = failed.last_attempt_at.strftime("%H:%M")
      delivery(destination: back.alert_destination, alert_rule: back, state: "failed", last_attempt_at: 1.hour.ago)
      delivery(destination: back.alert_destination, alert_rule: back)
      delivery(destination: retried.alert_destination, alert_rule: retried, delivered_at: Time.utc(2025, 12, 19), last_attempt_at: Time.utc(2025, 12, 19))
      delivery(destination: retried.alert_destination, alert_rule: retried, state: "pending", attempts: 1, error: "HTTP 503", last_attempt_at: Time.current)
      delivery(destination: unsent.alert_destination, alert_rule: unsent, state: "failed", attempts: 0, last_attempt_at: nil, error: "not delivered within 2 days")
      get "/alerts"
      expect(cells(down)[2]).to eq("FailedToday, #{at} UTC. Last arrived: Never")
      expect(cells(back)[2]).to match(/\AToday, \d\d:\d\d UTC\z/)
      expect(cells(retried)[2]).to match(/\ATrying againToday, .* UTC. Last arrived: 19 December 2025\z/)
      expect(cells(unsent)[2]).to start_with("FailedToday")
    end

    it "gives a count only as far as it is known: without a rule that took everything all month, none is not 'None'" do
      travel_to Time.utc(2026, 12, 20, 12)
      alert_rule(kinds: %w[host.offline cis.failed], created_at: 2.months.ago, updated_at: 2.months.ago, destination: alert_destination.tap { |to| to.update_columns(updated_at: 2.months.ago) })
      alert_rule(kinds: %w[job.failed rollout.halted])
      [ "host.offline", "host.offline", "job.failed" ].each_with_index { |kind, i| AlertEvent.create!(kind:, subject: i.to_s, severity: 3, occurred_at: 1.day.ago) }
      counts = lambda do
        get "/alerts/rules/new"
        page.css(".when label .muted").map(&:text)
      end
      expect(counts.call).to eq([ "Not counted yet", "2 this month", "None this month", "Not counted yet", "Not counted yet", "At least 1 this month" ])
      Setting.update_retention_days!(7, actor: Audit::SYSTEM)
      expect(counts.call[1..2]).to eq([ "At least 2 this month", "Not counted yet" ]) # older ones may be deleted already
    end
  end

  describe "destinations" do
    def create_params(**) = { name: "On call", webhook_url: url, **code, ** }

    it "adds one with a new code, and shows its secret once, uncached and never again" do
      get "/alerts/destinations"
      expect(words(page.at_css("#no_destinations"))).to include("No destinations.")
      post "/alerts/destinations", params: create_params
      expect(response).to have_http_status(:created)
      expect(response.headers["Cache-Control"]).to eq("no-store")
      expect(page.at_css("meta[name=turbo-cache-control]")["content"]).to eq("no-cache")
      destination = AlertDestination.sole
      expect(page.at_css("#alert_secret").text).to eq(destination.secret)
      expect(audits.sole).to have_attributes(action: "alert_destination.created", actor_id: operator.id)
      [ "/alerts/destinations", "/alerts/destinations/#{destination.id}", "/audit" ].each do |path|
        get path
        expect(response.body).not_to include(destination.secret, "t0psecret")
      end
      expect(second_factor_audits.last.changeset).to include("purpose" => "change_alert_destination")
    end

    it "keeps the URL out of the request log" do
      filter = ActiveSupport::ParameterFilter.new(Rails.application.config.filter_parameters)
      expect(filter.filter(create_params.stringify_keys)).to include("webhook_url" => "[FILTERED]", "second_factor_code" => "[FILTERED]", "name" => "On call")
    end

    it "says why an address is refused in words an operator can act on, with no code used up" do
      { %w[127.0.0.1] => "hooks.example.com leads to 127.0.0.1, which is this server itself. Alerts are never sent there.",
        %w[10.0.0.5 169.254.169.254] => "hooks.example.com leads to 169.254.169.254, which is an address that works only between directly connected machines. Alerts are never sent there.",
        %w[100.100.100.200] => "hooks.example.com leads to 100.100.100.200, which is a cloud provider's internal service that can hand out passwords and keys. Alerts are never sent there.",
        %w[::ffff:7f00:1] => "hooks.example.com leads to ::ffff:7f00:1, which is an IPv4 address written in a longer form. Enter the IPv4 address itself. Alerts are never sent there.",
        [] => "No address was found for the name hooks.example.com." }.each do |addresses, why|
        resolve_alert_hosts_to(*addresses)
        post "/alerts/destinations", params: create_params
        expect(response).to have_http_status(:unprocessable_content)
        expect(words(page.at_css("#webhook_url_error"))).to eq(why)
        expect(page.at_css("#webhook_url")["value"]).to eq(url)
      end
      post "/alerts/destinations", params: create_params(name: "", webhook_url: "http://hooks.example.com")
      expect(words(page.at_css("#webhook_url_error"))).to eq("The address must start with https://")
      expect(words(page.at_css("#destination_problems"))).to eq("Nothing was saved.There are 2 problems below.")
      expect([ AlertDestination.count, second_factor_audits.count ]).to eq([ 0, 0 ])
      resolve_alert_hosts_to("10.0.0.5")
      post "/alerts/destinations", params: create_params # the same code
      expect(response).to have_http_status(:created)
    end

    it "changes the name and, when one is typed, the address; the secret stays and the log says the URL was replaced" do
      destination = alert_destination
      get "/alerts/destinations/#{destination.id}"
      expect(page.at_css("#webhook_url")["value"]).to be_blank
      expect(words(page.at_css("#webhook_url_hint"))).to eq("Now at hooks.example.com. Leave this empty to keep it.")
      post "/alerts/destinations/#{destination.id}", params: { name: "Renamed", webhook_url: "", **code }
      expect(destination.reload).to have_attributes(name: "Renamed", url:, secret: "fleet_whs_test")
      travel 1.minute
      post "/alerts/destinations/#{destination.id}", params: { name: "Renamed", webhook_url: "https://hooks.example.com/other", **code }
      expect(destination.reload).to have_attributes(url: "https://hooks.example.com/other", secret: "fleet_whs_test")
      travel 1.minute
      post "/alerts/destinations/#{destination.id}", params: { name: "Renamed", **code }
      follow_redirect!
      expect(flash_words).to eq("Nothing was different, so nothing was changed.")
      expect(audits.map(&:changeset)).to eq([ { "name" => %w[Hooks Renamed] }, { "name" => "Renamed", "url_replaced" => true } ])
      post "/alerts/destinations/#{destination.id}", params: { name: "" }
      expect(response).to have_http_status(:unprocessable_content)
    end

    it "replaces the secret with a new code, shown once" do
      destination = alert_destination
      get "/alerts/destinations/#{destination.id}/replace-secret"
      expect(words(page.at_css(".confirm"))).to include("The old one stops working at once")
      post "/alerts/destinations/#{destination.id}/replace-secret", params: code
      expect(response).to have_http_status(:ok)
      expect(response.headers["Cache-Control"]).to eq("no-store")
      expect(page.at_css("#alert_secret").text).to eq(destination.reload.secret).and start_with("fleet_whs_")
      expect(destination.secret).not_to eq("fleet_whs_test")
    end

    it "pauses, resumes and deletes with the second factor, and does not delete one a rule sends to" do
      rule = alert_rule
      destination = rule.alert_destination
      get "/alerts/destinations/#{destination.id}/pause"
      expect(words(page.at_css(".confirm"))).to include("What happens while it is paused is not sent later either.", "sent if you resume it within 2 days")
      post "/alerts/destinations/#{destination.id}/pause", params: code
      expect(destination.reload.paused_at).to be_present
      %w[pause resume].each { |change| get "/alerts/destinations/#{destination.id}/#{change}" }
      expect(page.css(".confirm form").size).to eq(1)
      get "/alerts/destinations/#{destination.id}"
      expect(words(page.at_css("#paused"))).to include("Nothing is sent to it but tests.")
      post "/alerts/destinations/#{destination.id}/resume" # within the 5 minutes, so with no code
      expect(destination.reload.paused_at).to be_nil
      get "/alerts/destinations/#{destination.id}/resume"
      expect(words(page.at_css(".confirm"))).to include("It is not paused.")
      post "/alerts/destinations/#{destination.id}/delete"
      expect(response).to redirect_to("/alerts/destinations/#{destination.id}/delete")
      follow_redirect!
      expect(words(page.at_css("#used_by"))).to eq("A rule sends to it: Rule. Delete it, or choose another destination there, first.")
      expect(page.css(".confirm form")).to be_empty
      rule.destroy!
      post "/alerts/destinations/#{destination.id}/delete"
      expect(AlertDestination.count).to eq(0)
      expect(audits.map(&:action)).to eq(%w[alert_destination.paused alert_destination.resumed alert_destination.deleted])
      get "/alerts/destinations/#{destination.id}"
      follow_redirect!
      expect(flash_words).to eq("That destination does not exist any more.")
    end

    it "gives up a name look-up that takes too long, before a code is used" do
      stub_const("Alerts::Setup::LOOKUP_TIMEOUT", 1)
      allow(Alerts::AddressGuard).to receive(:lookup) { sleep 5 }
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      post "/alerts/destinations", params: create_params
      expect(Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).to be < 3
      expect(response).to have_http_status(:unprocessable_content)
      expect(words(page.at_css("#webhook_url_error"))).to start_with("The name hooks.example.com could not be looked up within 1 seconds.")
      expect(second_factor_audits.count).to eq(0)
    end

    it "refuses a port that does not exist" do
      post "/alerts/destinations", params: create_params(webhook_url: "https://hooks.example.com:99999/")
      expect(words(page.at_css("#webhook_url_error"))).to eq("The address's port must be between 1 and 65535.")
    end

    it "stops at the limit, also when another operator adds the last one while the code is checked" do
      stub_const("Alerts::Setup::MAX_DESTINATIONS", 1)
      allow(SecondFactors).to receive(:step_up).and_wrap_original { |original, **options| original.call(**options).tap { alert_destination if options[:fresh] } }
      post "/alerts/destinations", params: create_params
      expect(words(page.at_css("#destination_problems"))).to eq("Nothing was saved.There can be at most 1 destinations.")
      post "/alerts/destinations", params: create_params
      expect(response).to have_http_status(:unprocessable_content)
      expect(AlertDestination.count).to eq(1)
    end

    it "sends one test at a time for the whole server, and one its server never finished holds up none" do
      busy = delivery(destination: alert_destination(name: "Busy"), kind: "test", state: "sending", content: { rule: nil })
      other = alert_destination
      sent = stub_request(:post, url).to_return(status: 200)
      post "/alerts/destinations/#{other.id}/test"
      expect(sent).not_to have_been_requested
      busy.update!(next_attempt_at: 1.hour.from_now) # made before the clock was set back
      post "/alerts/destinations/#{other.id}/test"
      expect(sent).to have_been_requested.once
      busy.update!(next_attempt_at: 1.second.ago)
      post "/alerts/destinations/#{other.id}/test"
      expect(sent).to have_been_requested.twice
    end

    it "says that a test may still have arrived when no answer came in time" do
      to = alert_destination
      allow(Alerts::Webhook).to receive(:post).and_return(Alerts::Webhook.failure("no answer within 10 seconds", maybe: true))
      post "/alerts/destinations/#{to.id}/test"
      follow_redirect!
      expect(flash_words).to eq("Test message to Hooks: no answer in time. It may still have arrived.")
      get "/alerts/deliveries"
      expect(cells(AlertDelivery.sole)[3]).to eq("FailedNo answer in time. It may still have arrived")
    end

    # Review of #632: a confirmed change locks the operator and then these, so a test that locked them first could deadlock with it.
    it "locks the operator before anything else, for a test as for a confirmed change" do
      destination = alert_destination
      stub_request(:post, url).to_return(status: 200)
      locks = lambda do |path, params = {}|
        seen = []
        record = lambda do |*, payload|
          name = payload[:sql][/pg_advisory_xact_lock/] || (payload[:sql][/FROM "(operators|alert_destinations)".*FOR UPDATE/, 1])
          seen << name if name
        end
        ActiveSupport::Notifications.subscribed(record, "sql.active_record") { post path, params: }
        seen.uniq
      end
      expect(locks.call("/alerts/destinations/#{destination.id}/test")).to eq(%w[operators pg_advisory_xact_lock alert_destinations])
      expect(locks.call("/alerts/destinations/#{destination.id}/pause", code)).to eq(%w[operators alert_destinations])
    end

    it "says so when one was deleted while the request ran" do
      gone = alert_destination
      allow(SecondFactors).to receive(:step_up).and_wrap_original { |original, **options| original.call(**options).tap { AlertDestination.delete_all } }
      post "/alerts/destinations/#{gone.id}/pause", params: code
      follow_redirect!
      expect(flash_words).to eq("That destination does not exist any more.")
      expect(second_factor_audits.last.action).to eq("second_factor.step_up_passed") # the code stays used
      sent = delivery(destination: alert_destination, state: "failed")
      allow_any_instance_of(AlertDestination).to receive(:lock!).and_raise(ActiveRecord::RecordNotFound)
      post "/alerts/deliveries/#{sent.id}/send"
      follow_redirect!
      expect(flash_words).to eq("That delivery is not kept any more.")
      rule = alert_rule
      allow_any_instance_of(AlertRule).to receive(:lock!).and_raise(ActiveRecord::RecordNotFound)
      post "/alerts/rules/#{rule.id}/resume"
      follow_redirect!
      expect(flash_words).to eq("That rule does not exist any more.")
    end

    # Review of #632: a refusal after the check passed must not give the code back, nor lose its audit entry.
    it "uses up the code of a delete that is refused because a rule sends to it" do
      used = alert_rule.alert_destination
      free = alert_destination(name: "Free")
      sent = code
      post "/alerts/destinations/#{used.id}/delete", params: sent
      expect(response).to redirect_to("/alerts/destinations/#{used.id}/delete")
      expect(second_factor_audits.map(&:action)).to eq(%w[second_factor.step_up_passed])
      post "/alerts/destinations/#{free.id}/replace-secret", params: sent
      expect(response).to have_http_status(:forbidden)
      expect(free.reload.secret).to eq("fleet_whs_test")
    end

    # ALERT-CHANNELS #549, ADR 0050.
    describe "a chat or a mailbox" do
      let(:smtp) { Alerts::Email::Settings.new(host: "mail.example.com", port: 587, tls: "starttls", username: "fleet", password: "sm7psecret", from: "fleet@example.com") }

      before { allow(Rails.configuration.x.alerts).to receive(:smtp).and_return(smtp) }

      it "is added with a new code and has no secret to show" do
        post "/alerts/destinations", params: { name: "Ops chat", channel: "slack", webhook_url: url }
        expect(response).to have_http_status(:forbidden)
        expect([ AlertDestination.count, page.at_css("#channel option[selected]")["value"], page.at_css("#webhook_url")["value"] ]).to eq([ 0, "slack", url ])
        post "/alerts/destinations", params: create_params(name: "Ops chat", channel: "slack")
        expect(response).to redirect_to("/alerts/destinations")
        follow_redirect!
        expect(flash_words).to eq("Destination added: Ops chat. Send a test to see that it arrives.")
        slack = AlertDestination.sole
        expect(cells(slack)[0]).to eq("Ops chatSlackhooks.example.com")
        get "/alerts/destinations/#{slack.id}"
        expect(response.body).not_to include("t0psecret")
        expect(page.css("a").map(&:text)).not_to include("Replace secret")
        expect(page.at_css("#channel")).to be_nil # a destination stays what it is
        travel 1.minute
        post "/alerts/destinations/#{slack.id}/replace-secret", params: code
        follow_redirect!
        expect(flash_words).to eq("Ops chat has no secret to replace.")
        expect(slack.reload.secret).to be_nil
      end

      it "is an email address, sent to through the mail server" do
        post "/alerts/destinations", params: create_params(name: "Ops", channel: "email", webhook_url: "ops@example.com, x@example.com")
        expect(words(page.at_css("#webhook_url_error"))).to eq("Enter one email address, such as ops@example.com.")
        post "/alerts/destinations", params: create_params(name: "Ops", channel: "email", webhook_url: "ops@example.com")
        email = AlertDestination.sole
        get "/alerts/destinations"
        expect(cells(email)[0]).to eq("OpsEmailops@example.com")
        allow(Alerts::Email).to receive(:post).and_return(Alerts::Webhook::Result.new(code: 250, error: nil, unreachable: false))
        post "/alerts/destinations/#{email.id}/test"
        follow_redirect!
        expect(flash_words).to eq("The mail server took the test message for Ops. Look whether it arrives.")
        get "/alerts/deliveries"
        expect(cells(AlertDelivery.sole)[3]).to match(/\ASentThe mail server took it in \d+\.\d s\z/)
        get "/alerts/deliveries/#{AlertDelivery.sole.id}"
        expect(page.at_css("pre.code").text).to start_with("Test message\nAlerts for this destination arrive here.\nOpen in Fleet Security: https://")
        expect(response.body).not_to include("sm7psecret")
      end

      it "says of Teams that it took a message, and of a mail server that is gone what is wrong" do
        teams = AlertDestination.create!(name: "Desk", channel: "teams", url:, address: "hooks.example.com:443")
        stub_request(:post, url).to_return(status: 202)
        post "/alerts/destinations/#{teams.id}/test"
        follow_redirect!
        expect(flash_words).to eq("Teams took the test message for Desk. Look whether it arrives.")
        get "/alerts/deliveries"
        expect(cells(AlertDelivery.sole)[3]).to match(/\ASentTeams took it in \d+\.\d s\z/)
        email = AlertDestination.create!(name: "Ops", channel: "email", address: "ops@example.com")
        allow(Rails.configuration.x.alerts).to receive(:smtp).and_return(nil)
        post "/alerts/destinations/#{email.id}/test"
        follow_redirect!
        expect(flash_words).to eq("The test message did not reach Ops. No mail server is set up on this server.")
        allow(Alerts::Email).to receive(:post).and_return(Alerts::Webhook::Result.new(code: nil, error: "the mail server offers no encryption (STARTTLS)", unreachable: true))
        post "/alerts/destinations/#{email.id}/test"
        follow_redirect!
        expect(flash_words).to eq("The test message did not reach Ops. The mail server offers no encryption, so nothing was sent.")
      end

      it "offers email only with a mail server, and says why not" do
        get "/alerts/destinations/new"
        expect(page.css("#channel option").map(&:text)).to eq([ "Slack", "Microsoft Teams", "Email", "Webhook" ])
        allow(Rails.configuration.x.alerts).to receive(:smtp).and_return(nil)
        get "/alerts/destinations/new"
        expect(page.css("#channel option[disabled]").map(&:text)).to eq([ "Email (no mail server is set up)" ])
        post "/alerts/destinations", params: create_params(channel: "email", webhook_url: "ops@example.com")
        expect(words(page.at_css("#channel_error"))).to eq("No mail server is set up on this server.")
        post "/alerts/destinations", params: create_params(channel: "pager")
        expect(words(page.at_css("#channel_error"))).to eq("Choose where it goes.")
        expect([ AlertDestination.count, second_factor_audits.count ]).to eq([ 0, 0 ])
      end
    end

    describe "the second factor" do
      let!(:destination) { alert_destination }
      let(:changes) do
        { "/alerts/destinations" => { name: "Another", webhook_url: url }, "/alerts/destinations/#{destination.id}" => { name: "Renamed" },
          "/alerts/destinations/#{destination.id}/pause" => {}, "/alerts/destinations/#{destination.id}/replace-secret" => {}, "/alerts/destinations/#{destination.id}/delete" => {} }
      end

      def state = [ AlertDestination.order(:id).map { |to| to.attributes.except("last_attempt_at") }, audits.size ]

      it "is asked of every change, on the server: without a code, nothing is done, and what was typed is kept" do
        before = state
        changes.each do |path, params|
          post(path, params:)
          expect(response).to have_http_status(:forbidden), path
          expect(response.headers["Cache-Control"]).to eq("no-store"), path
          expect(page.at_css("#second_factor_code")).to be_present, path
        end
        post "/alerts/destinations", params: { name: "Another", webhook_url: url }
        expect(page.at_css("#name")["value"]).to eq("Another")
        destination.update_columns(paused_at: Time.current)
        post "/alerts/destinations/#{destination.id}/resume"
        expect(response).to have_http_status(:forbidden)
        destination.update_columns(paused_at: nil)
        expect(state).to eq(before)
      end

      it "asks for a new code even in an open window to add, change, or replace the secret" do
        post "/alerts/destinations/#{destination.id}/pause", params: code
        before = state
        changes.select { |path, _| path.end_with?("destinations", "replace-secret", destination.id.to_s) }.each do |path, params|
          post(path, params:)
          expect(response).to have_http_status(:forbidden), path
        end
        expect(state).to eq(before)
      end

      it "keeps the count of wrong codes although nothing is written, and locks" do
        before = state
        4.times { post "/alerts/destinations", params: { name: "x", webhook_url: url, second_factor_code: "000000" } }
        expect(response).to have_http_status(:forbidden)
        expect(words(page.at_css("#second_factor_error"))).to include("1 attempt left")
        post "/alerts/destinations", params: { name: "x", webhook_url: url, second_factor_code: "000000" }
        expect(response).to have_http_status(:too_many_requests)
        expect(words(page.at_css(".stepup.locked"))).to include("alert destinations")
        expect(state).to eq(before)
      end

      # Review of #621: a check made before the lock says nothing about what is true under it. Here the factor is reset after
      # the page was asked for and before the change is written: the check runs in the change's own transaction, so it refuses.
      it "is checked in the change's transaction: a factor reset meanwhile refuses it, although the window was open before" do
        post "/alerts/destinations/#{destination.id}/pause", params: code
        destination.update_columns(paused_at: nil)
        before = state
        allow(Alerts::Setup).to receive(:enable!).and_wrap_original do |original, *args, **options|
          SecondFactors.reset!(operator.email)
          original.call(*args, **options)
        end
        post "/alerts/destinations/#{destination.id}/pause"
        expect(response).to have_http_status(:forbidden)
        expect(words(page.at_css(".stepup"))).to include("You have no second factor")
        expect(state).to eq(before)
      end

      it "holds the operator and the factor locked until the change is written" do
        locks = []
        allow(Audit).to receive(:record).and_wrap_original do |original, **options|
          if options[:action] == "alert_destination.paused"
            locks = [ Operator, SecondFactor ].map { |model| model.connection.select_value("SELECT count(*) FROM pg_locks WHERE pid = pg_backend_pid() AND relation = '#{model.table_name}'::regclass AND mode = 'RowShareLock'") }
          end
          original.call(**options)
        end
        post "/alerts/destinations/#{destination.id}/pause", params: code
        expect(locks).to eq([ 1, 1 ])
      end
    end

    it "sends a test, says what became of it in words, and sends one at a time" do
      destination = alert_destination
      stub_request(:post, url).to_return(status: 200).then.to_timeout.then.to_raise(Errno::ECONNREFUSED)
      result = lambda do
        post "/alerts/destinations/#{destination.id}/test"
        follow_redirect!
        flash_words
      end
      expect(result.call).to eq("Hooks took the test message. It answered 200.")
      expect(cells(destination)[2]).to match(/\ADeliveredToday, \d\d:\d\d UTC\z/)
      expect(result.call).to eq("The test message did not reach Hooks. No connection within 4 seconds.")
      expect(cells(destination)[2]).to eq("FailedNo connection within 4 seconds")
      expect(result.call).to eq("The test message did not reach Hooks. Nothing accepts connections at that address and port.")
      expect(AlertDelivery.last.sent_by_operator).to eq(operator)
      AlertDelivery.last.update_columns(state: "sending", next_attempt_at: 1.minute.from_now)
      expect(result.call).to eq("Another test message is still waiting for its answer: try again in a few seconds.")
      expect(AlertDelivery.count).to eq(3)
      expect(audits.map(&:action)).to eq(%w[alert_destination.tested] * 3)
    end

    it "lists what uses each one and its last result, a paused one as paused" do
      one = alert_rule(paused_at: Time.current).alert_destination
      two = alert_destination(name: "Ops")
      2.times { |i| alert_rule(destination: two, paused_at: (Time.current if i.zero?)) }
      delivery(destination: two)
      two.update!(paused_at: Time.current)
      three = alert_destination(name: "Port").tap { |to| to.update!(address: "hooks.example.com:8443") }
      get "/alerts/destinations"
      expect(cells(one)).to eq([ "Hookshooks.example.com", "1 rule, paused", "Nothing sent yet", "Send test" ])
      expect(cells(two)[1..2]).to match([ "2 rules, 1 paused", /\APaused ?Before that: delivered, Today, \d\d:\d\d UTC\z/ ])
      expect(cells(three)[0..1]).to eq([ "Porthooks.example.com:8443", "No rule" ])
    end
  end

  describe "deliveries" do
    it "says when there are none" do
      get "/alerts/deliveries"
      expect(words(page.at_css("#no_deliveries"))).to eq("Nothing was sent yet.")
      expect(page.at_css("form.toolbar")).to be_nil
    end

    it "shows what was sent, to where, the result and the next try" do
      travel_to Time.utc(2026, 12, 20, 9, 20)
      ok = delivery
      many = delivery(attempts: 2, content: { host_count: 6, hosts: Array.new(6) { |i| { name: "Web 0#{i + 1}" } } }, created_at: Time.utc(2025, 12, 19, 22, 4))
      again = delivery(state: "pending", attempts: 2, error: "HTTP 503", last_attempt_at: Time.current, next_attempt_at: Time.utc(2026, 12, 20, 9, 50), kind: "vulnerability.known_exploited",
                       content: { host_count: 2, hosts: [ { name: "Media server" }, { name: "File server" } ], subject_count: 1, subjects: [ { id: "DSA-1", cves: %w[CVE-2026-1 CVE-2026-2] } ] })
      failed = delivery(state: "failed", kind: "cis.failed", content: { subject_count: 3, subjects: [ { id: "a", title: "No root login" } ] })
      sending = delivery(state: "sending", kind: "cis.failed", content: { subject_count: 1, subjects: [ { id: "a", title: "No root login" } ] })
      tomorrow = delivery(state: "pending", attempts: 7, error: "HTTP 503", last_attempt_at: Time.current, next_attempt_at: 15.hours.from_now)
      first = delivery(state: "pending", kind: "advisory_data.stale", content: { host_count: 0, subject_count: 2, subjects: [ { id: "signal:kev" }, { id: "advisories:Debian:13" } ] })
      rollout = delivery(kind: "rollout.halted", content: { subject_count: 1, subjects: [ { id: "1", version: "1.4.0" } ] }, sent_by_operator: operator)
      checks = delivery(kind: "cis.failed", content: { host_count: 2, hosts: [ { name: "Web 01" }, { name: "Web 02" } ], subject_count: 1, subjects: [ { id: "ssh-root" } ] })
      job = delivery(kind: "job.failed", content: { subject_count: 1, subjects: [ { id: "KevRefreshJob" } ] })
      jobs = delivery(kind: "job.failed", content: { subject_count: 2 })
      test = delivery(kind: "test", content: { rule: nil })
      get "/alerts/deliveries"
      expect(cells(ok)).to eq([ "Today, 09:20", "Web 07 went offlineWeb tier", "Hooks", "DeliveredAnswered 200 in 0.3 s", "Send again" ])
      expect(cells(many)).to eq([ "19 December 2025, 22:04", "6 hosts went offlineWeb tier: Web 01, Web 02, Web 03 and 3 more", "Hooks", "DeliveredAnswered 200 on try 2", "Send again" ])
      expect(cells(again)[1..]).to eq([ "Known exploited flaw on 2 hostsCVE-2026-1 and 1 more: Media server and File server", "Hooks", "Trying againAnswered 503. Try 3 of 8 at 09:50 UTC", "Send now" ])
      expect(cells(tomorrow)[3]).to eq("Trying againAnswered 503. Try 8 of 8 at 21 December, 00:20 UTC")
      expect(cells(failed)[1..3]).to eq([ "3 checks failed on Web 07Web tier: No root login and 2 more", "Hooks", "FailedAnswered 503. Tried 8 times" ])
      expect(cells(sending)[1..]).to eq([ "Check failed on Web 07: No root loginWeb tier", "Hooks", "SendingTry 1 of 8", "" ])
      expect(cells(first)[1..3]).to eq([ "Data is out of dateWeb tier: CISA KEV and Debian advisories", "Hooks", "WaitingFirst try at 09:20 UTC" ])
      expect(cells(rollout)[1]).to eq("An update rollout stoppedWeb tier: version 1.4.0, sent again by #{operator.display_name}")
      expect(cells(checks)[1]).to eq("Check failed on 2 hosts: ssh-rootWeb tier: Web 01 and Web 02")
      expect(cells(job)[1]).to eq("A background job failedWeb tier")
      expect(cells(jobs)[1]).to eq("2 background jobs failedWeb tier")
      expect(cells(test)[1]).to eq("Test messageSent from the command line")
      @destination.update!(paused_at: Time.current)
      get "/alerts/deliveries"
      expect(cells(first)[3]).to eq("HeldHeld until Hooks is resumed")
      get "/alerts/deliveries/#{again.id}"
      expect(page.at_css("h1").text).to eq("Known exploited flaw on 2 hosts")
      expect(JSON.parse(page.at_css("pre").text)).to eq(again.message)
    end

    it "escapes a host's name, which an agent chose" do
      delivery(content: { hosts: [ { name: "<script>alert(1)</script>" } ] })
      get "/alerts/deliveries"
      expect(response.body).to include("&lt;script&gt;alert(1)").and(satisfy { |body| body.exclude?("<script>alert(1)") })
    end

    it "finds by rule, host or destination, and filters by result and destination, ignoring what it does not know" do
      ops = alert_destination(name: "Ops_1")
      a = delivery(content: { hosts: [ { name: "Büro & Lager" } ] })
      b = delivery(destination: ops, state: "failed", content: { rule: { name: "Night" } })
      found = lambda do |**params|
        get "/alerts/deliveries", params: params
        page.css("#alert_deliveries tbody tr").map { |tr| tr["id"][/\d+/].to_i }
      end
      expect(found.call(q: "büro & l")).to eq([ a.id ])
      expect(found.call(q: "night")).to eq([ b.id ])
      expect(found.call(q: "s_1\u0000")).to eq([ b.id ])
      expect(found.call(q: "_")).to eq([ b.id ]) # not a wildcard
      expect(found.call(result: "failed", destination: ops.id)).to eq([ b.id ])
      expect(words(page.at_css("#applied_filters"))).to eq("Failed, to Ops_1 Clear filters")
      expect(found.call(result: "waiting")).to eq([])
      expect(words(page.at_css("#no_deliveries"))).to eq("No deliveries match.")
      expect(found.call(result: "nope", destination: "x", before: "0", q: [ "a" ])).to eq([ b.id, a.id ])
    end

    it "pages by 50, both ways, with a fixed number of statements" do
      stub_const("AlertDeliveryList::PER_PAGE", 2)
      ids = Array.new(5) { delivery.id }.reverse
      shown = -> { page.css("#alert_deliveries tbody tr").map { |tr| tr["id"][/\d+/].to_i } }
      get "/alerts/deliveries"
      first = shown.call
      get page.at_css(".pager a[rel=next]")["href"]
      second = shown.call
      get page.at_css(".pager a[rel=next]")["href"]
      expect([ first, second, shown.call ]).to eq([ ids[0, 2], ids[2, 2], ids[4, 1] ])
      get page.at_css(".pager a[rel=prev]")["href"]
      expect(shown.call).to eq(ids[2, 2])
      one = count_queries { get "/alerts/deliveries" }
      stub_const("AlertDeliveryList::PER_PAGE", 5)
      expect(count_queries { get "/alerts/deliveries" }).to eq(one)
    end

    it "sends one again as a new message with an id of its own, and the old one keeps its result" do
      failed = delivery(state: "failed", created_at: 10.days.ago)
      expect { post "/alerts/deliveries/#{failed.id}/send" }.to have_enqueued_job(AlertDeliveryJob)
      follow_redirect!
      expect(flash_words).to eq("It goes to Hooks within a minute.")
      again = AlertDelivery.order(:id).last
      expect(again).to have_attributes(state: "pending", attempts: 0, kind: "host.offline", sent_by_operator: operator)
      expect(again.message.except("id", "created_at")).to eq(failed.message.except("id", "created_at"))
      expect(again.message["id"]).to eq(again.uid)
      expect(failed.reload.state).to eq("failed")
      expect(audits.sole).to have_attributes(action: "alert_destination.resent", actor_id: operator.id)
      expect(audits.sole.changeset).to include("delivery" => failed.uid, "address" => "hooks.example.com:443")
      sent = stub_request(:post, url).to_return(status: 200)
      Alerts::Deliver.run!
      expect(sent).to have_been_requested.once
      expect(again.reload.state).to eq("delivered") # ten days old, but asked for now
    end

    # Review of #632: one job sends every alert, so copies must not hold up the real ones.
    it "makes no second copy while one waits, and at most 20 an operator in 15 minutes" do
      first = delivery
      again = lambda do |id|
        post "/alerts/deliveries/#{id}/send"
        follow_redirect!
        flash_words
      end
      expect(again.call(first.id)).to eq("It goes to Hooks within a minute.")
      copy = AlertDelivery.last
      expect(copy.resent_from).to eq(first)
      expect(again.call(first.id)).to eq("This message is already waiting to be sent again.")
      copy.update!(state: "failed", next_attempt_at: nil)
      expect(again.call(copy.id)).to eq("It goes to Hooks within a minute.") # a copy of the copy counts for the first
      expect(AlertDelivery.last.resent_from).to eq(first)
      expect(again.call(first.id)).to eq("This message is already waiting to be sent again.")

      stub_const("Alerts::Setup::MAX_RESENDS", 2)
      other = delivery
      expect(again.call(other.id)).to eq("You sent 2 messages again within 15 minutes: wait a little, so that new alerts are not held up.")
      expect(AlertDelivery.count).to eq(4)
      travel 16.minutes
      expect(again.call(other.id)).to eq("It goes to Hooks within a minute.")
      AlertDelivery.where(id: first.id).delete_all # retention
      expect(copy.reload.resent_from_id).to be_nil
    end

    it "says when an exception ended, for all or some of the failures, and nothing when the message does not" do
      line = lambda do |events:, ended:, checks: 1|
        subjects = [ { id: "a", title: "No root login", event_count: events, **(ended ? { exception_ended_count: ended } : {}) } ]
        sent = delivery(kind: "cis.failed", content: { event_count: events, subject_count: checks, subjects: })
        get "/alerts/deliveries"
        words(row(sent).at_css("th .state-note"))
      end
      expect(line.call(events: 1, ended: 1)).to eq("Web tier, an exception ended")
      expect(line.call(events: 3, ended: 2)).to eq("Web tier, 2 of 3 because an exception ended")
      expect(line.call(events: 90, ended: 2, checks: 30)).to eq("Web tier: No root login and 29 more, at least 2 of 90 because an exception ended")
      expect(line.call(events: 1, ended: nil)).to eq("Web tier")
    end

    it "says that a message held for over 2 days is not sent any more, and sends it again as a new one" do
      old = delivery(state: "pending", created_at: 4.days.ago)
      @destination.update!(paused_at: 4.days.ago)
      get "/alerts/deliveries"
      rule = alert_rule(destination: @destination)
      old.update!(alert_rule: rule, attempts: 1, error: "HTTP 503", last_attempt_at: 4.days.ago)
      expect(cells(old)[3..]).to eq([ "Not sentOver 2 days old, so it is not sent any more", "Send again" ])
      get "/alerts"
      expect(cells(rule)[2]).to start_with("Not sent").and end_with("Last arrived: Never")
      @destination.update!(paused_at: nil)
      post "/alerts/deliveries/#{old.id}/send"
      expect(AlertDelivery.last).to have_attributes(resent_from: old, state: "pending", expired?: false)
      stub_request(:post, url).to_return(status: 200)
      Alerts::Deliver.run!
      expect(AlertDelivery.order(:id).pluck(:state)).to eq(%w[failed delivered])
    end

    it "moves the next try of one that waits to now, and refuses while it is being sent or its destination is paused" do
      waiting = delivery(state: "pending", attempts: 3, error: "HTTP 503", next_attempt_at: 3.hours.from_now)
      post "/alerts/deliveries/#{waiting.id}/send"
      expect(waiting.reload).to have_attributes(attempts: 3, next_attempt_at: be <= Time.current)
      expect(AlertDelivery.count).to eq(1)
      waiting.update!(state: "sending")
      post "/alerts/deliveries/#{waiting.id}/send"
      follow_redirect!
      expect(flash_words).to eq("This message is being sent now.")
      @destination.update!(paused_at: Time.current)
      post "/alerts/deliveries/#{waiting.id}/send"
      follow_redirect!
      expect(flash_words).to eq("Hooks is paused, so nothing is sent to it: resume it first.")
      expect(audits.size).to eq(1)
    end

    it "sends a test again at once, and says when a delivery is gone" do
      stub_request(:post, url).to_return(status: 200)
      test = delivery(kind: "test", content: { rule: nil })
      post "/alerts/deliveries/#{test.id}/send"
      follow_redirect!
      expect(flash_words).to eq("Hooks took the test message. It answered 200.")
      expect(words(row(AlertDelivery.last))).to include("Sent by #{operator.display_name}")
      get "/alerts/deliveries/999"
      follow_redirect!
      expect(flash_words).to eq("That delivery is not kept any more.")
    end
  end

  it "names kinds and destinations in the audit log, a new rule's two kinds as a list and not as a change" do
    destination = alert_destination
    rule = Alerts::Setup.create_rule!(name: "Both", destination:, kinds: %w[host.offline cis.failed], tags: %w[prod web], actor: operator)
    Alerts::Setup.update_rule!(rule, name: "Both", destination:, kinds: %w[host.offline], actor: operator)
    get "/audit", params: { action: "alert_rule.created" }
    text = words(page.at_css("table.audit tbody"))
    expect(text).to include("Alert rule Both", "When A host goes offline, A check fails", "Tags prod, web", "Sends to Hooks")
    expect(page.css("table.audit del")).to be_empty
    get "/audit", params: { action: "alert_rule.updated" }
    expect(page.css("table.audit del").map(&:text)).to eq([ "prod, web", "A host goes offline, A check fails" ])
  end

  it "names every control, heads each page once, and leads back to Alerts" do
    rule = alert_rule
    to = rule.alert_destination_id
    sent = delivery(destination: rule.alert_destination)
    [ "/alerts", "/alerts/rules/new", "/alerts/rules/#{rule.id}", "/alerts/rules/#{rule.id}/delete", "/alerts/rules/#{rule.id}/pause", "/alerts/destinations", "/alerts/destinations/new", "/alerts/destinations/#{to}",
      "/alerts/destinations/#{to}/pause", "/alerts/destinations/#{to}/replace-secret", "/alerts/destinations/#{to}/delete", "/alerts/deliveries", "/alerts/deliveries/#{sent.id}" ].each do |path|
      get path
      expect(response).to have_http_status(:ok), path
      expect(page.css("nav[aria-label=Main] a[aria-current=page]").map(&:text)).to eq([ "Alerts" ]), path
      levels = page.css("main h1, main h2, main h3").map { |heading| heading.name[1].to_i }
      expect([ levels.first, levels.count(1), levels.each_cons(2).any? { |a, b| b > a + 1 } ]).to eq([ 1, 1, false ]), path
      ids = page.css("[id]").map { |node| node["id"] }
      expect(ids.uniq.size).to eq(ids.size), path
      unnamed = page.css("main input:not([type=hidden]), main select").reject { |field| page.at_css("label[for='#{field['id']}']") || field.ancestors("label").any? }
      expect(unnamed).to be_empty, path
      page.css("main [aria-describedby]").each { |node| node["aria-describedby"].split.each { |id| expect(ids).to include(id), "#{path} #{id}" } }
    end
  end
end
