require "rails_helper"

# The dashboard's pages of deadlines (SLA-POLICY #551, FR-6.8, ADR 0051; approved mockups docs/mockups/enterprise/*deadlines*.html): Settings:
# Deadlines, the overview, the host list, a host's Vulnerabilities tab and a CVE. Findings come from reports and imports, and
# Deadlines.work! works their hosts out. Advisory and CVE ids are made up.
RSpec.describe "Deadlines on the dashboard", type: :request do
  include ActiveJob::TestHelper
  include ActiveSupport::Testing::TimeHelpers

  vectors = { critical: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", high: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", medium: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N" }

  let(:start) { Time.utc(2026, 11, 2, 9) }
  let(:days) { { "known_exploited" => "7", "critical" => "15", "high" => "30", "medium" => "90", "low" => "" } }
  let(:packages) { [ [ "openssl", "3.5.0-1", "openssl" ], [ "curl", "8.14.1-2", "curl" ], [ "ffmpeg", "7.1.2-0", "ffmpeg" ] ] }
  let(:operator) { Operator.find_by!(email: "operator@example.com") }
  let(:host) { debian_host(name: "Web 1", packages:, tags: %w[web]) }

  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    allow(CisEvaluationJob).to receive(:perform_later)
    go(start)
    import_kev(kev_file("CVE-2026-11111"))
    host
    @secret = enrol_second_factor(operator).first
  end

  # A session ends after some days.
  def go(time)
    travel_to(time)
    sign_in_operator
  end

  # What the form was drawn with.
  def seen = { policy: DeadlinePolicy.newest&.id.to_s }
  def code = { second_factor_code: totp_code(@secret) }
  def words(selector) = page.at_css(selector)&.text&.squish

  # openssl (high) and curl (medium) have a fix, ffmpeg has none.
  define_method(:advisories) do |*others|
    record = ->(id, package, severity, fixed) { osv_record(id:, package:, fixed:, modified: Time.current.iso8601, severity: [ { "type" => "CVSS_V3", "score" => vectors.fetch(severity) } ]) }
    import_advisories(record.("DEBIAN-CVE-2026-92001", "openssl", :high, "3.5.1-1"), record.("DEBIAN-CVE-2026-92002", "curl", :medium, "8.14.1-3"), record.("DEBIAN-CVE-2026-92003", "ffmpeg", :critical, nil), full: true)
    VulnerabilityMatcher.match!([ host.id, *others.map(&:id) ])
  end

  def policy(days = { critical: 15, high: 30, medium: 90 }, tag_days = {})
    Deadlines.set_policy!(days:, tag_days:, actor: operator)
    Deadlines.work!
  end

  # Then, with every source and the reports of these hosts as fresh as before.
  def later(time, *hosts)
    go(time)
    hosts = [ host ] if hosts.empty?
    hosts.each { |each| report_packages(each, packages) }
    import_kev(kev_file("CVE-2026-11111", version: time.strftime("%Y.%m.%d")))
    advisories(*hosts)
    Deadlines.work!
  end

  def figures = page.css("#deadline_figures > div").map { |div| div.css("dt, dd").map { |line| line.text.squish } }

  describe "Settings: Deadlines" do
    it "opens with the recommended days, and says that it is off until they are saved" do
      get "/settings/deadlines"
      expect(response).to have_http_status(:ok)
      expect(page.css(".days-table input").to_h { |input| [ input["name"], input["value"].to_s ] }).to eq(days.transform_keys { |term| "days[#{term}]" })
      expect(words("#off")).to eq("Off. These days are recommended. Nothing is due until you turn them on.")
      expect([ words("#deadline_form > .actions > .btn"), page.at_css("#turn_off"), page.at_css("#deadline_figures"), page.at_css("#set_by") ]).to eq([ "Turn on", nil, nil, nil ])
      expect(page.text).to include("Empty: no deadline.")
      expect(DeadlinePolicy.count).to eq(0)
      advisories # with a fix, and no days in force
      Deadlines.queue_missing!
      Deadlines.work!
      expect([ FindingDeadline.count, HostDeadlines.count ]).to eq([ 0, 0 ])
      get "/"
      expect(page.at_css("#deadlines")).to be_nil
      patch "/settings/deadlines", params: { days: { high: "21" }, policy: "", add: "web" }
      expect(words("#off")).to eq("Off. Nothing is due until you turn them on.")
      expect(page.at_css(".nav a[aria-current]")&.text&.squish).to eq("Settings")
      get "/settings"
      expect(page.css("nav.tabs a").map(&:text)).to include("Deadlines")
    end

    it "needs the second factor to set, change and turn off, whatever page the request came from" do
      patch "/settings/deadlines", params: { days: }
      expect(response).to have_http_status(:forbidden)
      patch "/settings/deadlines", params: { days: { high: "21" }, second_factor_code: "000000" }
      expect(response).to have_http_status(:forbidden)
      expect(DeadlinePolicy.count).to eq(0)
      expect([ page.at_css("#days_high")["value"], words("#second_factor_error") ]).to match([ "21", /\AThat code was not accepted/ ])
      policy
      post "/settings/deadlines/turn-off"
      expect(response).to have_http_status(:forbidden)
      expect(words("h1")).to eq("Turn off deadlines?")
      expect(DeadlinePolicy.current).to be_present
      allow(SecondFactors).to receive(:step_up).and_return(SecondFactors::Result.new(status: :locked, locked_until: 5.minutes.from_now))
      patch "/settings/deadlines", params: { days: }
      expect(response).to have_http_status(:too_many_requests)
    end

    it "saves the days, says who set them and leads to the audit entry; the same days again change nothing" do
      patch "/settings/deadlines", params: { days:, **code }
      expect(response).to redirect_to("/settings/deadlines")
      expect(DeadlinePolicy.current).to have_attributes(days: { "known_exploited" => 7, "critical" => 15, "high" => 30, "medium" => 90 }, tag_days: {}, created_by: operator)
      follow_redirect!
      expect(words("#deadlines_working")).to eq("Working out the deadlines.0 of 1 host done.")
      expect([ figures, page.at_css("#off") ]).to eq([ [], nil ])
      expect(words("#set_by")).to eq("Set by #{operator.display_name} a moment ago. Audit entries")
      expect(AuditEntry.where(action: Audit::Actions::DEADLINE_POLICY_SET).sole.actor_id).to eq(operator.id)
      patch "/settings/deadlines", params: { days:, **seen } # within the five minutes
      follow_redirect!
      expect(page.text).to include("Nothing was different, so nothing was changed.")
    end

    it "says when a policy was set, and that it was on the command line" do
      Deadlines.set_policy!(days: { high: 30 }, actor: Audit::SYSTEM)
      [ [ 1.hour, "today" ], [ 2.days, "on 2 November" ], [ 70.days, "on 2 November 2026" ] ].each do |after, said|
        go(start + after)
        get "/settings/deadlines"
        expect(words("#set_by")).to start_with("Set on the command line #{said}.")
      end
    end

    it "refuses to save or turn off over another operator's change, and shows it" do
      policy({ high: 30 })
      get "/settings/deadlines"
      drawn = page.at_css("#deadline_form input[name=policy]")["value"]
      policy({ high: 7 })
      patch "/settings/deadlines", params: { days: { high: "31" }, policy: drawn, **code }
      expect(response).to have_http_status(:conflict)
      expect([ words("#changed_meanwhile"), page.at_css("#days_high")["value"], page.at_css("#deadline_form input[name=policy]")["value"] ])
        .to eq([ "Not saved.Someone changed the deadlines meanwhile. This is what they are now.", "7", DeadlinePolicy.newest.id.to_s ])
      post "/settings/deadlines/turn-off", params: { policy: drawn }
      expect(response).to have_http_status(:conflict)
      patch "/settings/deadlines", params: { days: { high: "31" } } # no word of what it replaces
      expect(response).to have_http_status(:conflict)
      expect(DeadlinePolicy.current.days).to eq("high" => 7)
      patch "/settings/deadlines", params: { days: { high: "31" }, tag_days: { web: { high: "" } }, policy: drawn, add: "prod" } # keeps what it was drawn with
      expect(page.at_css("#deadline_form input[name=policy]")["value"]).to eq(drawn)
      patch "/settings/deadlines", params: { days: { high: "31" }, **seen }
      expect(DeadlinePolicy.current.days).to eq("high" => 31)
    end

    it "says what is wrong beside each field, and keeps what was typed" do
      patch "/settings/deadlines", params: { days: { critical: "15", high: "1_5", medium: "400" }, tag_days: { web: { critical: "15", high: "7" } }, **code }
      expect(response).to have_http_status(:unprocessable_content)
      expect(page.css(".days-table .error-text").to_h { |error| [ error["id"], error.text ] })
        .to eq("days_high_error" => "A whole number from 1 to 365", "days_medium_error" => "A whole number from 1 to 365", "days_web_critical_error" => "Fewer than 15, the days of every host")
      expect(page.css(".days-table [aria-invalid=true]").map { |input| input["value"] }).to match_array(%w[15 1_5 400])
      patch "/settings/deadlines", params: { days: { critical: "" } }
      expect(response).to have_http_status(:unprocessable_content)
      expect(words(".notice.error")).to eq("Not saved.Give the days for at least one finding.")
      patch "/settings/deadlines", params: { days: "x", tag_days: "y" }
      expect(response).to have_http_status(:unprocessable_content)
      patch "/settings/deadlines", params: { days: { high: 30 }, tag_days: (1..21).to_h { |i| [ "t#{i}", { high: 1 } ] } }
      expect(words(".notice.error")).to eq("Not saved.At most 20 tags can have their own days.")
      expect(DeadlinePolicy.count).to eq(0)
    end

    it "adds and removes the days of a tag without saving, and saves them" do
      get "/settings/deadlines"
      expect(page.css("#add_tag button").map(&:text)).to eq(%w[web])
      patch "/settings/deadlines", params: { days: { high: "21" }, add: "web" }
      expect(page.css(".days-table thead th").map { |th| th.text.squish }).to eq([ "Finding", "Every host", "Tagged web Remove" ])
      expect([ page.at_css("#days_high")["value"], page.at_css("#days_web_known_exploited")["autofocus"], page.at_css("#add_tag"), page.at_css("turbo-cable-stream-source") ]).to eq([ "21", "autofocus", nil, nil ])
      patch "/settings/deadlines", params: { days: { high: "21" }, tag_days: { web: { high: "7" } }, add: "Not a tag" }
      expect(page.at_css("#days_web_high")["value"]).to eq("7")
      patch "/settings/deadlines", params: { days: { high: "21" }, tag_days: { web: { high: "7" } }, remove: "web" }
      expect(page.css(".days-table thead th").size).to eq(2)
      expect(DeadlinePolicy.count).to eq(0)
      patch "/settings/deadlines", params: { days: { high: "21" }, tag_days: { web: { high: "7", low: "" } }, **code }
      expect(DeadlinePolicy.current.tag_days).to eq("web" => { "high" => 7 })
      get "/settings/deadlines"
      expect(page.text).to include("Empty: no deadline, or the days of every host.")
    end

    it "takes every button of the form with its own token" do
      ActionController::Base.allow_forgery_protection = true
      get "/settings/deadlines"
      token = page.at_css("#deadline_form input[name=authenticity_token]")["value"]
      expect(page.css("#deadline_form button").filter_map { |button| button["formaction"] }).to eq([])
      patch "/settings/deadlines", params: { authenticity_token: token, add: "web" }
      expect(page.at_css("#days_web_high")).to be_present
    ensure
      ActionController::Base.allow_forgery_protection = false
    end

    it "turns off, and goes back when there is nothing to turn off" do
      policy
      get "/settings/deadlines/turn-off"
      expect(response).to have_http_status(:ok)
      post "/settings/deadlines/turn-off", params: { policy: page.at_css("input[name=policy]")["value"], **code }
      follow_redirect!
      expect(page.text).to include("Deadlines are off.")
      expect(words("#deadline_form > .actions > .btn")).to eq("Turn on")
      get "/settings/deadlines/turn-off"
      expect(response).to redirect_to("/settings/deadlines")
    end

    it "shows what is overdue, due later and not known, with why" do
      advisories
      policy
      get "/settings/deadlines"
      expect(figures).to eq([ [ "Overdue", "0" ], [ "Due later", "2" ], [ "Not known", "0" ] ])
      later(start + 31.days)
      get "/settings/deadlines"
      expect(figures).to eq([ [ "Overdue", "1", "On 1 host" ], [ "Due later", "1" ], [ "Not known", "0" ] ])
      expect(page.at_css("#overdue a")["href"]).to eq("/hosts?deadline=overdue")
      go(start + 60.days) # nothing reported since
      get "/settings/deadlines"
      expect(figures).to eq([ [ "Overdue", "1", "On 1 host" ], [ "Due later", "0" ], [ "Not known", "1", "1 on hosts without recent data" ] ])
    end

    it "says on the first days that a fix was there before its time was recorded, and when that can be told" do
      advisories
      VulnerabilityFinding.update_all(fix_since: nil)
      policy
      get "/settings/deadlines"
      expect(figures.last).to eq([ "Not known", "2", "2 had their fix before we recorded when. They become overdue once the last possible day has passed." ])
      VulnerabilityFinding.where(package: "openssl").update_all(fix_since: start)
      Deadlines.queue_fleet!
      Deadlines.work!
      get "/settings/deadlines"
      expect(figures).to eq([ [ "Overdue", "0" ], [ "Due later", "1" ], [ "Not known", "1", "1 had their fix before we recorded when" ] ])
    end

    it "says of a host that came since only that it is not worked out yet" do
      advisories
      policy
      go(start + 1.minute)
      debian_host(name: "Web 2", packages:)
      get "/settings/deadlines"
      expect(figures.last.last).to eq("1 new host not worked out yet")
    end

    it "names every other reason, on the overview in one line" do
      policy
      totals = Deadlines::Totals.load(DeadlinePolicy.current).with(because: Deadlines::State::UNKNOWN.index_with(1))
      allow(Deadlines::Totals).to receive(:load).and_return(totals)
      get "/settings/deadlines"
      expect(figures.last.drop(1)).to eq([ "6", "1 had their fix before we recorded when. They become overdue once the last possible day has passed.", "2 on hosts without recent data", "1 on hosts with old advisories", "1 until CISA’s list is up to date", "1 not worked out yet" ])
      Setting.create!(key: "set_up.existing_server", value: true) # else a server with no evaluated host shows its set-up page
      get "/"
      expect(words("#deadlines dd.small")).to eq("1 had their fix before we recorded when, 2 have no recent data, 1 has old advisories, 1 waits for CISA’s list, 1 not worked out yet")
    end
  end

  describe "the overview" do
    it "has nothing of deadlines while there are none" do
      advisories
      get "/"
      expect([ page.at_css("#deadlines"), page.at_css("#next_overdue"), page.css("#ranking li").map(&:text).include?("Overdue findings") ]).to eq([ nil, nil, false ])
    end

    it "has the three counts, and overdue findings before all but what is known exploited, leading to their hosts" do
      other = debian_host(name: "Web 2", packages: [ [ "openssl", "3.5.0-1", "openssl" ] ])
      advisories(other)
      policy({ high: 30, medium: 20 })
      later(start + 31.days)
      get "/"
      expect(page.css("#deadlines dl > div").map { |div| div.css("dt, dd").map { |line| line.text.squish } }).to eq([ %w[Overdue 3], [ "Due later", "0" ], [ "Not known", "0" ] ])
      action = page.at_css("#next_overdue")
      expect([ ".what", ".why", ".btn" ].map { |part| action.at_css(part).text.squish }).to eq([ "Fix 3 overdue findings on 2 hosts", "Overdue 2 of them on Web 1.", "Show 2 hosts" ])
      expect(page.css("#next ol.next > li").first["id"]).to eq("next_overdue")
      expect(page.css("#ranking li").map(&:text).second).to eq("Overdue findings")
      get action.at_css(".btn")["href"]
      expect(fleet_names).to contain_exactly("Web 1", "Web 2")
    end

    it "names the host when it is the only one, and only the count while no job has counted it again" do
      advisories
      policy
      go(start + 31.days)
      get "/"
      expect([ words("#next_overdue .what"), words("#next_overdue .why") ]).to eq([ "Fix 1 overdue finding on 1 host", "Overdue" ])
      Deadlines.work!
      get "/"
      expect(words("#next_overdue .why")).to eq("Overdue On Web 1.")
    end

    it "gives no count while the hosts are worked out" do
      advisories
      Deadlines.set_policy!(days: { high: 1 }, actor: operator)
      go(start + 2.days)
      get "/"
      expect(words("#deadlines")).to eq("DeadlinesChange Working out the deadlines.0 of 1 host done.")
      expect(page.at_css("#next_overdue")).to be_nil
    end
  end

  describe "the host list" do
    it "filters by what is overdue and by what is not known, and says how many" do
      other = debian_host(name: "Web 2", packages: [ [ "curl", "8.14.1-2", "curl" ] ])
      advisories(other)
      get "/hosts"
      expect([ fleet_names.size, page.at_css("#filters select[name=deadline]"), page.at_css("#deadlines_off") ]).to eq([ 2, nil, nil ])
      policy
      later(start + 31.days)
      get "/hosts", params: { deadline: "overdue" }
      expect([ fleet_names, fleet_chips, words(".fleet .c-work .tag.crit") ]).to eq([ [ "Web 1" ], [ "Overdue" ], "1 overdue" ])
      expect(page.css("#filters select[name=deadline] option").map(&:text)).to eq([ "Any", "Overdue", "Not known" ])
      get "/hosts", params: { deadline: "unknown" }
      expect(fleet_names).to eq([ "Web 2" ]) # its report is a month old
    end

    it "counts a host whose day has passed since it was last counted" do
      advisories
      policy
      go(start + 31.days) # no job since
      get "/hosts", params: { deadline: "overdue" }
      expect([ fleet_names, words(".fleet .c-work .tag.crit") ]).to eq([ [ "Web 1" ], "1 overdue" ])
    end

    it "says that deadlines are off to a saved view of them, and lists no host as if it were overdue" do
      view = SavedView.save_for(operator, page: "hosts", name: "Late", query: "deadline=overdue")
      get "/hosts", params: view.list_params
      expect([ fleet_names, fleet_chips, words("#deadlines_off") ]).to eq([ [], [ "Overdue" ], "Deadlines are turned off in Settings, so this list is empty." ])
      expect(page.text).not_to include("No hosts match")
      expect { Exports.request!(kind: "hosts", file_format: "csv", filters: { "deadline" => "overdue" }, operator:) }.to raise_error(Exports::Refused, "unknown")
      policy
      expect(Exports::Hosts.new({ "deadline" => "unknown" }).conditions).to eq([ "Deadline not known" ])
    end

    it "says how far it is while hosts are worked out, never that none is overdue, and an export says who is missing" do
      others = Array.new(2) { |i| debian_host(name: "Web #{i + 2}", packages:) }
      advisories(*others)
      go(start + 2.days)
      [ host, *others ].each { |each| report_packages(each, packages) }
      Deadlines.set_policy!(days: { high: 1 }, actor: operator)
      get "/hosts", params: { deadline: "overdue" }
      expect([ fleet_names, words("#deadlines_working") ]).to eq([ [], "Working out the deadlines.0 of 3 hosts done." ])
      expect(page.text).not_to include("No hosts match")
      Deadlines::Sync.next_batch!(1)
      get "/hosts", params: { deadline: "overdue" }
      expect([ fleet_names, words("#deadlines_working") ]).to eq([ [ "Web 1" ], "Working out the deadlines.1 of 3 hosts done." ])
      get "/"
      expect([ page.at_css("#next_overdue"), words("#deadlines_working") ]).to eq([ nil, "Working out the deadlines.1 of 3 hosts done." ]) # one host's count is not the fleet's
      gaps = Exports::Hosts.new({ "deadline" => "overdue" }).gaps
      expect(gaps["deadline_not_known"]).to include("count" => 2, "names" => [ "Web 2", "Web 3" ])
      expect(Exports::Hosts.incomplete?(gaps)).to be(true)
      Deadlines.work!
      get "/hosts", params: { deadline: "overdue" }
      expect([ fleet_names.size, page.at_css("#deadlines_working") ]).to eq([ 3, nil ])
      expect(Exports::Hosts.new({ "deadline" => "overdue" }).gaps).not_to have_key("deadline_not_known")
    end

    it "names a host that came since beside an empty list" do
      policy
      go(start + 1.minute)
      debian_host(name: "Web 2", packages:)
      get "/hosts", params: { deadline: "overdue" }
      expect([ words("#deadlines_to_come"), page.text.include?("No hosts match") ]).to eq([ "1 new host not worked out yet", false ])
    end

    it "lists only the hosts without recent data behind their count" do
      other = debian_host(name: "Web 2", packages:)
      advisories(other)
      VulnerabilityFinding.where(host_id: other.id).update_all(fix_since: nil)
      policy
      go(start + 5.days)
      report_packages(other, packages)
      get "/settings/deadlines"
      link = page.at_css("#not_known a")
      expect(link.text).to eq("hosts without recent data")
      get link["href"]
      expect([ fleet_names, fleet_chips ]).to eq([ [ "Web 1" ], [ "Deadline not known, no recent data" ] ])
      expect(page.css("#filters select[name=deadline] option[selected]").map(&:text)).to eq([ "Not known, no recent data" ])
      get "/hosts", params: { deadline: "unknown" }
      expect([ fleet_names, page.css("#filters select[name=deadline] option").size ]).to contain_exactly(contain_exactly("Web 1", "Web 2"), 3)
    end

    it "counts no overdue finding by a policy that is not in force any more" do
      advisories
      policy({ high: 1 })
      later(start + 2.days)
      expect(FleetList.new.overdue).to eq(host.id => 1)
      Deadlines.set_policy!(days: { high: 300 }, actor: operator)
      expect(FleetList.new.overdue).to eq({})
    end
  end

  describe "a host's Vulnerabilities tab" do
    def due(package) = page.css("#bucket_sections tr").find { |tr| tr.at_css("th[scope=row]")&.text.to_s.include?(package) }.at_css(".c-due").then { |cell| cell.xpath(".//text()").map { |text| text.text.squish }.compact_blank }

    it "has no such column while there are no deadlines" do
      advisories
      get "/hosts/#{host.id}/vulnerabilities", params: { deadline: "overdue" }
      expect([ page.at_css(".c-due"), page.at_css("#filter_menu select[name=deadline]"), page.at_css("#applied_filters") ]).to eq([ nil, nil, nil ])
      expect(page.css("#fix_list > thead th").size).to eq(5)
    end

    it "says of each row when it is due, how late it is, or that it has no fix" do
      advisories
      policy
      get "/hosts/#{host.id}/vulnerabilities"
      expect([ due("openssl"), due("curl"), due("ffmpeg") ]).to eq([ [ "In 30 days", "2 December" ], [ "In 13 weeks", "31 January 2027" ], [ "None, no fix yet" ] ])
      expect(page.at_css("#fix_list tr.advisories td")["colspan"]).to eq("6")
      { 29.days => [ "Tomorrow", "2 December" ], 30.days - 1.minute => [ "Today", "2 December" ], 30.days + 1.minute => [ "Overdue", "Since today" ], 33.days => [ "Overdue", "3 days, since 2 December" ] }.each do |after, said|
        later(start + after)
        get "/hosts/#{host.id}/vulnerabilities"
        expect(due("openssl")).to eq(said)
      end
      expect([ words("#overdue_link"), page.at_css("#fix_deadlines") ]).to eq([ "1 overdue", nil ])
      get page.at_css("#overdue_link")["href"]
      expect(page.css("#fix_list tr.pkg-group").size).to eq(1)
      expect(words("#applied_filters")).to eq("Showing open findings, overdue. Clear")
      get "/hosts/#{host.id}"
      expect([ words("#next_overdue .what"), page.at_css("#next_overdue a")["href"], page.css("#next li").first["id"] ])
        .to eq([ "Fix 1 overdue finding", "/hosts/#{host.id}/vulnerabilities?deadline=overdue#fix", "next_overdue" ])
    end

    it "says the last day it can be due when the fix was there before its time was recorded" do
      advisories
      VulnerabilityFinding.update_all(fix_since: nil)
      policy
      get "/hosts/#{host.id}/vulnerabilities"
      expect([ due("openssl"), words("#fix_deadlines"), page.at_css("#overdue_link") ]).to eq([ [ "Not known", "By 2 December at the latest" ], "2 had their fix before we recorded when", nil ])
      get "/hosts/#{host.id}/vulnerabilities", params: { deadline: "unknown" }
      expect(page.css("#fix_list tr.pkg-group").size).to eq(2)
    end

    it "keeps overdue on a host without recent data, and says of the others only that they are not known" do
      advisories
      policy
      go(start + 40.days)
      get "/hosts/#{host.id}/vulnerabilities"
      expect([ due("openssl"), due("curl"), due("ffmpeg") ]).to eq([ [ "Overdue", "10 days, since 2 December" ], [ "Not known", "No report for 40 days" ], [ "Not known", "No report for 40 days" ] ])
      expect(words("#overdue_link")).to eq("1 overdue") # counted again: no job has run since its day passed
    end

    it "says of a host not worked out yet that it is not known" do
      advisories
      Deadlines.set_policy!(days: { high: 1 }, actor: operator)
      get "/hosts/#{host.id}/vulnerabilities"
      expect([ due("openssl"), page.at_css("#overdue_link"), page.at_css("#fix_deadlines") ]).to eq([ [ "Not known", "Not worked out yet" ], nil, nil ])
      get "/hosts/#{host.id}/vulnerabilities", params: { deadline: "overdue" }
      expect([ words("#deadlines_working"), page.at_css("#no_match"), page.at_css("#fix_none"), page.at_css("#export_host_findings") ]).to eq([ "Working out the deadlines.0 of 1 host done.", nil, nil, nil ])
      filters = { "host_id" => host.id.to_s, "deadline" => "overdue" }
      expect([ Exports::HostFindings.new(filters).unknown?, Exports::HostFindings.new(filters.merge("deadline" => "unknown")).unknown? ]).to eq([ true, false ])
      Deadlines.turn_off!(actor: operator)
      expect(Exports::HostFindings.new(filters).unknown?).to be(true)
    end

    it "has overdue findings under Do next of a host that is not evaluated now, as the overview does" do
      advisories
      policy({ high: 1 })
      later(start + 2.days)
      HostVulnerabilityEvaluation.where(host_id: host.id).update_all(state: "not_evaluated", reason: "no_advisory_data")
      HostComplianceSummary.where(host_id: host.id).update_all(vuln_evaluated: false, exposure_tier: nil)
      get "/hosts/#{host.id}"
      expect([ words("#next_overdue .what"), words("#next_caveats") ]).to match([ "Fix 1 overdue finding", /\AIts vulnerabilities are not known/ ])
    end

    it "puts overdue findings after a known exploited flaw and before a reboot" do
      action = Data.define(:kind, :exploited)
      kinds = %i[data silent decide new_kernel update reboot overdue].map { |kind| action.new(kind:, exploited: false) } + [ action.new(kind: :decide, exploited: true) ]
      expect(NextActionOrder.sort(kinds, &:exploited).map(&:kind)).to eq(%i[decide overdue reboot new_kernel update decide silent data])
    end

    it "has the words of every reason, and of a fix in Ubuntu Pro alone" do
      page_of = HostFindingDeadlines.new(host)
      cell = ->(state, reason, **options) { Nokogiri::HTML.fragment(ApplicationController.helpers.deadline_cell(state && HostFindingDeadlines::Row.new(state:, reason:, due_at: nil), page_of, **options)).text }
      policy
      expect(Deadlines::State::UNKNOWN.without("start_not_known").to_h { |reason| [ reason, cell.("unknown", reason, reported_at: nil) ] })
        .to eq("not_worked_out" => "Not knownNot worked out yet", "host_not_evaluated" => "Not knownNot evaluated", "package_report_old" => "Not knownNo report yet", "advisory_data_stale" => "Not knownOld advisories", "known_exploited_data_stale" => "Not knownCISA’s list is out of date")
      expect([ cell.(nil, nil), cell.("none", "no_days"), cell.("none", "no_fix", pro: true) ]).to eq([ "Not knownNot worked out yet", "None", "None, fix only in Ubuntu Pro" ])
    end

    it "says of a row with several findings the most pressing" do
      answer = ->(state, reason = nil, due = nil) { Deadlines::State::Answer.new(state:, reason:, deadline: due && FindingDeadline.new(due_at: due)) }
      worst = ->(*answers) { HostFindingDeadlines.worst(answers)&.to_h&.values }
      a, b = start + 1.day, start + 2.days
      expect(worst.(answer.("due", nil, a), answer.("overdue", nil, start), answer.("unknown", "not_worked_out"))).to eq([ "overdue", nil, start ])
      expect(worst.(answer.("due", nil, a), answer.("unknown", "start_not_known", b))).to eq([ "unknown", "start_not_known", a ])
      expect(worst.(answer.("due", nil, a), answer.("unknown", "package_report_old", b))).to eq([ "unknown", "package_report_old", nil ])
      expect(worst.(answer.("due", nil, b), answer.("due", nil, a), answer.("none", "no_days"))).to eq([ "due", nil, a ])
      expect(worst.(nil)).to be_nil
    end

    it "exports what the filter keeps, and its package page lists the same" do
      advisories
      policy
      later(start + 31.days)
      export = Exports::HostFindings.new({ "host_id" => host.id.to_s, "deadline" => "overdue" })
      expect([ export.conditions, export.batch(nil).rows.size, export.gaps ]).to eq([ [ "Overdue" ], 1, {} ])
      FindingDeadline.open.where(due_at: Time.current..).update_all(start_exact: false) # curl's may be overdue
      expect(Exports::HostFindings.new({ "host_id" => host.id.to_s, "deadline" => "overdue" }).gaps["undecided"]).to eq("count" => 1)
      get "/hosts/#{host.id}/vulnerabilities/package", params: { package: "openssl", state: "open", deadline: "unknown" }
      expect(page.text).not_to include("DEBIAN-CVE-2026-92001")
    end
  end

  describe "a CVE" do
    it "has the deadline of each host, and how many are overdue" do
      other = debian_host(name: "Web 2", packages:, tags: %w[prod])
      advisories(other)
      get "/cves/CVE-2026-92001"
      expect([ page.css("#affected_hosts thead th").size, page.at_css(".c-due") ]).to eq([ 5, nil ])
      policy({ high: 60 }, { "prod" => { high: 30 } })
      later(start + 31.days, host, other)
      get "/cves/CVE-2026-92001"
      expect(page.css("#affected_hosts .c-due").map { |cell| cell.xpath(".//text()").map(&:text) }).to eq([ [ "In 29 days", "1 January 2027" ], [ "Overdue", "1 day, since 2 December" ] ])
      expect(words("#affected")).to end_with("Both have a fix waiting, 1 is overdue")
      cve = FleetCve.new("CVE-2026-92001")
      expect(CveDeadlines.new(cve, []).overdue).to eq(1)
      Host.where(id: other.id).update_all(enrollment_state: "revoked") # no host of the answer any more
      expect(CveDeadlines.new(cve, []).overdue).to eq(0)
      helper = ApplicationController.helpers
      policy_of = ->(overdue) { instance_double(CveDeadlines, on?: true, overdue:) }
      expect([ helper.cve_overdue_words(policy_of.(1), 1), helper.cve_overdue_words(policy_of.(2), 3), helper.cve_overdue_words(policy_of.(0), 3) ]).to eq([ ", overdue", ", 2 are overdue", nil ])
    end
  end
end
