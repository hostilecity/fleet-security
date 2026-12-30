require "rails_helper"

# The set-up steps on a new server (UX-FIRSTRUN #545, FR-6.3; approved mockup docs/mockups/enterprise/first-run.html): every step's state is
# what the server has, the steps end with the first host evaluated, and nothing on a server without hosts reads as good news.
RSpec.describe "Set-up steps", :signed_in, type: :request do
  let(:now) { Time.current }
  let(:both) { "Debian 13 and Ubuntu 26.04 LTS" }

  def words(selector) = page.at_css(selector)&.text&.squish

  # { step => [its state, its words, its button, whether that is the filled one] }
  def steps
    get "/"
    page.css("#setup li").to_h do |li|
      button = li.at_css("a.btn, button")
      [ li["id"].delete_prefix("setup_").to_sym, [ li.at_css(".state").text.squish, li.at_css("p").text.squish, button&.text, button && button["class"].split.exclude?("quiet") ] ]
    end
  end

  def imported!(feed = nil)
    { "debian" => "Debian:13", "ubuntu" => "Ubuntu:26.04:LTS" }.slice(*(feed || %w[debian ubuntu])).each do |key, ecosystem|
      AdvisoryImport.create!(origin: "feed", source: "x", feed: key, full: true, state: "succeeded", ecosystems: [ ecosystem ], started_at: now, finished_at: now)
    end
  end

  def starter_checks! = CisRules::Import.call(CisRules.starter_set[:body], actor: Audit::SYSTEM)

  def evaluated_host(name = "vm-01")
    enrolled_host(name:).first.tap do |host|
      package_set!(host)
      vulns_evaluated!(host)
    end
  end

  describe "on an empty server" do
    it "takes the overview's place, with the panel unlit and the first thing to do" do
      get "/"
      expect(response).to have_http_status(:ok)
      expect(page.at_css("h1").text).to eq("Set up Fleet Security")
      expect(words("#panel_h")).to eq("No hosts yet")
      expect(page.css("#next, #findings, #checks, #agents, #no_active_hosts")).to be_empty
      expect(steps).to eq(
        advisories: [ "Now", "Known vulnerabilities in #{both}.", "Import now", true ],
        checks: [ "Not started", "CIS-aligned, for #{both}.", "Add the checks", false ],
        agent: [ "Not started", "This server has no agent to install yet. Import one first.", "Import an agent", false ],
        report: [ "Not started", "Approve it with the code the installer prints. Its lamp lights here a few minutes later.", nil, nil ],
        second_factor: [ "Not started", "Needed before you can run tasks.", "Set up", false ],
        backup: [ "Not started", "No backup is known yet.", "See how", false ]
      )
      expect(page.css("#setup [aria-current=step]").map { |li| li["id"] }).to eq([ "setup_advisories" ])
    end

    # The zeros are the drawing's: a screen reader is not told that no host has a known exploited flaw, and no link leads to a list of none.
    it "does not read the panel's zeros out or link them" do
      get "/"
      expect(page.css("#panel .tiers").map { |list| list["aria-hidden"] }).to eq([ "true" ])
      expect(page.css("#panel a")).to be_empty
      expect(page.at_css("#panel").text).not_to match(/evaluated host|has a known/)
    end

    it "keeps the old links to the host list going" do
      get "/?status=offline"
      expect(response).to redirect_to("/hosts?status=offline")
    end
  end

  describe "the advisory data" do
    it "is imported from its row: each feed never imported, once, audited as Data sources' refresh is" do
      expect { post "/set-up/advisories" }.to have_enqueued_job(AdvisoryFeedRefreshJob).exactly(2).times
      expect(response).to redirect_to("/")
      expect(AuditEntry.where(action: "advisory.refresh_requested").map { |entry| [ entry.actor_id, entry.changeset["feed"] ] }).to contain_exactly([ operator.id, "debian" ], [ operator.id, "ubuntu" ])
      expect(steps[:advisories]).to eq([ "Under way", "Importing #{both}. This takes a few minutes.", nil, nil ])
      expect(steps[:checks].values_at(0, 3)).to eq([ "Now", true ]) # nothing to do but the next

      expect { post "/set-up/advisories" }.not_to have_enqueued_job(AdvisoryFeedRefreshJob)
      expect(flash[:notice]).to eq("An import was started moments ago.")
    end

    it "is not done by a press: it is done when the data is there, for every distribution whose feed is on" do
      post "/set-up/advisories"
      imported!(%w[debian])
      expect(steps[:advisories]).to eq([ "Under way", "Importing Ubuntu 26.04 LTS. This takes a few minutes.", nil, nil ])
      imported!(%w[ubuntu])
      expect(steps[:advisories]).to eq([ "Done", "#{both}, less than 5 seconds ago.", nil, nil ])
    end

    it "imports only what is missing" do
      imported!(%w[debian])
      expect { post "/set-up/advisories" }.to have_enqueued_job(AdvisoryFeedRefreshJob).once.with(hash_including(feed: "ubuntu"))
    end

    it "says that the last import failed, of which distribution, and never that it runs for hours" do
      post "/set-up/advisories"
      Advisories::Import.record_failure(origin: "feed", source: "x", reason: "unreachable", full: true, operator:, feed: "ubuntu")
      expect(steps[:advisories]).to eq([ "Now", "The last import for Ubuntu 26.04 LTS did not finish.", "Open data sources", true ])
      AdvisoryImport.delete_all
      AdvisoryRefreshAttempt.update_all(started_at: 2.hours.ago)
      expect(steps[:advisories].values_at(0, 2)).to eq([ "Now", "Import now" ])
    end

    it "asks for a file where every feed is off, and waits for no feed that is off once there is data" do
      allow(Advisories.config).to receive_messages(feed_url: nil, ubuntu_feed_url: nil)
      expect(steps[:advisories]).to eq([ "Now", "This server downloads none, so upload a file.", "Open data sources", true ])
      expect { post "/set-up/advisories" }.not_to have_enqueued_job(AdvisoryFeedRefreshJob)
      imported!(%w[debian])
      expect(steps[:advisories]).to eq([ "Done", "Debian 13, less than 5 seconds ago.", nil, nil ])
    end

    it "is shown on open pages as soon as the import ends, on a new server only" do
      allow(FleetBroadcast).to receive(:refresh)
      job = AdvisoryFeedRefreshJob.new
      job.give_up(Advisories::Feed::Unavailable.new("unreachable"))
      expect(FleetBroadcast).to have_received(:refresh).once
      evaluated_host
      job.give_up(Advisories::Feed::Unavailable.new("unreachable"))
      expect(FleetBroadcast).to have_received(:refresh).once
    end
  end

  describe "the starter checks" do
    it "are previewed from one press, applied from the preview, and lead back to the steps" do
      post "/rules/import/starter"
      expect(CisRule.count).to eq(0) # nothing is written before the preview is applied
      follow_redirect!
      expect(words("h1")).to eq("Preview: debian-13.yml and ubuntu-26.04.yml")
      expect(page.css("#import_added tbody tr").size).to eq(288)

      post page.at_css("form[action$='/apply']")["action"]
      expect(response).to redirect_to("/")
      expect(CisRule.enabled.count).to eq(288)
      expect(AuditEntry.where(action: Audit::Actions::RULE_CREATED).distinct.pluck(:actor_id)).to eq([ operator.id ])
      expect(steps[:checks]).to eq([ "Done", "143 for Debian 13, 145 for Ubuntu 26.04 LTS.", "See the checks", false ])
    end

    it "are every rule of the starter files, unchanged" do
      parsed = CisRules::RuleFile.parse(CisRules.starter_set[:body])
      expect(parsed.problems).to eq([])
      files = CisRules::STARTER_FILES.values.map { |file| CisRules::RuleFile.parse(Rails.root.join(file).read) }
      expect(parsed.rules).to eq(files.flat_map(&:rules))
      expect(parsed.platforms).to eq(files.flat_map(&:platforms))
    end

    it "are offered on Rules while there is none, which leads back there once the server is set up" do
      evaluated_host
      get "/rules"
      expect(page.at_css("form[action='/rules/import/starter'] button").text).to eq("Add the starter checks")
      post "/rules/import/starter"
      follow_redirect!
      post page.at_css("form[action$='/apply']")["action"]
      expect(response).to redirect_to("/rules")
      get "/rules"
      expect(page.css("form[action='/rules/import/starter']")).to be_empty
    end

    it "lead back only when they were what was added" do
      file = Rack::Test::UploadedFile.new(StringIO.new(Rails.root.join("config/rules/debian-13.yml").read), "application/yaml", original_filename: "debian-13.yml")
      post "/rules/import", params: { file: }
      follow_redirect!
      post page.at_css("form[action$='/apply']")["action"]
      expect(response).to redirect_to("/rules")
      # A host of the other distribution would be checked against nothing: the step adds the rest.
      expect(steps[:checks].first(3)).to eq([ "Not started", "143 for Debian 13, none on for Ubuntu 26.04 LTS.", "Add the checks" ])
      starter_checks!
      expect(steps[:checks].first(2)).to eq([ "Done", "143 for Debian 13, 145 for Ubuntu 26.04 LTS." ])
    end

    it "are not done while every one is turned off" do
      starter_checks!
      CisRule.update_all(enabled: false)
      expect(steps[:checks].first(3)).to eq([ "Not started", "Every check is turned off.", "See the checks" ])
      CisRule.where("key LIKE 'ubuntu-%'").update_all(enabled: true)
      expect(steps[:checks].first(3)).to eq([ "Not started", "145 for Ubuntu 26.04 LTS, none on for Debian 13.", "See the checks" ]) # adding them again turns none on
    end

    it "say what became of a preview that was cancelled or is gone, and lead back" do
      post "/rules/import/starter"
      token = RuleImportPreview.last.token
      delete "/rules/import/#{token}"
      expect(response).to redirect_to("/")
      expect(flash[:notice]).to eq("Cancelled. No check was added.")
      post "/rules/import/starter"
      RuleImportPreview.update_all(expires_at: 1.minute.ago)
      get "/rules/import/#{RuleImportPreview.last.token}"
      expect(response).to redirect_to("/")
      expect(flash[:alert]).to eq("That preview is no longer there. Start again if the checks are missing.")
    end

    it "and the import are shown on a colleague's open page at once, on a new server only" do
      allow(FleetBroadcast).to receive(:refresh)
      post "/set-up/advisories"
      expect(FleetBroadcast).to have_received(:refresh).once
      add = lambda do
        post "/rules/import/starter"
        post "/rules/import/#{RuleImportPreview.last.token}/apply"
      end
      add.call
      expect(FleetBroadcast).to have_received(:refresh).twice
      add.call # changes nothing
      evaluated_host
      CisRuleVersion.where(id: CisRule.last.current_version_id).update_all(content_hash: "0" * 64) # so this one is changed again
      add.call
      expect(FleetBroadcast).to have_received(:refresh).twice
    end
  end

  describe "the first agent and its report" do
    before { imported! && starter_checks! }

    it "go from the release to the installer that waits, the host that joined, and the overview once it is evaluated" do
      expect(steps[:agent]).to eq([ "Now", "This server has no agent to install yet. Import one first.", "Import an agent", true ])
      allow(AgentRelease).to receive(:current).and_return(AgentRelease.new)
      expect(steps[:agent]).to eq([ "Now", "On a Debian 13 or Ubuntu 26.04 LTS machine. The page gives you each command to copy.", "Install an agent", true ])

      start_onboarding
      expect(steps[:agent].first(2)).to eq([ "Done", "Its installer is waiting for you." ])
      expect(steps[:report].values_at(0, 2, 3)).to eq([ "Now", "Approve it", true ])

      host = enrolled_host(name: "vm-01").first
      OnboardingRequest.delete_all
      expect(steps[:agent]).to eq([ "Done", "vm-01 has joined.", nil, nil ])
      expect(steps[:report]).to eq([ "Under way", "The lamp of vm-01 lights here in a few minutes.", nil, nil ])
      expect(words("#panel_h")).to eq("None of 1 host is evaluated yet") # the panel is the real one from the first host on
      expect(steps[:second_factor].values_at(0, 3)).to eq([ "Now", true ])

      package_set!(host)
      vulns_evaluated!(host)
      get "/"
      expect(page.at_css("h1").text).to eq("Overview")
      expect(page.css("#setup li").map { |li| li["id"] }).to eq(%w[setup_second_factor setup_backup])
    end

    # What the first report waits for is under way for an hour at most.
    def report_later(after = 2.hours) = travel_to(after.from_now) { sign_in_with_google(email: operator.email) && steps[:report] }

    it "stay done while an approved installer collects its credential" do
      onboarding = start_onboarding
      Onboarding::Approve.call(request: OnboardingRequest.last, operator:, attributes: { "name" => "vm-01", "hostname" => "vm-01.example.lan" })
      expect(steps[:agent]).to eq([ "Done", "Approved. It joins within seconds.", nil, nil ])
      expect(steps[:report]).to eq([ "Under way", "Its lamp lights here in a few minutes.", nil, nil ])
      collect_onboarding(onboarding.device_code)
      expect(steps[:agent].first(2)).to eq([ "Done", "vm-01 has joined." ])
      # The agent never makes contact: no heartbeat, so no first_seen_at.
      expect(report_later).to eq([ "Now", "vm-01 joined, but was never heard from. Check that its agent runs and reaches this server.", "See the host", true ])
    end

    it "say that a host was heard from and sent no packages" do
      record_heartbeat(enrolled_host(name: "vm-01").first)
      expect(steps[:report].first).to eq("Under way")
      expect(report_later).to eq([ "Now", "vm-01 joined, but has not reported its packages.", "See the host", true ])
    end

    it "say that a report was never checked" do
      host = enrolled_host(name: "vm-01").first
      record_heartbeat(host)
      package_set!(host, at: now)
      expect(steps[:report].first).to eq("Under way")
      expect(report_later).to eq([ "Now", "vm-01 has reported, but was not checked. This server’s jobs may have stopped.", "See failed jobs", true ])
    end

    it "say that this server gets no data for the host's distribution" do
      allow(Advisories.config).to receive_messages(feed_url: nil)
      AdvisoryImport.where(feed: "debian").delete_all
      host = enrolled_host(name: "vm-01").first
      package_set!(host, at: now)
      vulns_evaluated!(host, state: "not_evaluated", reason: "no_advisory_data")
      expect(steps[:advisories].first).to eq("Done")
      expect(steps[:report]).to eq([ "Now", "This server has no advisory data for the distribution of vm-01.", "Open data sources", true ])
    end

    it "say why a host that reported is not evaluated, with the way there" do
      host = enrolled_host(name: "vm-01").first
      package_set!(host)
      vulns_evaluated!(host, state: "not_evaluated", reason: "unmapped_distribution")
      expect(steps[:report]).to eq([ "Now", "vm-01 has reported, but cannot be evaluated.", "See why", true ])
      expect(page.at_css("#setup_report a")["href"]).to eq("/hosts/#{host.id}/vulnerabilities")
    end

    it "wait for the advisory data when the host was faster, and for the check once it is in" do
      AdvisoryImport.delete_all
      host = enrolled_host(name: "vm-01").first
      package_set!(host)
      vulns_evaluated!(host, state: "not_evaluated", reason: "no_advisory_data")
      expect(steps[:report].first(2)).to eq([ "Not started", "vm-01 is evaluated once the advisory data is in." ])
      expect(steps[:advisories].first).to eq("Now")
      post "/set-up/advisories"
      expect(steps[:report].first).to eq("Under way")
      imported!
      expect(steps[:report].first).to eq("Under way")
      expect(report_later.second).to start_with("vm-01 has reported, but was not checked.")
    end

    it "still say that a second installer waits, and speak of the newest host" do
      enrolled_host(name: "vm-01")
      start_onboarding
      get "/"
      expect(words("#awaiting_approval")).to include("1 VM is waiting for approval.")
      expect(page.at_css("#awaiting_approval a")["href"]).to eq("/onboard")
      enrolled_host(name: "vm-02")
      expect(steps[:report].second).to eq("The lamp of vm-02 lights here in a few minutes.")
      expect(steps[:agent].second).to eq("2 hosts have joined.")
    end

    it "count an installer that gave up as none" do
      start_onboarding
      OnboardingRequest.update_all(expires_at: 1.minute.ago)
      expect(steps[:agent].first).to eq("Now")
    end

    it "show a host's name as text" do
      enrolled_host(name: "<b>x</b>")
      get "/"
      expect(page.css("#setup b, #panel .lamps b")).to be_empty
      expect(words("#setup_agent p")).to eq("<b>x</b> has joined.")
    end
  end

  describe "for each operator" do
    let(:second) { "second@example.com" }

    before { OperatorAllowlistEntry.allow!(second, actor: Audit::SYSTEM) }

    it "asks for their own second factor, and shows a colleague who joins later what is left" do
      imported!
      enrol_second_factor(operator)
      expect(steps[:second_factor]).to eq([ "Done", "On.", nil, nil ])
      delete "/sign_out"
      sign_in_with_google(email: second, uid: "second")
      expect(steps.transform_values(&:first)).to include(advisories: "Done", second_factor: "Not started")
    end

    it "is put away for the one who dismissed it, for good, and leaves the ordinary empty page" do
      post "/set-up/dismiss"
      expect(response).to redirect_to("/")
      follow_redirect!
      expect(page.at_css("h1").text).to eq("Overview")
      expect(page.at_css("#no_active_hosts a")["href"]).to eq("/agents/install")
      expect(AuditEntry.where("action LIKE '%dismiss%'")).to be_empty

      delete "/sign_out"
      sign_in_with_google(email: second, uid: "second")
      expect(steps.size).to eq(6)
    end

    it "needs a signed-in operator for each of its buttons" do
      delete "/sign_out"
      [ "/set-up/advisories", "/set-up/dismiss", "/rules/import/starter" ].each do |path|
        post path
        expect(response).to redirect_to("/sign_in"), path
      end
      expect([ AdvisoryRefreshAttempt.count, RuleImportPreview.count ]).to eq([ 0, 0 ])
    end
  end

  # Approved mockup first-run-left.html.
  describe "what is left once a host is evaluated" do
    def backed_up!(at: now) = FileUtils.touch(Rails.configuration.x.backup.status_file, mtime: at.to_time)

    it "is a section of the overview, and each thing goes when it is there" do
      evaluated_host
      expect(steps).to eq(second_factor: [ "Now", "Needed before you can run tasks.", "Set up", true ], backup: [ "Not started", "No backup is known yet.", "See how", false ])
      expect(words("#setup h2")).to eq("Finish setting up")
      expect(page.css("#panel ~ #setup ~ .columns #next").size).to eq(1) # between the panel and the rest, which is all there
      expect(page.at_css("#setup_backup a")["href"]).to end_with("/docs/operations/backup-and-restore.md")

      enrol_second_factor(operator)
      expect(steps).to eq(backup: [ "Now", "No backup is known yet.", "See how", true ])
      backed_up!(at: 1.year.ago) # that backups stopped is another matter
      get "/"
      expect(page.css("#setup")).to be_empty
    end

    it "is each operator's: a colleague who joins sees their own second factor, and a dismissal is for one" do
      evaluated_host
      backed_up!
      post "/set-up/dismiss"
      get "/"
      expect(page.css("#setup")).to be_empty
      allow_operator("second@example.com")
      delete "/sign_out"
      sign_in_with_google(email: "second@example.com", uid: "second")
      expect(steps.keys).to eq([ :second_factor ])
    end

    it "stays when no host is evaluated any more, in place of every step, and is gone with the last host" do
      host = evaluated_host
      HostVulnerabilityEvaluation.find_by!(host:).update!(state: "not_evaluated", reason: "no_package_report", kept_from_at: 1.day.ago, kept_from_ecosystem: "Debian:13")
      expect(steps.keys).to eq(%i[second_factor backup])
      expect(words("#panel_h")).to eq("None of 1 host is evaluated yet")

      host.retire!(actor: operator)
      get "/"
      expect(page.css("#no_active_hosts").size).to eq(1)
      expect(page.css("#setup")).to be_empty
    end

    it "knows by the days that were counted, when nothing else tells of an evaluated host" do
      host = evaluated_host
      VulnerabilityDailyTotals.build!
      HostVulnerabilityEvaluation.where(host:).update_all(state: "not_evaluated", reason: "no_package_report")
      HostComplianceSummary.update_all(vuln_evaluated: false)
      expect(steps.size).to eq(2)
      VulnerabilityDailyTotal.delete_all
      expect(steps.size).to eq(6)
    end
  end

  describe "on a server from before the steps" do
    require Rails.root.join("db/migrate/20261229545002_mark_servers_from_before_set_up_steps.rb")

    def migrate! = ActiveRecord::Migration.suppress_messages { MarkServersFromBeforeSetUpSteps.new.up } && SettingsCache.clear

    it "shows none of them, whatever is missing and whoever joins, and asks nothing more" do
      migrate! # there is an operator
      expect(Setting.get("set_up.existing_server")).to be(true)
      get "/"
      expect(page.at_css("h1").text).to eq("Overview")
      expect(page.css("#setup")).to be_empty
      evaluated_host
      expect(FirstRun).not_to receive(:over?)
      allow_operator("second@example.com")
      delete "/sign_out"
      sign_in_with_google(email: "second@example.com", uid: "second")
      get "/"
      expect(page.css("#setup")).to be_empty
    end

    it "is not a database that is empty when the steps come, as a new server's is" do
      ActiveRecord::Base.connection.execute("CREATE TEMP TABLE operators (id bigint); CREATE TEMP TABLE audit_entries (id bigint)") # in place of the real ones
      migrate!
      expect(Setting.where(key: "set_up.existing_server")).to be_empty
      ActiveRecord::Base.connection.execute("INSERT INTO audit_entries VALUES (1)")
      2.times { migrate! }
      expect(Setting.where(key: "set_up.existing_server").count).to eq(1)
    ensure
      ActiveRecord::Base.connection.execute("DROP TABLE IF EXISTS pg_temp.operators, pg_temp.audit_entries")
    end
  end

  describe "the other pages without a host" do
    it "say that there is none, with the way to the first, and count nothing" do
      ExposedCves.build!
      %w[/cves /risk/decisions /risk /compliance /compliance/hosts].each do |path|
        get path
        expect(page.at_css("#no_active_hosts a")&.[]("href")).to eq("/agents/install"), path
      end
      get "/cves"
      expect(page.css("#none_exposed")).to be_empty # "No open finding named a CVE" would read as good news
      get "/risk/decisions"
      expect(page.css("#decisions_total, #due_kinds")).to be_empty
      get "/hosts"
      expect(page.at_css(".empty a.btn")["href"]).to eq("/agents/install")
    end

    it "are as they were with one" do
      evaluated_host
      ExposedCves.build!
      get "/cves"
      expect(page.css("#none_exposed").size).to eq(1)
      get "/risk/decisions"
      expect(page.css("#decisions_total, #due_kinds").size).to eq(2)
      expect(page.css("#no_active_hosts")).to be_empty
    end
  end
end
