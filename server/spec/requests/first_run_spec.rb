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
        second_factor: [ "Not started", "Needed before you can run tasks.", "Set up", false ]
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
      expect(steps[:checks].first(2)).to eq([ "Done", "143 for Debian 13." ])
    end

    it "are not done while every one is turned off" do
      starter_checks!
      CisRule.update_all(enabled: false)
      expect(steps[:checks].first(3)).to eq([ "Not started", "Every check is turned off.", "See the checks" ])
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
      expect(page.css("#setup")).to be_empty
    end

    it "say why a host that reported is not evaluated, or that it is silent, with the way there" do
      host = enrolled_host(name: "vm-01").first
      host.update_columns(first_seen_at: 2.hours.ago)
      expect(steps[:report]).to eq([ "Now", "vm-01 joined, but has not reported its packages.", "See the host", true ])
      package_set!(host)
      vulns_evaluated!(host, state: "not_evaluated", reason: "unmapped_distribution")
      expect(steps[:report]).to eq([ "Now", "vm-01 has reported, but cannot be evaluated.", "See why", true ])
      expect(page.at_css("#setup_report a")["href"]).to eq("/hosts/#{host.id}/vulnerabilities")
    end

    it "wait for the advisory data when the host was faster" do
      AdvisoryImport.delete_all
      host = enrolled_host(name: "vm-01").first
      package_set!(host)
      vulns_evaluated!(host, state: "not_evaluated", reason: "no_advisory_data")
      expect(steps[:report].first(2)).to eq([ "Under way", "vm-01 is evaluated once the advisory data is in." ])
      expect(steps[:advisories].first).to eq("Now")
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
      expect(steps.size).to eq(5)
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

  describe "on a server that has been set up" do
    it "asks the database nothing and is never shown, whatever is missing" do
      evaluated_host
      expect(FirstRun).not_to receive(:over?)
      get "/"
      expect(page.at_css("h1").text).to eq("Overview")
      expect(page.css("#setup")).to be_empty
    end

    it "does not come back when no host is evaluated any more, or every host is retired" do
      host = evaluated_host
      HostVulnerabilityEvaluation.find_by!(host:).update!(state: "not_evaluated", reason: "no_package_report", kept_from_at: 1.day.ago, kept_from_ecosystem: "Debian:13")
      get "/"
      expect(words("#panel_h")).to eq("None of 1 host is evaluated yet")
      expect(page.css("#setup")).to be_empty

      host.retire!(actor: operator)
      get "/"
      expect(page.css("#no_active_hosts").size).to eq(1)
    end

    it "stays away by the days that were counted, when nothing else tells of an evaluated host" do
      host = evaluated_host
      VulnerabilityDailyTotals.build!
      HostVulnerabilityEvaluation.where(host:).update_all(state: "not_evaluated", reason: "no_package_report")
      HostComplianceSummary.update_all(vuln_evaluated: false)
      get "/"
      expect(page.css("#setup")).to be_empty
      VulnerabilityDailyTotal.delete_all
      expect(steps.size).to eq(5)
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
