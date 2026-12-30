require "rails_helper"

# The overview, the dashboard's front page (UX-OVERVIEW #541, FR-6.2; approved mockups docs/mockups/enterprise/overview.html and
# panel.html): the panel of lamps at every size, what to do next in its published order, what changed, the findings with their trend,
# the CIS checks, the agents and the data's age. Every number is the list's behind its link, and nothing not known reads as good news.
RSpec.describe "Overview", :signed_in, type: :request do
  let(:now) { Time.current }

  def words(selector) = page.at_css(selector)&.text&.squish
  def text(node) = node.text.squish

  # An active host heard from just now, whose VM has updates enabled unless updates is false; tier: with a finding that gives it that.
  def scored(name, tier: 0, seen: nil, updates: true)
    host = enrolled_host(name:).first
    record_heartbeat(host)
    types = [ "refresh_reports", ("apply_package_updates" if updates) ].compact
    host.update_columns(task_catalog_version: TaskCatalog.current.version, task_types_supported: TaskCatalog.current.types, task_types_enabled: types, task_capabilities_reported_at: now)
    package_set!(host)
    vulns_evaluated!(host)
    case tier
    when 4 then findings!(host, "high", rule: "F1", kev: true, source: "samba")
    when 3 then findings!(host, "high", rule: "N4")
    when 2 then findings!(host, "high", rule: "F1", source: "openssl")
    when 1 then findings!(host, "low", rule: "F1", source: "curl")
    end
    VulnerabilityFinding.where(host_id: host.id, last_ecosystem: nil).update_all(last_ecosystem: "Debian:13")
    HostLiveness.where(host_id: host.id).update_all(last_seen_at: seen) && Liveness.evaluate! if seen
    host
  end

  # Summaries for a fleet of any size, without its hosts' reports. tiers: { tier or nil => hosts }.
  def fleet_of(tiers)
    tiers.each { |tier, count| Array.new(count) { create(:host, :active).id }.each_slice(500) { |ids| HostComplianceSummary.where(host_id: ids).update_all(exposure_tier: tier, exposure_points: tier && (tier * 10), vuln_evaluated: !tier.nil?, status_rank: 0) } }
  end

  def current_data!
    AdvisoryImport.create!(origin: "file", source: "x", feed: "debian", full: true, state: "succeeded", ecosystems: [ "Debian:13" ], started_at: now, finished_at: now)
    AdvisoryImport.create!(origin: "file", source: "x", feed: "ubuntu", full: true, state: "succeeded", ecosystems: [ "Ubuntu:26.04:LTS" ], started_at: now, finished_at: now)
    TriageImport.create!(tracker: "debian", origin: "file", source: "x", state: "succeeded", releases: [ "trixie" ], started_at: now, finished_at: now)
    TriageImport.create!(tracker: "ubuntu", origin: "file", source: "x", state: "succeeded", releases: UbuntuTriage.pockets("resolute"), started_at: now, finished_at: now)
    signal!("kev", now - 1.hour)
    signal!("epss", now - 1.hour, score_date: now.utc.to_date)
  end

  def signal!(signal, at, **) = SignalImport.create!(signal:, origin: "file", source: "x", state: "succeeded", started_at: at, finished_at: at, **)

  def groups = page.css("#panel .tier-label").map { |link| [ text(link.at_css("b")), text(link.css("span").first) ] }
  def actions = page.css("#next ol.next > li").map { |li| [ text(li.at_css(".what")), text(li.at_css(".why")), text(li.at_css(".btn")) ] }

  # The number of hosts the list behind a link shows.
  def listed(link)
    get link["href"]
    fleet_total
  end

  describe "old links to the front page" do
    it "go on to the host list with their filters, through the sign-in too" do
      get "/?status=offline&tag=web&sort=exposure&page=2"
      expect(response).to redirect_to("/hosts?sort=exposure&status=offline&tag=web")
      expect(response).to have_http_status(:moved_permanently)
      FleetList::PARAMS.each do |name|
        get "/", params: { name => "x" }
        expect(response).to redirect_to("/hosts?#{name}=x"), name.to_s
      end
      get "/", params: { utm: "x" }
      expect(response).to have_http_status(:ok)

      delete "/sign_out"
      get "/?vulns=known_exploited"
      expect(response).to redirect_to("/sign_in")
      sign_in_with_google(email: operator.email)
      expect(response).to redirect_to("/?vulns=known_exploited")
      follow_redirect!
      expect(response).to redirect_to("/hosts?vulns=known_exploited")
    end
  end

  # A server whose first host was evaluated before, so that the set-up steps are over (UX-FIRSTRUN, first_run_spec.rb).
  def set_up! = VulnerabilityDailyTotals.build!.then { VulnerabilityDailyTotal.update_all(hosts: 1, hosts_evaluated: 1) }

  describe "with no host" do
    before { set_up! }

    it "says so with the way to the first one, claims nothing, and lists installers that wait" do
      get "/"
      expect(words("#no_active_hosts")).to include("No active hosts to show.")
      expect(page.at_css("#no_active_hosts a")["href"]).to eq("/agents/install")
      expect(page.css("#panel, #next, #findings, #checks, #agents")).to be_empty
      expect(page.css("#data dd").map { |dd| text(dd) }.uniq).to eq([ "Never imported" ])
      expect(words("#data_state")).to eq("No data imported")

      start_onboarding
      get "/"
      expect(words("#awaiting_approval")).to include("1 VM is waiting for approval.")
    end
  end

  describe "the panel" do
    it "groups the hosts by exposure and counts over those evaluated, each lamp with its name while they are few" do
      current_data!
      nas = scored("NAS", tier: 4)
      scored("Proxy", tier: 3)
      scored("Web", tier: 2)
      scored("DNS", tier: 1, seen: now - 2.days)
      scored("Git")
      enrolled_host(name: "Lab")
      get "/"
      expect(words("#panel_h")).to eq("1 of 5 evaluated hosts has a known exploited flaw")
      expect(words(".instrument-head p")).to eq("6 hosts")
      expect(groups).to eq([ [ "1", "Known exploited" ], [ "1", "Exposed, no fix" ], [ "1", "Fixes waiting" ], [ "1", "Low" ], [ "1", "Minimal" ], [ "1", "Not evaluated" ] ])
      lamps = page.css("#panel .lamps a").map { |a| [ text(a), a["class"].presence, a.ancestors("li.tier-col").first["id"] ] }
      expect(lamps).to eq([ [ "NAS", nil, "panel_4" ], [ "Proxy", nil, "panel_3" ], [ "Web", nil, "panel_2" ], [ "DNS, silent for 2 days", "silent", "panel_1" ], [ "Git", nil, "panel_0" ],
                            [ "Lab, not heard from yet", "silent", "panel_none" ] ])
      expect(page.at_css("#panel_4 .lamps a")["href"]).to eq("/hosts/#{nas.id}")
      expect(page.css("#panel [aria-hidden=true]")).to be_empty
    end

    it "links each group to the hosts it counts" do
      { 4 => "NAS", 3 => "Proxy", 2 => "Web", 1 => "DNS", 0 => "Git" }.each { |tier, name| scored(name, tier:) }
      findings!(scored("Untriaged"), "high") # evaluated, not triaged yet: no tier
      enrolled_host(name: "Lab")
      get "/"
      expect(words("#panel_h")).to include("5 evaluated hosts")
      page.css("#panel .tier-label").to_h { |link| [ link, text(link.at_css("b")).to_i ] }.each { |link, count| expect(listed(link)).to eq(count), link["href"] }
      expect(fleet_names).to eq(%w[Lab Untriaged]) # the last list
    end

    it "says when the hosts with no tier are evaluated and wait for their triage" do
      findings!(scored("Untriaged"), "critical", kev: true)
      get "/"
      expect(words("#panel_h")).to eq("None of 1 host is triaged yet")
      expect(groups.last).to eq([ "1", "Not triaged yet" ])
      expect(words(".instrument-key")).to include("Not triaged yet")
      enrolled_host(name: "Lab")
      get "/"
      expect(groups.last).to eq([ "2", "Not evaluated or triaged" ])
    end

    it "says beside its sentence that a re-check against CISA's list failed" do
      current_data!
      scored("Web")
      # beside the sentence, not only in the key below
      EvaluationRun.create!(kind: "triage", scope: { "reason" => "kev" }, state: "failed", finished_at: now)
      get "/"
      expect(words(".instrument-head p")).to eq("CISA’s list: re-check failed, may read lower until it is retried")
    end

    it "gives every host a lamp up to 200, as a shortcut for a pointer only, with its name and its silence on it" do
      fleet_of(4 => 1, 1 => 23, nil => 1)
      scored("Old", tier: 1, seen: now - 27.hours)
      get "/"
      expect(page.css("#panel .lamps li").size).to eq(26)
      expect(page.css("#panel.named")).to be_empty
      expect(page.css("#panel ul.lamps").map { |ul| ul["aria-hidden"] }.uniq).to eq([ "true" ])
      expect(page.css("#panel .lamps a").map { |a| a["tabindex"] }.uniq).to eq([ "-1" ])
      silent = page.at_css("#panel_1 .lamps li:last-child a")
      expect([ silent["class"], silent["data-host"] ]).to eq([ "silent", "Old, silent for 27 hours" ])
      expect(page.css("#panel .tier-label").map { |link| text(link) }).to eq([ "1 Known exploited", "0 Exposed, no fix", "0 Fixes waiting", "24 Low 1 silent", "0 Minimal", "1 Not evaluated" ])
    end

    it "lights a lamp for many hosts above 200, rounded up so one is never lost, and says how many are silent" do
      stub_const("FleetOverview::NAMED_MAX", 2)
      stub_const("FleetOverview::LAMPS_MAX", 10)
      stub_const("FleetOverview::LAMPS_ABOUT", 4)
      fleet_of(4 => 1, 2 => 11, 1 => 5, nil => 2)
      scored("Old", tier: 1, seen: now - 2.days)
      get "/" # 20 hosts, a lamp for every 5
      expect(page.css("#panel .tier-col").to_h { |li| [ li["id"], li.css(".lamps i").size ] }).to eq("panel_4" => 1, "panel_3" => 0, "panel_2" => 3, "panel_1" => 2, "panel_0" => 0, "panel_none" => 1)
      expect(page.css("#panel .tier-label").map { |a| text(a.css("span").last) }).to eq([ "None silent", "None silent", "None silent", "1 silent", "None silent", "None silent" ])
      expect(words(".instrument-key")).to include("5 hosts, rounded up: one host is enough to light a lamp")
      expect(page.css("#panel .lamps a")).to be_empty
    end

    it "draws about a hundred lamps whatever the size" do
      { 201 => 5, 1_000 => 10, 1_001 => 20, 10_000 => 100, 123_456 => 2_000 }.each do |hosts, scale|
        overview = FleetOverview.new
        allow(overview).to receive(:hosts).and_return(hosts)
        expect(overview.scale).to eq(scale)
      end
    end

    it "never reads as good news what is not known" do
      set_up!
      host = enrolled_host.first
      record_heartbeat(host)
      get "/"
      expect(words("#panel_h")).to eq("None of 1 host is evaluated yet")
      expect(words("#findings")).to include("Not evaluated")
      expect(words("#checks")).to include("Not evaluated")
      expect(page.css("#findings table, #checks dl")).to be_empty

      scored("Web")
      get "/"
      expect(words("#panel_h")).to eq("1 evaluated host not checked against CISA’s list of exploited flaws") # KEV was never imported
      current_data!
      get "/"
      expect(words("#panel_h")).to eq("None of 1 evaluated host has a known exploited flaw to act on")
      expect(response.body).not_to match(/\b(secure|protected|safe)\b/i)
    end
  end

  it "says when the last day changed nothing" do
    set_up!
    create(:host, :active)
    later = FleetActivity.new(now: 3.days.from_now)
    allow(FleetActivity).to receive(:new).and_return(later)
    get "/"
    expect(words("#activity_none")).to eq("Nothing new in the last day.")
  end

  describe "stale data" do
    it "is said on the panel, in the actions, in the data list and in the navigation" do
      current_data!
      scored("Web")
      get "/"
      expect(words("#data_state")).to eq("Data current")
      expect(page.css("#next_data, #panel .lamp.stale, #data .lamp.stale")).to be_empty
      expect(page.css("#data dt").map { |dt| text(dt) }).to eq([ "Debian and Ubuntu advisories", "Known exploited (CISA KEV)", "Exploit scores (FIRST EPSS)" ])
      expect(text(page.css("#data dd").last)).to eq("Today")

      SignalImport.where(signal: "epss").update_all(score_date: now.utc.to_date - 9, finished_at: now - 9.days)
      get "/"
      expect(words("#panel .lamp.stale")).to eq("Exploit scores are 9 days old, so exposure may read low")
      expect(actions.last).to eq([ "Refresh the exploit scores", "The newest are from #{(now.utc.to_date - 9).strftime('%-d %B')}.", "Open data sources" ])
      expect(words("#data .lamp.stale")).to eq("9 days ago")
      expect(words("#data_state")).to eq("1 source out of date")
      expect(page.at_css("#data_state")["href"]).to eq("/data-sources")
      get "/audit" # every page, from this process's copy
      expect(words("#data_state")).to eq("1 source out of date")
    end

    it "is left out of the navigation when it cannot be read, and never shown as current" do
      DataFreshness.forget
      allow(DataFreshness).to receive(:read).and_raise(ActiveRecord::StatementInvalid, "gone")
      get "/audit"
      expect(response).to have_http_status(:ok)
      expect(page.at_css("#data_state")).to be_nil
    end
  end

  describe "Do next" do
    before { current_data! }

    it "puts a known exploited flaw with a fix first, then reboots, the update that clears the most, silent hosts" do
      kev = scored("NAS", tier: 4)
      VulnerabilityFinding.find_by(host_id: kev.id).advisory.update!(aliases: %w[CVE-2026-1001])
      KevEntry.create!(cve_id: "CVE-2026-1001", date_added: now.utc.to_date - 20)
      others = Array.new(2) { |i| scored("Web #{i}", tier: 2) }
      findings!(others.first, "low", "low", rule: "K1", source: "linux")
      scored("DNS", tier: 1, seen: now - 9.days)
      VulnerabilityQuickWins.build!
      get "/"
      expect(actions).to eq([
        [ "Update all packages on 1 host", "Known exploited Has the fix for CVE-2026-1001 in samba.", "Update 1 host" ],
        [ "Reboot 1 host to finish its updates", "Clears 2 findings. No update needed.", "Show 1 host" ],
        [ "Update all packages on 2 hosts", "Has fixes for 2 findings in openssl, more than any other package.", "Update 2 hosts" ],
        [ "Check 1 host silent for over a day", "It is likely terminated.", "Show 1 host" ]
      ])
      links = page.css("#next .btn")
      expect(Rack::Utils.parse_nested_query(URI(links[0]["href"]).query)).to eq("type" => "apply_package_updates", "target" => { "host_ids" => [ kev.id.to_s ] })
      expect(Rack::Utils.parse_nested_query(URI(links[2]["href"]).query).dig("target", "host_ids")).to match_array(others.map { |host| host.id.to_s })
      expect([ links[1], links[3] ].map { |link| listed(link) }).to eq([ 1, 1 ])
      get "/"
      expect(page.css("#ranking li").map { |li| text(li) }).to eq([ "Known exploited, with a fix first", "Reboot to finish an update", "The update that clears the most findings", "Hosts silent for over a day", "Data out of date" ])
    end

    it "says so on the panel when CISA's newest list is why hosts are in the first group, and not when one was there before" do
      hosts = Array.new(2) { |i| scored("NAS #{i}", tier: 4) }
      hosts.each { |host| VulnerabilityFinding.find_by(host_id: host.id).advisory.update!(aliases: %w[CVE-2026-1001]) }
      entry = KevEntry.create!(cve_id: "CVE-2026-1001", date_added: now.utc.to_date)
      at = signal!("kev", now - 5.minutes, counts: { "added" => 1 }).finished_at.utc
      get "/"
      expect(words(".instrument-head p")).to eq("Both since CISA’s list of #{at.strftime('%H:%M')} UTC #{at.to_date == now.utc.to_date ? 'today' : 'yesterday'}")
      entry.update!(date_added: now.utc.to_date - 20)
      get "/"
      expect(words(".instrument-head p")).to eq("2 hosts")
    end

    it "lists the hosts instead when there are more than one update takes, and names the packages of a flaw on many" do
      allow(TaskSettings).to receive(:max_hosts_per_batch).and_return(2)
      kev = Array.new(3) { |i| scored("NAS #{i}", tier: 4) }
      kev.each { |host| VulnerabilityFinding.find_by(host_id: host.id).advisory.update!(aliases: %w[CVE-2026-1001]) }
      KevEntry.create!(cve_id: "CVE-2026-1001", date_added: now.utc.to_date - 20)
      3.times { |i| findings!(scored("Web #{i}", tier: 2), "low", "low", rule: "F1", source: "openssl") }
      VulnerabilityFinding.where(last_ecosystem: nil).update_all(last_ecosystem: "Debian:13")
      VulnerabilityQuickWins.build!
      get "/"
      expect(actions).to eq([
        [ "Update the 3 hosts with an old samba", "Known exploited Has the fix for a known exploited flaw. Up to 2 hosts at a time.", "Show 3 hosts" ],
        [ "Update the 3 hosts with an old openssl", "Has fixes for 9 findings, more than any other package. Up to 2 hosts at a time.", "Show 3 hosts" ]
      ])
      page.css("#next .btn").to_a.each { |link| expect(listed(link)).to eq(3) }
      expect(fleet_chips).to eq([ "Fix waiting in openssl" ])
      expect(page.at_css("form.filters input[name=fix]")["value"]).to eq("openssl") # another filter keeps it
    end

    it "marks a reboot or a new kernel that fixes a known exploited flaw, before other work" do
      a, b = scored("A"), scored("B", tier: 2)
      findings!(a, "high", rule: "K2", kev: true, source: "linux")
      findings!(b, "high", rule: "K1", source: "linux")
      VulnerabilityQuickWins.build!
      get "/"
      expect(actions.map(&:first)).to eq([ "Install the new kernel on 1 host", "Reboot 1 host to finish its updates", "Update all packages on 1 host" ])
      expect(actions.first.second).to eq("Known exploited Has the fix for 1 finding. Done on the host: no task installs new packages.")
      expect(listed(page.at_css("#next .btn"))).to eq(1)
    end

    it "names the new kernel when it clears more than any package" do
      findings!(scored("Web", tier: 2), "low", "low", rule: "K2", source: "linux")
      VulnerabilityQuickWins.build!
      get "/"
      expect(actions).to eq([ [ "Install the new kernel on 1 host", "Has fixes for 2 findings, more than any other update. Done on the host: no task installs new packages.", "Show 1 host" ] ])
    end

    def resolve!(findings) = findings.update_all(state: "resolved", resolution: "fixed", resolved_at: now, bucket: nil, bucket_rule: nil, kev: nil)
    def passes!(host) = cis_results!(host, { compliance_rules(1).values.flatten.first => "pass" })

    # Above one update's limit of 2: this many hosts with a known exploited flaw, in this rule.
    def exploited!(count, rule: "F1", source: "samba")
      allow(TaskSettings).to receive(:max_hosts_per_batch).and_return(2)
      KevEntry.create!(cve_id: "CVE-2026-1001", date_added: now.utc.to_date - 20)
      Array.new(count) do |i|
        scored("NAS #{i}").tap do |host|
          findings!(host, "high", rule:, kev: true, source:).each { |finding| finding.advisory.update!(aliases: %w[CVE-2026-1001]) }
          VulnerabilityFinding.where(last_ecosystem: nil).update_all(last_ecosystem: "Debian:13")
        end
      end
    end

    it "leaves out an update that hosts have taken since the quick wins were built, and says when nothing is left" do
      host = scored("Web", tier: 2)
      passes!(host)
      VulnerabilityQuickWins.build!
      resolve!(VulnerabilityFinding.where(host_id: host.id))
      get "/"
      expect(words("#next_none")).to eq("Nothing to do now on 1 evaluated host.")
    end

    describe "with no update to name" do
      it "never says there is nothing to do while something is open or not known, and links to each" do
        host = scored("Web")
        passes!(host)
        findings!(host, "high", "medium", rule: "N5")
        get "/"
        expect(words("#next_none")).to eq("No update to suggest. Still open: 2 findings that need attention.")
        expect(listed(page.at_css("#next_none a"))).to eq(1)

        VulnerabilityFinding.update_all(bucket: VulnerabilityTriage::BUCKETS["low_risk"], bucket_rule: VulnerabilityTriage::RULE_IDS["L5"])
        HostComplianceSummary.update_all(cis_failed: 1, cis_high: 1, cis_not_readable: 3)
        enrolled_host(name: "Lab")
        start_onboarding
        get "/"
        expect(words("#next_none")).to eq("No update to suggest. Still open: 1 host not evaluated or triaged.")
      end

      it "says what the other sections leave open when no finding or host needs work" do
        passes!(scored("Web"))
        HostComplianceSummary.update_all(cis_failed: 1, cis_high: 1, cis_not_readable: 3)
        start_onboarding
        get "/"
        expect(words("#next_none")).to eq("No update to suggest. Still open: 1 VM waiting for approval, 1 failing CIS check and 3 CIS checks not readable.")
      end

      it "says that updates are not ranked when a fix came after a build that ranked none, but not of what a reboot clears" do
        host = scored("Web")
        findings!(host, "low", rule: "K1", source: "linux")
        VulnerabilityQuickWins.build!
        get "/"
        expect(actions.map(&:first)).to eq([ "Reboot 1 host to finish its updates" ])
        expect(page.at_css("#next_unranked")).to be_nil
        findings!(host, "high", rule: "F1", source: "openssl")
        get "/"
        expect(actions.map(&:first)).to eq([ "Reboot 1 host to finish its updates" ])
        expect(words("#next_unranked")).to eq("Updates are not ranked yet.")
      end

      it "says that low risk and ignorable findings are open when nothing else is" do
        host = scored("Web")
        passes!(host)
        findings!(host, "low", rule: "L5")
        findings!(host, "low", rule: "I5")
        get "/"
        expect(words("#next_none")).to eq("No update to suggest. Still open: 2 findings of low risk or ignorable.")
      end

      it "says that updates are not ranked while the quick wins are not built, also below other actions" do
        host = scored("Web", tier: 2)
        passes!(host)
        get "/"
        expect(words("#next_none")).to eq("Updates are not ranked yet. Still open: 1 finding with a fix.")
        scored("Old", seen: now - 2.days)
        get "/"
        expect(actions.map(&:first)).to eq([ "Check 1 host silent for over a day" ])
        expect(words("#next_unranked")).to eq("Updates are not ranked yet.")
        VulnerabilityQuickWins.build!
        get "/"
        expect(actions.map(&:first)).to include("Update all packages on 1 host")
        expect(page.at_css("#next_unranked")).to be_nil
      end

      it "names a known exploited flaw that has no fix, with its hosts, and one under a control as still open" do
        host = scored("NAS")
        findings!(host, "high", rule: "N1", kev: true)
        get "/"
        expect(words("#panel_h")).to eq("1 of 1 evaluated host has a known exploited flaw")
        expect(actions).to eq([ [ "1 host has a known exploited flaw", "Known exploited No fix yet: decide, or put a control in place.", "Show 1 host" ] ])
        expect(listed(page.at_css("#next .btn"))).to eq(1)
        VulnerabilityFinding.update_all(bucket: VulnerabilityTriage::BUCKETS["low_risk"], bucket_rule: VulnerabilityTriage::RULE_IDS["O1"])
        get "/"
        expect(words("#next_none")).to start_with("No update to suggest. Still open: 1 host with a known exploited flaw")
      end
    end

    it "looks further down the quick wins when hosts have taken the first, and does not call a smaller one the largest" do
      host = scored("Web")
      sources = %w[bind9 curl dpkg expat file glibc]
      sources.each_with_index { |source, i| findings!(host, *([ "low" ] * (9 - i)), rule: "F1", source:) }
      VulnerabilityFinding.update_all(last_ecosystem: "Debian:13")
      VulnerabilityQuickWins.build!
      resolve!(VulnerabilityFinding.where(last_source: sources.first(3)))
      get "/"
      expect(actions).to eq([ [ "Update all packages on 1 host", "Has fixes for 6 findings in expat, more than any other package.", "Update 1 host" ] ])
      few = findings!(host, "low", rule: "F1", source: "bind9") # one of the first three again, with fewer than those not looked at
      few.each { |finding| finding.update_columns(last_ecosystem: "Debian:13") }
      get "/"
      expect(actions.first.second).to eq("Has fixes for 6 findings in expat, more than any other package.")
    end

    describe "hosts that cannot take the update task" do
      it "are left out of the update, and counted beside it" do
        ready = scored("Ready", tier: 2)
        scored("Off", tier: 2, updates: false)
        scored("Silent", tier: 2, seen: now - 23.days)
        VulnerabilityQuickWins.build!
        get "/"
        title, why, button = actions.first
        expect([ title, button ]).to eq([ "Update all packages on 1 host", "Update 1 host" ])
        expect(why).to eq("Has the fix for 1 finding in openssl. 1 more is silent. 1 more cannot take updates from here.")
        ids = Rack::Utils.parse_nested_query(URI(page.at_css("#next .btn")["href"]).query).dig("target", "host_ids").map(&:to_i)
        expect(ids).to eq([ ready.id ])
        preview = TaskBatches.preview({ "type" => "apply_package_updates", "parameters" => {}, "target" => { "host_ids" => ids } })
        expect([ preview.targeted_ids, preview.excluded ]).to eq([ ids, [] ])
      end

      it "are listed when none can, with how to enable updates on the VM on the page" do
        2.times { |i| scored("Web #{i}", tier: 2, updates: false) }
        VulnerabilityQuickWins.build!
        get "/"
        expect(actions).to eq([ [ "Update the 2 hosts with an old openssl", "Has fixes for 2 findings, more than any other package. None can take updates from here.", "Show 2 hosts" ] ])
        expect(page.css("a[href*=apply_package_updates]")).to be_empty
        expect(words("#next details.how-to summary")).to eq("How to enable updates")
        expect(words("#next details.how-to")).to include('enabled = ["refresh_reports", "apply_package_updates"]')
        expect(listed(page.at_css("#next .btn"))).to eq(2)
      end

      it "are listed for a known exploited flaw too, only those that an update fixes" do
        scored("NAS", tier: 4, updates: false)
        findings!(scored("Proxy"), "high", rule: "N1", kev: true)
        get "/"
        expect(actions.first.values_at(0, 2)).to eq([ "Update all packages on 1 host", "Show 1 host" ])
        expect(actions.first.second).to eq("Known exploited Has the fix for a known exploited flaw in samba. It cannot take updates from here. 1 more has no fix yet.")
        expect(listed(page.at_css("#next .btn"))).to eq(1)
        expect(fleet_chips).to include("Update for a known exploited flaw")
        get "/hosts", params: { fix: "known_exploited", q: "nowhere" }
        expect(fleet_chips).to include("Update for a known exploited flaw")
        Host.find_by(name: "NAS").update_columns(task_types_enabled: %w[apply_package_updates])
        get "/"
        expect(actions.first.last).to eq("Update 1 host")
      end

      it "are told how to enable updates once, below all actions" do
        scored("NAS", tier: 4, updates: false)
        scored("Web", tier: 2, updates: false)
        VulnerabilityQuickWins.build!
        get "/"
        expect(actions.map(&:last)).to eq([ "Show 1 host", "Show 1 host" ])
        expect(page.css("#next details.how-to").size).to eq(1)
        expect(page.css("#next li details.how-to")).to be_empty
      end

      it "do not hide the few that can among more hosts than one update takes" do
        allow(TaskSettings).to receive(:max_hosts_per_batch).and_return(2)
        3.times { |i| scored("Web #{i}", tier: 2, updates: i.zero?) }
        VulnerabilityQuickWins.build!
        get "/"
        expect(actions.first).to eq([ "Update all packages on 1 host", "Has the fix for 1 finding in openssl. 2 more cannot take updates from here.", "Update 1 host" ])
        Host.update_all(task_types_enabled: [])
        get "/"
        expect(actions.first).to eq([ "Update the 3 hosts with an old openssl", "Has fixes for 3 findings, more than any other package. None can take updates from here.", "Show 3 hosts" ])
      end
    end

    describe "with more known exploited hosts than one update takes" do
      it "says so first while the update that fixes it is not ranked, and names it once it is" do
        3.times { |i| scored("Web #{i}", tier: 2) }
        VulnerabilityQuickWins.build! # before CISA's list
        exploited!(3)
        get "/"
        expect(actions.first).to eq([ "3 hosts have a known exploited flaw", "Known exploited The update that fixes it is not ranked yet.", "Show 3 hosts" ])
        expect(listed(page.at_css("#next .btn"))).to eq(3)
        VulnerabilityQuickWins.build!
        get "/"
        expect(actions.first.first).to eq("Update the 3 hosts with an old samba")
        EvaluationRun.create!(kind: "triage", scope: { "reason" => "kev" }, state: "finished", shown_changed: true, finished_at: 1.minute.from_now)
        get "/" # listed again since: samba may not be the package most of them wait for
        expect(actions.first.first(2)).to eq([ "3 hosts have a known exploited flaw", "Known exploited The update that fixes it is not ranked yet." ])
      end

      it "says that another has no fix beside the update for the one that has" do
        hosts = exploited!(3)
        findings!(hosts.first, "high", rule: "N1", kev: true).first.advisory.update!(aliases: %w[CVE-2026-1001])
        VulnerabilityQuickWins.build!
        get "/"
        expect(actions.first.second).to end_with("Up to 2 hosts at a time. Another known exploited flaw has no fix yet.")
      end

      it "says so first when it has no fix" do
        exploited!(3, rule: "N1")
        get "/"
        expect(actions.first.first(2)).to eq([ "3 hosts have a known exploited flaw", "Known exploited No fix yet: decide, or put a control in place." ])
      end

      it "keeps the mark and the place of a reboot or a new kernel that fixes it" do
        %w[K1 K2].zip([ "Reboot 3 hosts to finish their updates", "Install the new kernel on 3 hosts" ]).each do |rule, title|
          VulnerabilityFinding.delete_all
          KevEntry.delete_all
          Host.where("name LIKE 'NAS%'").update_all(enrollment_state: "retired", name: Arel.sql("'Old ' || id"))
          exploited!(3, rule:, source: "linux")
          3.times { |i| findings!(Host.find_by(name: "NAS #{i}"), "low", "low", rule: "F1", source: "openssl") }
          VulnerabilityFinding.where(last_ecosystem: nil).update_all(last_ecosystem: "Debian:13")
          VulnerabilityQuickWins.build!
          get "/"
          expect(actions.first.first).to eq(title)
          expect(actions.first.second).to start_with("Known exploited")
        end
      end
    end
  end

  describe "Since yesterday" do
    before { current_data! }

    it "says what the last day changed, and by what" do
      travel_to(Time.utc(2027, 1, 14, 15)) do
        sign_in_with_google(email: "operator@example.com") # the session made before has ended by then
        host = scored("Database 04", tier: 1)
        VulnerabilityWorkEvent.create!(host:, kind: "upgrade", subject: "openssl", findings_cleared: 7, occurred_at: 2.hours.ago)
        VulnerabilityWorkEvent.create!(host:, kind: "reboot", subject: "6.12", findings_cleared: 2, occurred_at: 16.hours.ago)
        VulnerabilityWorkEvent.create!(host:, kind: "upgrade", subject: "old", findings_cleared: 90, occurred_at: 25.hours.ago)
        advisory = VulnerabilityFinding.find_by(host_id: host.id).advisory
        advisory.update_columns(aliases: %w[CVE-2027-1001], created_at: 3.hours.ago)
        VulnerabilityFinding.where(host_id: host.id).update_all(first_seen_at: 3.hours.ago)
        KevEntry.create!(cve_id: "CVE-2027-1001", date_added: Date.current)
        signal!("kev", 4.hours.ago, counts: { "added" => 1 })
        rule = compliance_rules(1).values.flatten.first
        CisRuleVersion.where(cis_rule_id: rule.id).update_all(created_at: 3.days.ago)
        cis_results!(host, { rule => "pass" })
        CisResultChange.create!(host_id: host.id, cis_rule_id: rule.id, cis_rule_version_id: rule.current_version_id, from_result: "fail", to_result: "pass", occurred_at: 1.hour.ago)
        get "/"
        expect(page.css("#activity li").map { |li| [ text(li.at_css("time")), text(li.at_css("span")) ] }).to eq([
          [ "14:00 UTC", "Database 04 fixed 1 failed check." ],
          [ "13:00 UTC", "Updates on 1 host cleared 7 findings." ],
          [ "12:00 UTC", "New advisories opened 1 finding on 1 host." ],
          [ "11:00 UTC", "CISA listed CVE-2027-1001 as exploited. 1 host affected." ],
          [ "Yesterday", "Reboots on 1 host cleared 2 findings." ]
        ])
      end
    end

    it "names the hosts that joined while they are few, and says which have not reported yet" do
      scored("Web")
      enrolled_host(name: "Lab 1")
      get "/"
      expect(words("#activity li span")).to eq("2 hosts joined: Lab 1 and Web. 1 waiting for a first report.").or eq("2 hosts joined: Web and Lab 1. 1 waiting for a first report.")
      enrolled_host(name: "Lab 2")
      get "/"
      expect(words("#activity li span")).to eq("3 hosts joined. 2 waiting for a first report.")
      expect(page.css("#activity time").map { |time| time["datetime"] }).to all(match(/\A\d{4}-\d\d-\d\dT/))
    end

    it "does not credit a host for a changed rule, or call a check fixed that fails again" do
      host = scored("Web")
      edited, flapping = compliance_rules(1).values.flatten.first(2)
      CisRuleVersion.where(cis_rule_id: flapping.id).update_all(created_at: 3.days.ago)
      cis_results!(host, { edited => "pass", flapping => "fail" })
      [ [ edited, "fail", "pass" ], [ flapping, "fail", "pass" ] ].each do |rule, from, to|
        CisResultChange.create!(host_id: host.id, cis_rule_id: rule.id, cis_rule_version_id: rule.current_version_id, from_result: from, to_result: to, occurred_at: 1.hour.ago)
      end
      get "/"
      expect(page.css("#activity li > span").map { |span| text(span) }).to eq([ "1 host joined: Web." ])
    end

    it "says a limit was reached rather than a wrong number" do
      stub_const("FleetActivity::ADVISORIES", FleetActivity::ADVISORIES.sub("LIMIT 10001", "LIMIT 2"))
      stub_const("FleetActivity::FINDINGS_MAX", 1)
      findings!(scored("Web"), "low", "low", "low", rule: "L5")
      VulnerabilityFinding.update_all(first_seen_at: 1.hour.ago)
      get "/"
      expect(words("#activity")).to include("New advisories opened more than 1 finding.")
    end
  end

  it "asks about a CVE from the page's head, and leads from each CVE it names to its page" do
    findings!(scored("Web"), "high", rule: "N1", kev: true).first.advisory.update!(aliases: %w[CVE-2026-1001])
    KevEntry.create!(cve_id: "CVE-2026-1001", date_added: now.utc.to_date - 20)
    get "/"
    form = page.at_css(".page-head form[role=search]")
    expect([ form["action"], form["method"] ]).to eq(%w[/cves post])
    post "/cves", params: { form.at_css("input[type=search]")["name"] => "cve-2026-1001" }
    follow_redirect! # to the list of answers, which sends one id on
    expect(response).to redirect_to("/cves/CVE-2026-1001")
    get "/"
    expect(page.css("main a").map { |a| a["href"] }.grep(%r{\A/cves/}).uniq - [ "/cves/CVE-2026-1001" ]).to eq([])
  end

  it "links the counts of its checks to the hosts they count, not to a page that sends them on" do
    host = scored("Web")
    cis_results!(host, compliance_rules(1)["high"].first => "fail")
    create(:host, :active)
    get "/"
    links = page.css("#checks dt a").map { |a| a["href"] }
    expect(links).to include("/compliance/hosts?cis=high", "/compliance/hosts?status=not_evaluated")
    links.each do |path|
      get path
      expect(response).to have_http_status(:ok), path
    end
  end

  it "leaves a CVE that is only ignorable here out of what CISA listed, as the panel does" do
    current_data!
    findings!(scored("Web"), "high", rule: "I5", kev: true).first.advisory.update!(aliases: %w[CVE-2026-1001])
    KevEntry.create!(cve_id: "CVE-2026-1001", date_added: now.utc.to_date)
    signal!("kev", now - 5.minutes, counts: { "added" => 1 })
    get "/"
    expect(words("#panel_h")).to eq("None of 1 evaluated host has a known exploited flaw to act on")
    expect(words("#activity")).not_to include("CISA listed")
  end

  it "says only that a first import came, not what its many advisories opened" do
    stub_const("FleetActivity::ADVISORIES", FleetActivity::ADVISORIES.sub("LIMIT 2001", "LIMIT 2").sub("<= 2000", "<= 1"))
    stub_const("FleetActivity::ADVISORIES_MAX", 1)
    findings!(scored("Web"), "low", "low", rule: "L5")
    get "/"
    expect(words("#activity")).to include("More than 1 new advisories imported.")
    expect(words("#activity")).not_to include("opened")
  end

  describe "the findings, the checks and the agents" do
    before { current_data! }

    def day!(ago, fix:, marks: [])
      VulnerabilityDailyTotal.insert_all!([ { day: now.utc.to_date - ago, taken_at: now, hosts: 1, hosts_evaluated: 1, hosts_scored: 1, fix:, fix_hosts: 1, attention: 0, attention_hosts: 0, low_risk: 0, low_risk_hosts: 0,
                                              ignorable: 0, ignorable_hosts: 0, attention_accepted: 0, low_risk_controlled: 0, critical: 0, high: 0, medium: 0, low: 0, unknown: 0, hosts_by_tier: [ 0 ] * 5, work_items: 0, marks: } ])
    end

    it "shows each bucket now, against 30 days ago, with the days new data moved them, and breaks the line where a day is missing" do
      findings!(scored("Web", tier: 2), "low", rule: "F1")
      [ 30, 29, 28, 26, 25 ].each { |ago| day!(ago, fix: ago, marks: ago == 28 ? %w[advisories] : (ago == 26 ? %w[kev advisories] : [])) }
      day!(31, fix: 999)
      get "/"
      expect(words("#findings_h")).to eq("2 open findings")
      row = page.css("#findings tbody tr").first
      expect(row.css("th, td").map { |cell| text(cell) }).to eq([ "Fix available", "", "2", "down 28" ])
      expect(row.at_css("svg")["aria-label"]).to eq("Fix available, last 30 days: from 30 to 2")
      expect(row.css("polyline").size).to eq(3) # two breaks: day 27, and since day 25
      expect(row.css("line.event").size).to eq(2)
      a, b = [ 28, 26 ].map { |ago| (now.utc.to_date - ago) }
      expect(words(".event-key")).to start_with("Advisory imports on #{a.day}").and include("changes to CISA’s list on #{b.strftime('%-d %B')}").and end_with("changed these counts")
      expect(page.css("#findings tbody th a").map { |link| link["href"] }).to eq(%w[fix attention low_risk ignorable].map { |bucket| "/hosts?vulns=#{bucket}" })
    end

    it "marks only the largest changes when most days have one, and says how many had" do
      scored("Web", tier: 2)
      10.downto(1) { |ago| day!(ago, fix: { 7 => 500, 4 => 900, 2 => 100 }.fetch(ago, ago), marks: %w[advisories]) }
      get "/"
      expect(page.css("#findings tbody tr").first.css("line.event").size).to eq(3)
      expect(words(".event-key")).to start_with("New data or a re-check changed these counts on 10 of 10 days, most on ")
      expect(page.at_css("#findings svg.spark")["aria-label"]).to include("since #{(now.utc.to_date - 10).strftime('%-d %B')}")
    end

    it "gives the pass rate first and the one with exceptions beside it, and counts what could not be read or was not evaluated" do
      host = scored("Web")
      enrolled_host(name: "Lab")
      rules = compliance_rules(1).values.flatten
      cis_results!(host, rules.zip(%w[pass fail fail not_readable]).to_h)
      get "/"
      expect(words(".figure-line")).to eq("25% of checks pass.")
      HostComplianceSummary.where(host_id: host.id).update_all(cis_excepted_high: 1)
      get "/"
      expect(words(".figure-line")).to eq("25% of checks pass. 50% with exceptions.")
      expect(page.css("#checks dt").map { |dt| text(dt) }).to eq([ "Critical checks failing", "High checks failing", "Medium checks failing", "Low checks failing", "Checks not readable", "Hosts not evaluated" ])
      expect(page.css("#checks dd").map { |dd| text(dd) }).to eq(%w[0 1 1 0 1 1])
      HostComplianceSummary.where(host_id: host.id).update_all(cis_passed: 9_999, cis_failed: 1, cis_not_readable: 0)
      get "/"
      expect(words(".figure")).to eq("99.9%") # never rounded up to all of them
    end

    it "counts the agents by status, each linked to its hosts" do
      scored("Web")
      scored("Old", seen: now - 2.days)
      enrolled_host(name: "Lab")
      get "/"
      expect(page.css("#agents dl > div").map { |div| [ text(div.at_css("dt")), text(div.at_css("dd")) ] }).to eq([ [ "Online", "1" ], [ "Stale", "0" ], [ "Offline", "1" ], [ "Awaiting first contact", "1" ] ])
      page.css("#agents dl > div").to_h { |div| [ div.at_css("a"), text(div.at_css("dd")).to_i ] }.each { |link, count| expect(listed(link)).to eq(count) }
    end
  end

  it "runs a fixed number of statements whatever the fleet's size, and is under 2 seconds at 50 hosts" do
    current_data!
    build = lambda do |count, from|
      count.times do |i|
        host = scored("Host #{from + i}", tier: (from + i) % 5, seen: (from + i) % 7 == 3 ? now - 2.days : nil)
        VulnerabilityWorkEvent.create!(host:, kind: "upgrade", subject: "openssl", findings_cleared: 1, occurred_at: 1.hour.ago)
      end
      VulnerabilityQuickWins.build!
    end
    build.(10, 0)
    get "/" # warm up
    few = count_queries { get "/" }
    build.(40, 10)
    expect(count_queries { get "/" }).to eq(few)
    expect(few).to be <= 24
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    get "/"
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    expect(elapsed).to be < 2.0
    expect(page.css("#panel .lamps li").size).to eq(50)
  end

  it "adds no statement to another page for the data's age" do
    get "/audit" # warm up
    with = count_queries { get "/audit" }
    allow(DataFreshness).to receive(:cached).and_return(nil)
    expect(count_queries { get "/audit" }).to eq(with)
  end

  it "refreshes itself as the fleet pages do" do
    get "/"
    expect(page.at_css('meta[name="turbo-refresh-method"]')["content"]).to eq("morph")
    expect(page_streams(page)).to eq([ FleetBroadcast::STREAM ])
    expect(page.at_css("turbo-cable-stream-source")["data-turbo-permanent"]).to eq("true")
  end

  it "escapes what a host is called" do
    scored("<script>alert(1)</script>")
    get "/"
    expect(response.body).not_to include("<script>alert(1)")
    expect(words("#panel .lamps")).to eq("<script>alert(1)</script>")
  end
end
