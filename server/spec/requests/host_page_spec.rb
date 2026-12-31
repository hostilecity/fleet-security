require "rails_helper"

# A host's page that leads with its state and next step (UX-HOST #543, FR-6.2; approved mockups docs/mockups/enterprise/host.html,
# host-silent.html and host-vulns.html): one header on every tab, Do next in the overview's order, and nothing said that is not known: no
# update offered that the host cannot take, no finding said to clear, and "Nothing to do" only when nothing is open or unknown.
RSpec.describe "Host page", :signed_in, type: :request do
  let(:now) { Time.current }

  def text(node) = node&.text&.squish

  # An active host heard from just now, evaluated, with its reports on time; its VM has updates enabled unless updates is false.
  def ready(name: "Media server", updates: true)
    host = enrolled_host(name:).first
    record_heartbeat(host)
    record_inventory(host)
    types = [ "refresh_reports", ("apply_package_updates" if updates) ].compact
    host.update_columns(task_catalog_version: TaskCatalog.current.version, task_types_supported: TaskCatalog.current.types, task_types_enabled: types, task_capabilities_reported_at: now,
                        agent_recovery_coverage: "set_up")
    package_set!(host, at: now)
    vulns_evaluated!(host)
    host
  end

  def silent_for(host, duration)
    HostLiveness.where(host_id: host.id).update_all(last_seen_at: duration.ago)
    Liveness.evaluate!
    host
  end

  def current_data!
    AdvisoryImport.create!(origin: "file", source: "x", feed: "debian", full: true, state: "succeeded", ecosystems: [ "Debian:13" ], started_at: now, finished_at: now)
    TriageImport.create!(tracker: "debian", origin: "file", source: "x", state: "succeeded", releases: [ "trixie" ], started_at: now, finished_at: now)
    SignalImport.create!(signal: "kev", origin: "file", source: "x", state: "succeeded", started_at: now, finished_at: now)
    SignalImport.create!(signal: "epss", origin: "file", source: "x", state: "succeeded", started_at: now, finished_at: now, score_date: now.utc.to_date)
    DataFreshness.forget
  end

  # [title, why, button or steps] of each action.
  def actions = page.css("#next ol.next > li").map { |li| [ text(li.at_css(".what")), text(li.at_css(".why")), text(li.at_css(".btn")) ] }
  def visit(host, tab = nil) = get([ "/hosts/#{host.id}", tab ].compact.join("/"))

  describe "Do next" do
    before { current_data! }

    it "lists what fixes a known exploited flaw first, then the reboot, the update or the kernel, and the decisions" do
      host = ready
      findings!(host, "medium", rule: "K1", source: "linux")
      findings!(host, "low", "low", rule: "F1", source: "curl")
      findings!(host, "high", rule: "N4", source: "ffmpeg")
      visit host
      expect(actions).to eq([
        [ "Reboot", "A newer kernel is installed, not running. It has the fix for 1 finding.", "Show steps" ],
        [ "Update all packages", "One of them has fixes for 2 findings.", "Update packages" ],
        [ "Decide on 1 advisory", "It has no fix yet.", "Review" ]
      ])
      expect(page.at_css("#steps_reboot").text).to include("systemctl reboot", "No task reboots a host.")

      findings!(host, "high", rule: "F1", kev: true, source: "samba")
      findings!(host, "high", rule: "K2", source: "linux")
      visit host
      expect(actions.map(&:first)).to eq([ "Update all packages", "Reboot", "Install the new kernel, then reboot", "Decide on 1 advisory" ])
      expect(actions.first[1]).to eq("Known exploited 2 of them have fixes for 3 findings, 1 known exploited flaw among them.")
      expect(page.at_css("#update_packages")["href"]).to eq("/tasks/new/confirm?target%5Bhost_ids%5D%5B%5D=#{host.id}&type=apply_package_updates")
      expect(page.at_css("#steps_new_kernel").text).to include("apt full-upgrade", "installs no new packages")
      expect(text(page.at_css("#next"))).not_to match(/clear/i) # an update can be held back
    end

    it "puts a known exploited flaw with no fix before what is not known exploited" do
      host = ready
      findings!(host, "low", rule: "F1", source: "curl")
      findings!(host, "high", rule: "N1", kev: true, source: "ffmpeg")
      visit host
      expect(actions.first).to eq([ "Decide on 1 advisory", "Known exploited 1 known exploited flaw among them. It has no fix yet.", "Review" ])
    end

    it "offers the update only to a host that can take it now, and says why otherwise, on both tabs" do
      off = ready(name: "Updates off", updates: false)
      findings!(off, "high", rule: "F1", source: "openssl")
      visit off
      expect(actions).to eq([ [ "Update all packages", "One of them has the fix for 1 finding. Updates are not enabled on this VM.", nil ] ])
      expect(page.at_css("#enable_updates").text).to include("apply_package_updates", "/etc/fleet-agent/config.toml")
      visit off, "vulnerabilities"
      expect(page.css("a[href*='type=apply_package_updates']")).to be_empty
      expect(text(page.at_css("#apply_updates_blocked"))).to eq("Updates are not enabled on this VM.")

      host = ready(name: "Updates on")
      findings!(host, "high", rule: "F1", source: "openssl")
      visit host, "vulnerabilities"
      expect(page.css("a[href*='type=apply_package_updates']").map { |a| text(a) }.uniq).to eq([ "Update all packages" ])
      expect(page.at_css("details #update_packages")).to be_nil # closing the section does not hide it
      reasons = {
        "Its credential is in use on another machine, so it gets no tasks." => { machine_id_mismatch_at: now },
        "Its agent does not run updates." => { task_capabilities_reported_at: nil },
        "Its agent is in recovery mode and runs no tasks." => { agent_recovery_since: now, agent_recovery_reason: "a loop failed" }
      }
      reasons.each do |words, columns|
        before = host.attributes.slice(*columns.keys.map(&:to_s))
        host.update_columns(columns)
        visit host
        expect(actions.last).to eq([ "Update all packages", "One of them has the fix for 1 finding. #{words}", nil ])
        host.update_columns(before)
      end
      create_task_batch(host, type: "apply_package_updates")
      visit host
      expect(actions.first).to eq([ "Update all packages", "One of them has the fix for 1 finding. An update is already waiting or running.", nil ])
    end

    it "says that packages of one kernel are not fixed by the update, and offers none when they are all there is" do
      host = ready
      HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: "Ubuntu:26.04:LTS")
      finding = findings!(host, "high", rule: "F1", source: "linux").first
      finding.update!(package: "linux-tools-7.0.0-22", last_ecosystem: "Ubuntu:26.04:LTS")
      table = VulnerabilityTriage::Applicability.for("Ubuntu:26.04:LTS")
      expect(table.versioned_abi(finding.package, "linux")).to be_present
      visit host
      expect(actions.map(&:first)).to eq([ "Install the new kernel, then reboot" ])
      findings!(host, "low", rule: "F1", source: "curl")
      visit host
      expect(actions).to eq([ [ "Update all packages", "One of them has the fix for 1 finding.", "Update packages" ] ])
    end

    it "leads with whether a silent host still runs, dates what it shows, and offers it no update" do
      host = ready
      findings!(host, "high", rule: "F1", source: "openssl")
      HostPackageSet.where(host:).update_all(received_at: 2.days.ago)
      silent_for(host, 2.days)
      visit host
      expect(actions).to eq([ [ "Check this host, silent for over a day", "Start it or check its network. What is shown is what was last known.", nil ],
                              [ "Update all packages", "One of them has the fix for 1 finding. It is silent, so an update would wait for it.", nil ] ])
      day = 2.days.ago.utc.then { |at| at.strftime(at.year == now.utc.year ? "%-d %B" : "%-d %B %Y") }
      expect(page.css("#host_summary .label").map { |label| text(label) }).to start_with("Exposure on #{day}", "Work on #{day}")
      expect(text(page.at_css("#status_host_#{host.id} .lamp"))).to match(/\AOffline, 2 days\z/)
      expect(text(page.at_css("#activity"))).to include("Last heartbeat at")
    end

    it "says Nothing to do only when nothing is open or unknown, and else what is, each with its link" do
      host = ready
      visit host
      open = -> { page.css("#next_none a").map { |a| text(a) } }
      expect(text(page.at_css("#next_none"))).to start_with("No update, reboot or decision to suggest. Still open: CIS checks not evaluated")

      allow_any_instance_of(HostSummary).to receive(:cis).and_return(CisCompliance::Summary.new(passed: 5, failed: 0, not_applicable: 0, not_readable: 0, not_evaluated: 0)) # rubocop:disable RSpec/AnyInstance
      allow_any_instance_of(HostSummary).to receive_messages(baseline: nil, report_types: []) # rubocop:disable RSpec/AnyInstance
      visit host
      expect(text(page.at_css("#next_none"))).to eq("Nothing to do now.")

      # Almost every host has some of these, and they need nothing (review of #633).
      findings!(host, "low", rule: "L2")
      visit host
      expect(text(page.at_css("#next_none"))).to eq("Nothing to do now. 1 low-risk finding stays open.")
      findings!(host, "low", "low", rule: "I2")
      visit host
      expect(text(page.at_css("#next_none"))).to eq("Nothing to do now. 3 low-risk or ignorable findings stay open.")
      findings!(host, "low", rule: "O1", kev: true)
      visit host
      expect(open.call).to eq([ "a known exploited flaw under a control" ])
      VulnerabilityFinding.where(host:).delete_all
      findings!(host, "low")
      visit host
      expect(open.call).to eq([ "1 finding not triaged yet" ])
      VulnerabilityFinding.where(host:).delete_all

      SignalImport.where(signal: "kev").update_all(finished_at: 30.days.ago, started_at: 30.days.ago)
      visit host
      expect(text(page.at_css("#next"))).not_to include("Nothing to do")
      expect(text(page.at_css("#next_caveats"))).to start_with("Its findings: not re-checked against KEV since")
      SignalImport.where(signal: "kev").update_all(finished_at: now)

      # Old advisory data, packages that could not be compared, and a re-check that waits each withhold it too.
      {
        "Debian 13 advisories are 30 days old, so findings can be missing." => [ -> { AdvisoryImport.update_all(finished_at: 30.days.ago) }, -> { AdvisoryImport.update_all(finished_at: now) } ],
        "2 package and advisory pairs could not be checked." => [ -> { HostVulnerabilityEvaluation.update_all(not_evaluated_count: 2) }, -> { HostVulnerabilityEvaluation.update_all(not_evaluated_count: 0) } ],
        "Its findings: this host's re-check after its kernel or listeners changed is queued, may read lower." =>
          [ -> { HostVulnerabilityEvaluation.update_all(retriage_requested_at: now) }, -> { HostVulnerabilityEvaluation.update_all(retriage_requested_at: nil) } ]
      }.each do |words, (set, unset)|
        set.call
        DataFreshness.forget
        visit host
        expect(text(page.at_css("#next"))).not_to include("Nothing to do")
        expect(text(page.at_css("#next_caveats"))).to eq(words)
        unset.call
        DataFreshness.forget
        visit host
        expect(text(page.at_css("#next_none"))).to eq("Nothing to do now.")
      end

      HostVulnerabilityEvaluation.where(host:).update_all(state: "not_evaluated", reason: "no_advisory_data", detail: "No advisory data yet.")
      visit host
      expect(text(page.at_css("#next_none"))).to eq("Not known what to do. Still open: vulnerabilities not evaluated.")
      expect(text(page.at_css("#score_unknown"))).to include("Exposure not known", "No advisory data yet.")
    end

    # Review of #633, 1: its own trouble comes first, and "Nothing to do" is never said over a notice that says what to do.
    it "leads with the trouble of its agent, each linked to its notice, with nothing else wrong" do
      host = ready
      allow_any_instance_of(HostSummary).to receive(:cis).and_return(CisCompliance::Summary.new(passed: 5, failed: 0, not_applicable: 0, not_readable: 0, not_evaluated: 0)) # rubocop:disable RSpec/AnyInstance
      allow_any_instance_of(HostSummary).to receive_messages(baseline: nil, report_types: []) # rubocop:disable RSpec/AnyInstance
      restarts = Array.new(4) { |i| (10 * (i + 1)).minutes.ago }
      {
        "Find out which machine uses its credential" => { machine_id_mismatch_at: now },
        "Get its agent out of recovery mode" => { agent_recovery_since: now, agent_recovery_reason: "a loop failed" },
        "Find out why its agent keeps restarting" => { agent_process_started_at: now, agent_restarts: 4, agent_recent_restarts: restarts, agent_restarted_at: restarts.first }
      }.each do |title, columns|
        before = host.attributes.slice(*columns.keys.map(&:to_s))
        host.update_columns(columns)
        visit host
        expect(actions.map(&:first)).to eq([ title ])
        link = page.at_css("#next li a.btn")
        expect(text(link)).to eq("What to do")
        expect(page.at_css("#{link['href']}.notice")).to be_present
        host.update_columns(before)
      end

      silent_for(host, 5.hours)
      visit host
      expect(actions).to eq([ [ "Check this host, which is offline", "Start it or check its network. What is shown is what was last known.", nil ] ])
      silent_for(host, 10.minutes)
      visit host
      expect(text(page.at_css("#next_none"))).to end_with("Still open: a heartbeat that is late.")
      record_heartbeat(host)
      Liveness.evaluate!
      host.update_columns(agent_recovery_coverage: "not_set_up")
      visit host
      expect(text(page.at_css("#next_none"))).to end_with("Still open: recovery mode, which is not known to be set up.")
    end

    it "says why vulnerabilities are not in the list when only the agent's trouble is" do
      host = ready
      HostVulnerabilityEvaluation.where(host:).update_all(state: "not_evaluated", reason: "no_advisory_data", detail: "No advisory data yet.")
      host.update_columns(machine_id_mismatch_at: now)
      visit host
      expect(text(page.at_css("#next_caveats"))).to eq("Its vulnerabilities are not known. No advisory data yet.")
    end

    # Review of #633, 2.
    it "offers the new kernel for a known exploited flaw in a package that only it replaces, beside the update" do
      host = ready
      HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: "Ubuntu:26.04:LTS")
      findings!(host, "high", rule: "F1", kev: true, source: "linux").first.update!(package: "linux-tools-7.0.0-22", last_ecosystem: "Ubuntu:26.04:LTS")
      findings!(host, "low", rule: "F1", source: "curl")
      visit host
      expect(actions).to eq([
        [ "Install the new kernel, then reboot", "Known exploited It has the fix for 1 known exploited flaw. Done on the host: no task installs new packages.", "Show steps" ],
        [ "Update all packages", "One of them has the fix for 1 finding.", "Update packages" ]
      ])
      # Beside a new kernel that is due anyway, the flaw is among the findings that are counted.
      findings!(host, "low", "low", rule: "K2", source: "linux")
      visit host
      expect(actions.first[1]).to start_with("Known exploited It has fixes for 3 findings, 1 known exploited flaw among them.")
    end

    # Review of #633, 3: one order for both pages (NextActionOrder), and one reboot instead of two.
    it "is in the overview's order when an update and a reboot both fix a known exploited flaw" do
      host = ready
      findings!(host, "high", rule: "K1", kev: true, source: "linux")
      findings!(host, "critical", rule: "F1", kev: true, source: "samba")
      visit host
      expect(actions.map(&:first)).to eq([ "Update all packages", "Reboot" ])
      expect(actions.last[1]).to eq("Known exploited A newer kernel is installed, not running. It has the fix for 1 finding, 1 known exploited flaw among them.")
      get "/"
      expect(text(page.at_css("#flaw .btn"))).to eq("Update 1 host") # the first is in the strip (OVERVIEW-STRIP)
      expect(page.css("#next ol.next > li .what").map { |what| text(what) }).to start_with(start_with("Reboot 1 host"))
    end

    # Review of #633, 6.
    it "does not say that there is no fix yet of a flaw whose fix is in Ubuntu Pro" do
      host = ready
      findings!(host, "high", rule: "N3", source: "nodejs").first.update!(pro_fix: true)
      visit host
      expect(actions.sole[1]).to eq("It has no fix this host can install.")
      expect(text(page.at_css("#glance_work"))).to include("1 finding needs attention, no fix this host can install")
      visit host, "vulnerabilities"
      expect(text(page.at_css("#attn > summary .what"))).to start_with("no fix this host can install for 1 advisory")
    end

    # Review of #633, 8.
    it "says what the last update held back, linked to it" do
      host = ready
      findings!(host, "high", rule: "F1", source: "openssl")
      updated = lambda do |held|
        create_task(host, type: "apply_package_updates").tap do |task|
          task.claim!(actor: host, lease_expires_at: 5.minutes.from_now)
          task.start!(actor: host, lease_expires_at: 5.minutes.from_now)
          task.succeed!(actor: host, exit_status: 0, report: { result_report_id: SecureRandom.uuid, result_digest: SecureRandom.hex(32), result_received_at: now, result_details: { "packages_held_back" => held } })
        end
      end
      task = updated.call(%w[openssl libssl3t64])
      visit host
      expect(actions.sole).to eq([ "Update all packages", "One of them has the fix for 1 finding. The last update held back 2 packages.", "Update packages" ])
      expect(page.at_css("#next .why a")["href"]).to eq("/tasks/#{task.id}")
      updated.call([])
      visit host
      expect(actions.sole[1]).to eq("One of them has the fix for 1 finding.")
    end

    it "suggests nothing from findings kept from an earlier evaluation" do
      host = ready
      findings!(host, "high", rule: "F1", source: "openssl")
      HostVulnerabilityEvaluation.where(host:).update_all(state: "not_evaluated", reason: "no_advisory_data", detail: "No advisory data yet.")
      visit host
      expect(actions).to eq([])
      expect(text(page.at_css("#next_none"))).to start_with("Not known what to do.")
      visit host, "vulnerabilities"
      expect(page.css("a[href*='type=apply_package_updates']")).to be_empty
      expect(text(page.at_css("#fix > summary"))).to include("not re-checked", "Check by hand")
    end
  end

  describe "the header" do
    it "is the same on every tab, names the known exploited flaw, and says that a host deviates" do
      current_data!
      host = ready
      findings!(host, "high", rule: "F1", kev: true, listener: 2, source: "samba")
      allow_any_instance_of(BaselineEvaluation).to receive(:state).and_return(:deviates) # rubocop:disable RSpec/AnyInstance
      headers = [ nil, "vulnerabilities", "config", "packages", "tasks" ].map do |tab|
        visit host, tab
        expect(response).to have_http_status(:ok)
        [ text(page.at_css("#host_summary")), text(page.at_css(".host-head .baseline-word")), page.css("nav.tabs a").map { |a| text(a) } ]
      end
      expect(headers.uniq.size).to eq(1)
      expect(headers.first[0]).to include("Known exploitedA known exploited flaw in samba, listening on the network")
      expect(headers.first[1]).to eq("Package sources outside the baseline")
      expect(headers.first[2]).to eq([ "Overview", "Vulnerabilities 1 to act on", "Configuration", "Packages 0", "Tasks" ])
    end

    it "counts an exception beside the failures, never as fewer of them" do
      host = ready
      HostComplianceSummary.where(host:).update_all(cis_excepted_high: 1)
      allow_any_instance_of(HostSummary).to receive(:cis).and_return(CisCompliance::Summary.new(passed: 63, failed: 8, not_applicable: 0, not_readable: 2, not_evaluated: 0)) # rubocop:disable RSpec/AnyInstance
      visit host
      expect(text(page.at_css("#glance_cis"))).to eq("CIS checks86.3%8 of 73 failing, 2 not readable, 1 excepted")
    end
  end

  it "reads the page in the same statements whatever the number of findings" do
    current_data!
    host = ready
    findings!(host, "high", rule: "F1", kev: true, source: "samba")
    findings!(host, "high", rule: "K1", source: "linux")
    findings!(host, "high", rule: "N4")
    visit host # warm up
    few = [ nil, "vulnerabilities" ].map { |tab| count_queries { visit host, tab } }
    15.times { |i| findings!(host, "high", "low", rule: %w[F1 K1 N4].at(i % 3), kev: i.even?, source: "source-#{i}") }
    expect([ nil, "vulnerabilities" ].map { |tab| count_queries { visit host, tab } }).to eq(few)
  end

  describe "decisions and what changed" do
    let(:host) { ready }

    def decide!(finding, kind, until_day)
      FindingDecision.insert!({ host_id: host.id, advisory_id: finding.advisory_id, kind:, reason: "Only the backup job uses it", expires_on: until_day, created_by_id: operator.id,
                                confirmed: true, evidence: {}, created_at: 1.hour.ago, updated_at: 1.hour.ago })
    end

    before { current_data! }

    it "says what is due, and until when the other risks are accepted" do
      first, second, third = findings!(host, "high", "high", "high", rule: "N4", source: "ffmpeg")
      decide!(first, "accepted", Date.current + 60)
      visit host
      day = ->(date) { date.strftime(date.year == now.utc.year ? "%-d %B" : "%-d %B %Y") }
      expect(actions).to eq([ [ "Decide on 2 advisories", "They have no fix yet. 1 more has an accepted risk until #{day.call(Date.current + 60)}.", "Review" ] ])
      decide!(second, "accepted", Date.current + 90)
      visit host
      expect(actions.sole[1]).to eq("It has no fix yet. 2 more have an accepted risk, the first until #{day.call(Date.current + 60)}.")
      # An ending decision on a finding that is not in Needs attention is due as well.
      ending = findings!(host, "low", rule: "L2").sole
      decide!(ending, "accepted", Date.current + 1)
      visit host
      expect(actions.sole[0..1]).to match([ "Decide on 2 advisories", start_with("1 advisory with no fix yet, and 1 decision that ended or will soon.") ])
      decide!(third, "accepted", Date.current + 120)
      visit host
      expect(actions.sole[1]).to start_with("A decision ended or is about to.")
    end

    it "lists what was recorded about the host, newest first, and a decision that has ended without its date" do
      flaw = findings!(host, "high", rule: "F1", kev: true, source: "samba").sole
      flaw.advisory.update!(advisory_id: "DEBIAN-CVE-2026-97001")
      KevEntry.create!(cve_id: "CVE-2026-97001", date_added: 9.days.ago.to_date)
      { "upgrade" => [ "curl", 3.days ], "kernel_installed" => [ "6.12.57+deb13-amd64", 4.days ], "reboot" => [ "6.12.57+deb13-amd64", 2.days ] }.each do |kind, (subject, ago)|
        VulnerabilityWorkEvent.create!(host:, kind:, subject:, findings_cleared: 5, occurred_at: ago.ago)
      end
      decide!(flaw, "control", Date.current + 30)
      ended = findings!(host, "low", rule: "L2").sole
      decide!(ended, "accepted", Date.current + 30)
      end_decision = ->(finding) { FindingDecision.where(advisory_id: finding.advisory_id).update_all(ended_at: Time.current, ended_why: "operator", ended_by_id: operator.id) }
      end_decision.call(ended)
      visit host
      log = page.css("#activity li").map { |li| text(li.at_css("span")) }
      expect(log).to match_array([
        start_with("Control recorded for DEBIAN-CVE-2026-97001 until "), end_with(", ended since."), "Rebooted into kernel 6.12.57+deb13-amd64, 5 findings cleared.",
        "curl updated, 5 findings cleared.", "Kernel 6.12.57+deb13-amd64 installed.", "CVE-2026-97001 listed as exploited."
      ])
      expect(log.last).to eq("CVE-2026-97001 listed as exploited.")
      expect(text(page.at_css("#glance_exposure"))).to include("CVE-2026-97001 in samba")
      expect(actions.first[1]).to include("CVE-2026-97001 among them.")

      flaw.update!(bucket: VulnerabilityTriage::BUCKETS.fetch("attention"), bucket_rule: VulnerabilityTriage::RULE_IDS.fetch("N1"))
      end_decision.call(flaw)
      visit host
      expect(actions.first[1]).to eq("Known exploited CVE-2026-97001 is one of them. It has no fix yet.")
    end

    it "says when a host went offline and came back" do
      silent_for(host, 2.hours)
      record_heartbeat(host)
      Liveness.evaluate!
      visit host
      expect(page.css("#activity li").map { |li| text(li.at_css("span")) }).to eq([ "Came back online.", "Went offline." ])
    end
  end

  # Review of #633, 5.
  it "keeps the score of a revoked and a retired host, where their exposure leads" do
    current_data!
    host = ready
    findings!(host, "high", rule: "F1", source: "openssl")
    host.revoke!(actor: Audit::SYSTEM)
    visit host
    expect([ page.at_css("#glance_exposure")["href"], text(page.at_css("#score_points")) ]).to eq([ "/hosts/#{host.id}#score", "10 points" ])
    expect(page.at_css("#next")).to be_nil # nothing can be done from here
    host.retire!(actor: Audit::SYSTEM)
    visit host
    expect(text(page.at_css("#score_heading"))).to eq("Why Fixes waiting")
  end

  it "says that some packages belong to one kernel when the update fixes the rest of their source" do
    current_data!
    host = ready
    HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: "Ubuntu:26.04:LTS")
    findings!(host, "high", rule: "F1", source: "linux").first.update!(package: "linux-tools-7.0.0-22", last_ecosystem: "Ubuntu:26.04:LTS")
    findings!(host, "high", rule: "F1", source: "linux").first.update!(package: "bpftool", last_ecosystem: "Ubuntu:26.04:LTS")
    visit host
    expect(actions.first[1]).to eq("One of them has fixes for 2 findings. Some belong to one kernel, and only a new kernel replaces those.")
  end

  it "names why the host needs a reboot of its own" do
    current_data!
    host = ready
    HostApplicability.where(host:).delete_all
    HostApplicability.create!(host:, reboot_required: true, reboot_packages: %w[libc6 dbus], reboot_changed_at: now)
    visit host
    expect(actions).to eq([ [ "Reboot", "The host reports that it needs one, for libc6 and dbus. Until then, the old version may still be in use.", "Show steps" ] ])
  end

  it "says in a closed part that its disks and interfaces were not reported, or that there are none" do
    host = ready
    brief = ->(id) { text(page.at_css("##{id} > summary .muted")) }
    { nil => "Not available", [] => "None reported" }.each do |value, words|
      HostInventory.where(host:).update_all([ "stable = stable || ?::jsonb", { disks: value, network_interfaces: value }.to_json ])
      visit host
      expect([ brief.call("disks"), brief.call("network") ]).to eq([ words, words ])
    end
  end

  it "names the late reports in one line when they all came at once" do
    host = ready
    record_config(host, "sshd.permitrootlogin" => { "state" => "ok", "value" => "no" })
    travel 45.minutes do
      visit host
      expect(text(page.at_css("#glance_reports"))).to match(/\ALast reportsInventory overdueAll about 1 hour ago \(inventory over 30 minutes\)\z/)
    end
    [ HostPackageSet, HostConfig, HostInventory ].each { |reports| reports.where(host:).update_all(received_at: 20.hours.ago) }
    visit host
    expect(text(page.at_css("#glance_reports"))).to match(/\ALast reportsAbout 20 hours agoOverdue: packages, configuration, inventory\z/)
  end
end
