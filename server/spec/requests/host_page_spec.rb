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
    host.update_columns(task_catalog_version: TaskCatalog.current.version, task_types_supported: TaskCatalog.current.types, task_types_enabled: types, task_capabilities_reported_at: now)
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
      reasons = {
        "Its credential is in use on another machine, so it gets no tasks." => { machine_id_mismatch_at: now },
        "Its agent does not run updates." => { task_capabilities_reported_at: nil },
        "Its agent is in recovery mode and runs no tasks." => { agent_recovery_since: now, agent_recovery_reason: "a loop failed" }
      }
      reasons.each do |words, columns|
        before = host.attributes.slice(*columns.keys.map(&:to_s))
        host.update_columns(columns)
        visit host
        expect(actions.first).to eq([ "Update all packages", "One of them has the fix for 1 finding. #{words}", nil ])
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
      expect(text(page.at_css("#next_none"))).to start_with("No update, reboot or decision to suggest. Still open: its CIS checks, not evaluated")

      allow_any_instance_of(HostSummary).to receive(:cis).and_return(CisCompliance::Summary.new(passed: 5, failed: 0, not_applicable: 0, not_readable: 0, not_evaluated: 0)) # rubocop:disable RSpec/AnyInstance
      allow_any_instance_of(HostSummary).to receive_messages(baseline: nil, report_types: []) # rubocop:disable RSpec/AnyInstance
      visit host
      expect(text(page.at_css("#next_none"))).to eq("Nothing to do now.")

      findings!(host, "low", rule: "L2")
      visit host
      expect(open.call).to eq([ "1 finding of low risk or ignorable" ])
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
      expect(text(page.at_css("#next_none"))).to eq("Not known what to do. Still open: its vulnerabilities, not evaluated.")
      expect(text(page.at_css("#score_unknown"))).to include("Exposure not known", "No advisory data yet.")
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
end
