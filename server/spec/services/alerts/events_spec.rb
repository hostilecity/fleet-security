require "rails_helper"

# When each kind of alert event is raised, once, and when it is over (FR-6.5, ADR 0042), through the code that makes the
# change.
RSpec.describe Alerts do
  include ActiveJob::TestHelper

  def statements(pattern)
    seen = []
    subscriber = ActiveSupport::Notifications.subscribe("sql.active_record") { |*, payload| seen << payload[:sql] unless payload[:name] == "SCHEMA" }
    yield
    seen.grep(pattern)
  ensure
    ActiveSupport::Notifications.unsubscribe(subscriber)
  end

  describe ".record!" do
    let(:host) { create(:host) }

    def record(...) = AlertEvent.transaction { described_class.record!(...) }

    it "writes nothing unless a rule that sends now takes the kind at that severity" do
      failure = [ { host_id: host.id, subject: 1, severity: "medium" } ]
      record(Alerts::CIS_FAILED, failure)
      rule = alert_rule(kinds: Alerts::CIS_FAILED, min_severity: "high")
      record(Alerts::CIS_FAILED, failure)
      record(Alerts::HOST_OFFLINE, [ { host_id: host.id } ])
      expect(AlertEvent.count).to eq(0)

      rule.update!(min_severity: 2)
      record(Alerts::CIS_FAILED, failure)
      rule.update!(paused_at: Time.current)
      record(Alerts::CIS_FAILED, [ { host_id: host.id, subject: 2, severity: "critical" } ])
      rule.update!(paused_at: nil)
      rule.alert_destination.update!(paused_at: Time.current)
      record(Alerts::CIS_FAILED, [ { host_id: host.id, subject: 2, severity: "critical" } ])
      expect(alert_events(Alerts::CIS_FAILED)).to eq([ [ host.id, "1" ] ])
    end

    it "raises a condition once until it is cleared, for one about no host too" do
      alert_rule
      2.times { record(Alerts::HOST_OFFLINE, [ { host_id: host.id } ]) }
      2.times { record(Alerts::ROLLOUT_HALTED, [ { subject: 5 } ]) }
      expect(AlertEvent.count).to eq(2)
      described_class.clear!(Alerts::HOST_OFFLINE, [ [ host.id, "" ] ])
      described_class.clear!(Alerts::ROLLOUT_HALTED, [ 5 ])
      expect(AlertEvent.uncleared).to be_empty
      record(Alerts::HOST_OFFLINE, [ { host_id: host.id } ])
      record(Alerts::ROLLOUT_HALTED, [ { subject: 5 } ])
      expect(AlertEvent.count).to eq(4)
    end
  end

  describe "a host going offline" do
    let(:hosts) { create_list(:host, 2, :active, liveness_status: "online", last_seen_at: 1.hour.ago) }

    before { hosts }

    it "raises one event a host, and another only after it came back" do
      alert_rule
      2.times { Liveness.evaluate! }
      expect(alert_events(Alerts::HOST_OFFLINE)).to match_array(hosts.map { |host| [ host.id, "" ] })

      host = enrolled_host.first
      set_liveness(host, liveness_status: "offline", last_seen_at: 1.hour.ago)
      AlertEvent.insert!({ kind: Alerts::HOST_OFFLINE, host_id: host.id, severity: 3, occurred_at: Time.current })
      record_heartbeat(host)
      expect(AlertEvent.uncleared.pluck(:host_id)).to match_array(hosts.map(&:id))
      HostLiveness.where(host_id: host.id).update_all(last_seen_at: 1.hour.ago)
      Liveness.evaluate!
      expect(AlertEvent.where(host_id: host.id).count).to eq(2)
    end

    it "is written with the change or not at all" do
      alert_rule
      allow(described_class).to receive(:record!).and_raise(ActiveRecord::StatementInvalid)
      expect { Liveness.evaluate! }.to raise_error(ActiveRecord::StatementInvalid)
      expect(HostLiveness.pluck(:liveness_status).uniq).to eq([ "online" ])
      expect(HostStatusEvent.count).to eq(0)
    end

    describe "after the server was away" do
      before do
        alert_rule
        HostLiveness.update_all(last_seen_at: Time.current)
        Liveness.evaluate!
        travel_to(1.hour.from_now) # the server was down: it heard from no one
      end

      it "waits until the hosts had their turn to report, then raises only those that still are" do
        back, gone = hosts
        Liveness.evaluate!
        expect(HostLiveness.pluck(:liveness_status).uniq).to eq([ "offline" ]) # as ever; only the alert waits
        expect(AlertEvent.count).to eq(0)
        HostLiveness.where(host_id: back.id).update_all(liveness_status: "online", last_seen_at: 13.minutes.from_now)
        15.times do
          travel(1.minute)
          expect(AlertEvent.count).to eq(0)
          Liveness.evaluate!
        end
        expect(alert_events(Alerts::HOST_OFFLINE)).to eq([ [ gone.id, "" ] ])
        expect(LivenessClock.sole).to have_attributes(held_since: nil, held_until: nil)
        travel(1.minute)
        expect { Liveness.evaluate! }.not_to(change(AlertEvent, :count))
      end

      it "goes on where a stopped run left, a page of hosts at a time, and waits again after a second outage" do
        stub_const("Liveness::BATCH_SIZE", 1)
        Liveness.evaluate!
        travel(10.minutes)
        Liveness.evaluate! # away again: the hold starts over
        14.times do
          travel(1.minute)
          Liveness.evaluate!
        end
        expect(AlertEvent.count).to eq(0)
        travel(1.minute)
        calls = 0
        allow(described_class).to receive(:record!).and_wrap_original { |original, *args, **options| (calls += 1) == 2 ? raise(SignalException, "KILL") : original.call(*args, **options) }
        expect { Liveness.evaluate! }.to raise_error(SignalException)
        expect(AlertEvent.count).to eq(1)
        travel(1.minute)
        Liveness.evaluate!
        expect(alert_events(Alerts::HOST_OFFLINE)).to match_array(hosts.map { |host| [ host.id, "" ] })
      end

      it "waits an hour at most, however long the stale threshold is (re-check of #595)" do
        clock = LivenessClock.tick!(2.days.from_now, stale: 7.days)
        expect(clock.held_until - clock.held_since).to eq(1.hour)
      end

      it "does not wait after a deploy's short gap" do
        travel_back
        HostLiveness.update_all(last_seen_at: 1.hour.ago)
        LivenessClock.update_all(last_run_at: 4.minutes.ago)
        Liveness.evaluate!
        expect(AlertEvent.count).to eq(2)
      end
    end

    it "costs one read without a rule" do
      expect(statements(/alert_/) { Liveness.evaluate! }.size).to eq(1)
      expect(AlertEvent.count).to eq(0)
    end
  end

  describe "a CIS failure" do
    let(:host) { enrolled_host.first.tap { |host| record_inventory(host) } }
    let!(:rule) { define_cis_rules(cis_rule_hash(severity: "critical")).sole }

    def evaluate(value)
      record_config(host, { "sshd.permitrootlogin" => value })
      CisEvaluation.evaluate!([ host.id ])
    end

    let(:root_login) { ok_fact("yes") }
    let(:no_root_login) { ok_fact("no") }
    let(:unreadable) { { "state" => "unreadable", "value" => nil, "reason" => "permission denied" } }

    it "is raised when a check that passed fails, not for a first result, and again only after it passed" do
      alert_rule(kinds: Alerts::CIS_FAILED, min_severity: "critical")
      evaluate(root_login)
      expect(AlertEvent.count).to eq(0) # its first evaluation
      evaluate(no_root_login)
      evaluate(root_login)
      CisEvaluation.evaluate!([ host.id ])
      expect(alert_events(Alerts::CIS_FAILED)).to eq([ [ host.id, rule.id.to_s ] ])
      expect(AlertEvent.sole.severity).to eq(4)

      evaluate(unreadable) # not known is not passed
      evaluate(root_login)
      expect(AlertEvent.sole.cleared_at).to be_nil
      evaluate(no_root_login)
      evaluate(root_login)
      expect(AlertEvent.count).to eq(2)
    end

    # A rule imported before the agents that report its fact: "not readable", then the first real result (review of #599).
    it "is not raised by a rule's first readable result on a host, however late it comes" do
      alert_rule
      2.times { evaluate(unreadable) }
      evaluate(root_login)
      expect(CisResult.sole.result).to eq("fail")
      expect(AlertEvent.count).to eq(0)

      evaluate(unreadable) # it failed before it became unreadable, so nothing is new
      evaluate(root_login)
      expect(AlertEvent.count).to eq(0)
      evaluate(no_root_login)
      evaluate(root_login)
      expect(AlertEvent.count).to eq(1)
    end

    it "is raised when a check that passed became unreadable and then fails, each host by its own history" do
      alert_rule
      other = enrolled_host.first.tap { |host| record_inventory(host) }
      evaluate(no_root_login)
      evaluate(unreadable)
      record_config(other, { "sshd.permitrootlogin" => unreadable })
      CisEvaluation.evaluate!([ other.id ])
      expect(AlertEvent.count).to eq(0)
      [ host, other ].each { |each| record_config(each, { "sshd.permitrootlogin" => root_login }) }
      CisEvaluation.evaluate!([ host.id, other.id ])
      expect(CisResult.pluck(:result)).to eq(%w[fail fail])
      expect(alert_events(Alerts::CIS_FAILED)).to eq([ [ host.id, rule.id.to_s ] ])
    end

    it "is not raised when its rule is enabled, also when it could not be read at first" do
      alert_rule
      enable = lambda do |enabled|
        rule.update!(enabled:)
        CisEvaluation.evaluate!([ host.id ])
      end
      evaluate(no_root_login)
      enable.call(false)
      record_config(host, { "sshd.permitrootlogin" => root_login })
      enable.call(true)
      expect(CisResult.sole.result).to eq("fail")
      evaluate(no_root_login)
      enable.call(false)
      record_config(host, { "sshd.permitrootlogin" => unreadable })
      enable.call(true)
      evaluate(root_login)
      expect(CisResult.sole.result).to eq("fail")
      expect(AlertEvent.count).to eq(0)
    end

    # ADR 0044: an excepted failure is known. The exception has to be in force, on this host, at the failure's severity.
    it "is not raised while an exception covers it" do
      alert_rule
      except = ->(**target) { CisExceptions.record!(rule:, actor: Audit::SYSTEM, params: { **target, reason: "Root signs in here by design.", expires_on: 9.days.from_now.to_date.iso8601 }).exception }
      fail_again = lambda do
        evaluate(no_root_login)
        evaluate(root_login)
        AlertEvent.count
      end
      evaluate(no_root_login)
      except.call(tag: "elsewhere")
      exception = except.call(host_id: host.id)
      expect(fail_again.call).to eq(0)
      expect(CisResult.sole.result).to eq("fail")

      CisExceptions.end!(exception, actor: Audit::SYSTEM)
      CisEvaluation.evaluate!([ host.id ])
      expect(AlertEvent.count).to eq(0) # its end is no new failure
      expect(fail_again.call).to eq(1)

      except.call(host_id: host.id).update_columns(suspended_at: Time.current, suspended_severity: "critical")
      expect(fail_again.call).to eq(2)
    end

    it "reads no history unless an alert rule takes failures" do
      evaluate(unreadable)
      record_config(host, { "sshd.permitrootlogin" => root_login })
      expect(statements(/SELECT.*FROM "cis_result_changes"/) { CisEvaluation.evaluate!([ host.id ]) }).to be_empty
    end

    it "costs nothing without a rule or a failure" do
      evaluate(no_root_login)
      expect(statements(/alert_/) { CisEvaluation.evaluate!([ host.id ]) }).to be_empty
    end
  end

  describe "a known-exploited finding" do
    let(:advisory) { Advisory.find_by!(advisory_id: "DEBIAN-CVE-2026-92001") }
    let(:libraries) { [ [ "openssl", "3.5.0-1", "openssl" ], [ "libssl3t64", "3.5.0-1", "openssl" ] ] }

    def import(id: "DEBIAN-CVE-2026-92001", **) = import_advisories(osv_record(id:, package: "openssl", fixed: "3.5.1-1", **))
    def match(*hosts, **) = VulnerabilityMatcher.match!(hosts.map(&:id), **)

    def list_as_exploited(*cves)
      import_kev(kev_file("CVE-2026-91999", *cves))
      perform_evaluation_jobs
    end

    before { allow(VulnerabilityMatchJob).to receive(:perform_later) }

    it "is raised once a host and advisory when CISA lists it, however many packages, and again after it was fixed" do
      alert_rule
      hosts = [ debian_host(packages: libraries), debian_host(packages: libraries), debian_host(packages: [ [ "bash", "5.2.37-2", "bash" ] ]) ]
      import
      match(*hosts)
      list_as_exploited
      expect(AlertEvent.count).to eq(0)
      list_as_exploited("CVE-2026-92001")
      raised = hosts.first(2).map { |host| [ host.id, advisory.id.to_s ] }
      expect(alert_events(Alerts::KNOWN_EXPLOITED)).to match_array(raised)
      VulnerabilityMatcher.retriage!(hosts.map(&:id), advisory_ids: [ advisory.id ])
      match(*hosts)
      expect(AlertEvent.count).to eq(2)

      report_packages(hosts.first, [ [ "openssl", "3.5.1-1", "openssl" ], libraries.last ])
      match(hosts.first)
      expect(AlertEvent.uncleared.count).to eq(2) # one of its packages is still affected
      report_packages(hosts.first, libraries.map { |name, _, source| [ name, "3.5.1-1", source ] })
      match(hosts.first)
      expect(AlertEvent.uncleared.pluck(:host_id)).to eq([ hosts.second.id ])
      report_packages(hosts.first, libraries)
      match(hosts.first)
      expect(AlertEvent.where(host_id: hosts.first.id).count).to eq(2)
    end

    it "is raised for a package installed later, not in a host's first evaluation" do
      alert_rule
      import
      list_as_exploited("CVE-2026-92001")
      match(debian_host(packages: libraries))
      expect(AlertEvent.count).to eq(0)
      host = debian_host(packages: [ [ "bash", "5.2.37-2", "bash" ] ])
      match(host)
      report_packages(host, libraries)
      match(host)
      expect(alert_events(Alerts::KNOWN_EXPLOITED)).to eq([ [ host.id, advisory.id.to_s ] ])
    end

    it "is raised when an advisory import brings it" do
      alert_rule
      list_as_exploited("CVE-2026-92001")
      host = debian_host(packages: libraries)
      import_advisories(osv_record(id: "DEBIAN-CVE-2026-92009", package: "bash", fixed: nil))
      match(host)
      import
      match(host)
      expect(alert_events(Alerts::KNOWN_EXPLOITED)).to eq([ [ host.id, advisory.id.to_s ] ])
    end

    it "leaves out an Ignorable finding: a kernel that is installed and not running" do
      alert_rule
      running = [ "linux-image-6.12.48+deb13-amd64", "6.12.48-1", "linux-signed-amd64" ]
      old = [ "linux-image-6.12.41+deb13-amd64", "6.12.41-1", "linux-signed-amd64" ]
      host = debian_host(packages: [ running, old ])
      record_inventory(host, kernel_version: "6.12.48+deb13-amd64")
      import_advisories(osv_record(id: "DEBIAN-CVE-2026-92001", package: "linux", fixed: "6.12.48-1"))
      match(host)
      list_as_exploited("CVE-2026-92001")
      expect(VulnerabilityFinding.active.where(host:, kev: true).count).to eq(1)
      expect(AlertEvent.count).to eq(0)
    end

    describe "in a pass over old data after an upgrade" do
      let(:host) { debian_host(packages: [ [ "bash", "5.2.37-2", "bash" ], *libraries ]) }
      let(:matching) { { "packages" => {}, "all" => [ "Debian:13" ], "reason" => "matching" } }

      # The evaluation jobs one at a time in queue order, as the review of #595 ran them. The block runs before a run's
      # first batch.
      def in_queue_order
        names = %w[EvaluationRunJob EvaluationBatchJob]
        batches = 0
        while (job = queue_adapter.enqueued_jobs.find { |entry| names.include?(entry["job_class"]) })
          queue_adapter.enqueued_jobs.delete(job)
          yield if block_given? && job["job_class"] == "EvaluationBatchJob" && (batches += 1) == 1
          ActiveJob::Base.execute(job.slice(*job.keys.grep(String)))
        end
      end

      def exploited = VulnerabilityFinding.active.where(host:, kev: true)

      # A day later, so what was imported before is old news.
      def start_run(kind, scope)
        travel(1.day)
        EvaluationRun.start!(kind, scope)
      end

      before do
        alert_rule
        import_advisories(osv_record(id: "DEBIAN-CVE-2026-92009", package: "bash", fixed: nil))
        import_kev(kev_file("CVE-2026-91999", "CVE-2026-92001"))
        match(host)
        in_queue_order
      end

      it "is not raised, for what only the new code found" do
        import # a finding the code before the upgrade missed
        in_queue_order
        AlertEvent.delete_all
        VulnerabilityFinding.where(host:, advisory:).delete_all
        start_run("advisories", matching)
        in_queue_order
        expect(exploited).to be_any
        expect(AlertEvent.count).to eq(0)
      end

      it "is raised when an advisory import lands while its batches wait" do
        start_run("advisories", matching)
        in_queue_order { import }
        expect(exploited).to be_any
        expect(alert_events(Alerts::KNOWN_EXPLOITED)).to eq([ [ host.id, advisory.id.to_s ] ])
      end

      it "is raised when it takes in a change of CISA's list that waited" do
        import(id: "DEBIAN-CVE-2026-92002")
        in_queue_order
        start_run("triage", { "reason" => "all" })
        import_kev(kev_file("CVE-2026-91999", "CVE-2026-92001", "CVE-2026-92002"))
        in_queue_order
        expect(exploited).to be_any
        expect(AlertEvent.count).to eq(1)
        expect(EvaluationRun.find_by!("scope ->> 'reason' = 'all'").scope["new_data"]).to be(true)
      end

      it "is raised when it finishes another run's work, one that failed too" do
        import
        clear_enqueued_jobs
        EvaluationRun.where(state: "queued").update_all(state: "failed", finished_at: Time.current)
        EvaluationRun.start!("advisories", { "packages" => { "Debian:13" => [ "openssl" ] } }).update!(state: "failed", finished_at: Time.current)
        clear_enqueued_jobs
        start_run("advisories", matching)
        in_queue_order
        expect(AlertEvent.count).to eq(1)
      end

      it "is raised for a host that rebooted into an old, vulnerable kernel, when the pass comes before its own job (re-check of #595)" do
        kernels = %w[6.12.48 6.12.41].map { |version| [ "linux-image-#{version}+deb13-amd64", "#{version}-1", "linux-signed-amd64" ] }
        rebooted = debian_host(packages: kernels)
        record_inventory(rebooted, kernel_version: "6.12.48+deb13-amd64")
        import_advisories(osv_record(id: "DEBIAN-CVE-2026-92001", package: "linux", fixed: "6.12.48-1"))
        match(rebooted)
        expect(VulnerabilityFinding.active.where(host: rebooted, kev: true).pluck(:bucket)).to eq([ VulnerabilityTriage::BUCKETS.fetch("ignorable") ])
        AlertEvent.delete_all

        match(rebooted, quiet: -> { true })
        expect(AlertEvent.count).to eq(0)
        record_inventory(rebooted, kernel_version: "6.12.41+deb13-amd64")
        match(rebooted, quiet: -> { true })
        expect(alert_events(Alerts::KNOWN_EXPLOITED)).to eq([ [ rebooted.id, advisory.id.to_s ] ])
      end

      it "is raised for a host that moved to another profile since" do
        import
        clear_enqueued_jobs
        HostVulnerabilityEvaluation.where(host:).update_all(ecosystem: "Ubuntu:26.04:LTS+pro")
        match(host, quiet: -> { true })
        expect(AlertEvent.count).to eq(1)
      end

      it "is raised for a host whose packages changed since, and when the run itself is gone" do
        import
        clear_enqueued_jobs
        report_packages(host, [ *libraries, [ "zlib1g", "1.3-1", "zlib" ] ])
        match(host, quiet: -> { true })
        expect(AlertEvent.count).to eq(1)
        expect(EvaluationRun.nothing_new?(0)).to be(false)
      end
    end

    describe "with CISA's list first loaded, cleared, and loaded again" do
      let(:host) { debian_host(packages: libraries) }

      before { alert_rule }

      def load_list(*cves)
        import_kev(kev_file("CVE-2026-91999", *cves))
        perform_evaluation_jobs
      end

      def kev_flags = VulnerabilityFinding.active.where(host:).pluck(:kev).uniq

      it "raises nothing for what a host had when the first list came, and what comes after it" do
        import
        import(id: "DEBIAN-CVE-2026-92002")
        match(host)
        load_list("CVE-2026-92001")
        expect(VulnerabilityFinding.active.where(host:, kev: true)).to be_any
        expect(AlertEvent.count).to eq(0)
        load_list("CVE-2026-92001", "CVE-2026-92002")
        expect(AlertEvent.sole.subject).to eq(Advisory.find_by!(advisory_id: "DEBIAN-CVE-2026-92002").id.to_s)
      end

      it "ends nothing when it is cleared, and raises nothing twice when it is loaded again" do
        import
        match(host)
        load_list
        load_list("CVE-2026-92001")
        Signals.clear!(Signals::KEV)
        perform_evaluation_jobs
        expect(kev_flags).to eq([ false ])
        expect(AlertEvent.sole.cleared_at).to be_nil
        load_list("CVE-2026-92001")
        expect(kev_flags).to eq([ true ])
        expect(AlertEvent.sole.cleared_at).to be_nil
      end

      it "ends what was fixed while it was cleared, and what the new list leaves out" do
        import
        import(id: "DEBIAN-CVE-2026-92002")
        match(host)
        load_list
        load_list("CVE-2026-92001", "CVE-2026-92002")
        Signals.clear!(Signals::KEV)
        perform_evaluation_jobs
        load_list("CVE-2026-92001")
        expect(AlertEvent.uncleared.pluck(:subject)).to eq([ advisory.id.to_s ])
        Signals.clear!(Signals::KEV)
        perform_evaluation_jobs
        report_packages(host, libraries.map { |name, _, source| [ name, "3.5.1-1", source ] })
        match(host)
        expect(AlertEvent.uncleared).to be_empty
      end

      it "ends what CISA no longer lists" do
        import
        match(host)
        load_list
        load_list("CVE-2026-92001")
        import_kev(kev_file("CVE-2026-91999"), allowed_drops: 1)
        perform_evaluation_jobs
        expect(AlertEvent.uncleared).to be_empty
      end
    end

    it "costs the matcher nothing while no known-exploited finding changes, and one read without a rule" do
      host = debian_host(packages: libraries)
      import
      match(host)
      expect(statements(/alert_/) { match(host) }).to be_empty
      KevEntry.insert!({ cve_id: "CVE-2026-92001", date_added: Date.current, known_ransomware: false, vendor: "Example", product: "Example" })
      ChunkMatch.update_all(kev: true)
      expect(statements(/alert_/) { VulnerabilityMatcher.retriage!([ host.id ], advisory_ids: [ advisory.id ]) }.size).to eq(1)
    end
  end

  describe "a halted rollout" do
    it "is raised with why, and is over when it is resumed or cancelled" do
      alert_rule
      operator = create(:operator)
      canary, = host_running("0.2.0")
      host_running("0.2.0")
      rollout = start_rollout(release: release_for_rollout, canaries: [ canary ], operator:)
      Rollouts.halt!(rollout, actor: operator, reason: "a note")
      expect(AlertEvent.sole).to have_attributes(kind: Alerts::ROLLOUT_HALTED, subject: rollout.id.to_s, details: { "cause" => "stopped", "version" => "0.3.0" }, cleared_at: nil)
      Rollouts.resume!(rollout, actor: operator)
      expect(AlertEvent.sole.cleared_at).to be_present
      Rollouts.halt!(rollout, actor: operator)
      Rollouts.cancel!(rollout, actor: operator)
      expect(AlertEvent.uncleared).to be_empty
      expect(AlertEvent.count).to eq(2)
    end
  end
end
