require "rails_helper"

# The deadlines' rules (SLA-POLICY #551, FR-6.8, ADR 0051) through the real paths: package reports and advisory imports move the
# findings, the triggers queue the hosts, and Deadlines.work! works them out. Advisory and CVE ids are made up.
RSpec.describe Deadlines do
  include ActiveJob::TestHelper
  include ActiveSupport::Testing::TimeHelpers

  # CVSS vectors by the severity they give.
  vectors = { critical: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", high: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", medium: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N" }

  let(:start) { Time.utc(2026, 11, 2, 9) }
  let(:host) { debian_host(name: "Web 1", packages: vulnerable, tags: %w[web]) }
  let(:vulnerable) { [ [ "openssl", "3.5.0-1", "openssl" ] ] }
  let(:fixed) { [ [ "openssl", "3.5.1-1", "openssl" ] ] }
  let(:name) { "DEBIAN-CVE-2026-92001" }

  before do
    allow(VulnerabilityMatchJob).to receive(:perform_later)
    allow(CisEvaluationJob).to receive(:perform_later)
    travel_to(start)
    import_kev(kev_file("CVE-2026-11111"))
    host
  end

  define_method(:advisory) do |fix: "3.5.1-1", severity: :high|
    @modified = (@modified || start) + 1.minute
    import_advisories(osv_record(id: name, package: "openssl", fixed: fix, modified: @modified.iso8601, severity: [ { "type" => "CVSS_V3", "score" => vectors.fetch(severity) } ]), full: true)
    match
  end

  def match = VulnerabilityMatcher.match!([ host.id ])
  def policy(days = { critical: 15, high: 30 }, tag_days = {}) = described_class.set_policy!(days:, tag_days:, actor: Audit::SYSTEM)
  def work = described_class.work!
  def finding = VulnerabilityFinding.sole
  def deadline = FindingDeadline.open.sole
  def ended = FindingDeadline.where.not(ended_at: nil).order(:id)
  def counts = HostDeadlines.find(host.id)

  def at(time)
    travel_to(time)
    yield if block_given?
    work
  end

  def state(caveats: [])
    f = VulnerabilityFinding.joins(:advisory).select("vulnerability_findings.*, advisories.severity AS severity").sole
    Deadlines::State.new([ f ], caveats: { host.id => caveats })[f]
  end

  describe "without a policy" do
    it "records since when a fix is there, and nothing else" do
      advisory
      expect(finding.fix_since).to eq(start)
      expect([ DeadlineQueueEntry.count, FindingDeadline.count, HostDeadlines.count, described_class.due?, state ]).to eq([ 0, 0, 0, false, nil ])
    end
  end

  describe "the open pages" do
    it "are refreshed when a host's deadlines changed, not by a look that found nothing" do
      advisory
      allow(FleetBroadcast).to receive(:hosts_changed)
      policy
      work
      expect(FleetBroadcast).to have_received(:hosts_changed).with([ host.id ]).once
      described_class.queue_fleet!
      work
      expect(FleetBroadcast).to have_received(:hosts_changed).once
      travel_to(start + 31.days)
      work # its day has passed
      expect(FleetBroadcast).to have_received(:hosts_changed).twice
    end
  end

  describe "when it counts from" do
    it "counts from the fix, not from when the finding was first seen, and keeps that when the fix moves to another version" do
      policy
      advisory(fix: nil)
      at(start)
      expect(FindingDeadline.count).to eq(0)
      expect(state).to have_attributes(state: "none", reason: "no_fix")

      at(start + 10.days) { advisory }
      expect(deadline).to have_attributes(started_at: start + 10.days, start_exact: true, term: "high", days: 30, due_at: start + 40.days, tag: nil, overdue_since: nil)
      expect(counts).to have_attributes(overdue: 0, due: 1, start_unknown: 0, next_due_at: start + 40.days)
      expect(state).to have_attributes(state: "due", reason: nil, deadline:)

      at(start + 20.days) { advisory(fix: "3.5.2-1") }
      expect(deadline).to have_attributes(started_at: start + 10.days, due_at: start + 40.days)
    end

    it "counts from the fix when the policy came later, so a finding can be overdue at once" do
      advisory
      at(start + 50.days) { policy }
      expect(deadline).to have_attributes(started_at: start, due_at: start + 30.days, overdue_since: start + 30.days)
      expect(counts).to have_attributes(overdue: 1, due: 0, next_due_at: nil)
    end

    it "starts again when the fix was taken back and comes again" do
      policy
      at(start) { advisory }
      at(start + 5.days) { advisory(fix: nil) }
      expect(ended.sole).to have_attributes(ended_why: "not_due", outcome: "none")
      at(start + 9.days) { advisory }
      expect(deadline).to have_attributes(started_at: start + 9.days)
    end

    it "does not know when it counts from for a fix that was there before the time was recorded, until its latest day has passed" do
      advisory
      VulnerabilityFinding.update_all(fix_since: nil) # rubocop:disable Rails/SkipsModelValidations -- a finding from before the upgrade
      at(start + 1.day) { policy }
      expect(deadline).to have_attributes(start_exact: false, started_at: start, due_at: start + 30.days)
      expect(counts).to have_attributes(due: 0, start_unknown: 1)
      expect(state).to have_attributes(state: "unknown", reason: "start_not_known")

      at(start + 29.days) do
        report_packages(host, fixed)
        match
      end
      expect(ended.sole).to have_attributes(ended_why: "fixed", outcome: "unknown")
    end

    it "says overdue for such a finding once even its latest day has passed" do
      advisory
      VulnerabilityFinding.update_all(fix_since: nil) # rubocop:disable Rails/SkipsModelValidations
      policy
      at(start + 31.days)
      expect(counts.overdue).to eq(1)
      expect(state.state).to eq("overdue")
    end
  end

  describe "how it ends" do
    before do
      policy
      advisory
      work
    end

    it "is met by a fix on the day it is due, and missed a second later" do
      at(start + 30.days) do
        report_packages(host, fixed)
        match
      end
      expect(ended.sole).to have_attributes(ended_at: start + 30.days, ended_why: "fixed", outcome: "met", overdue_since: nil)
      expect(state.state).to eq("met")
      expect(counts).to have_attributes(overdue: 0, due: 0)
    end

    it "is missed by a fix after it, also when no run in between saw the day pass" do
      at(start + 30.days + 1.second) do
        report_packages(host, fixed)
        match
      end
      expect(ended.sole).to have_attributes(outcome: "missed", overdue_since: start + 30.days)
      expect(state.state).to eq("missed")
    end

    it "is met when the package was removed" do
      at(start + 3.days) do
        report_packages(host, [ [ "bash", "5.2.37-2", "bash" ] ])
        match
      end
      expect(ended.sole).to have_attributes(ended_why: "removed", outcome: "met")
    end

    it "says nothing of a finding whose advisory was withdrawn" do
      at(start + 40.days) do
        import_advisories(osv_record(id: name, package: "openssl", modified: (start + 40.days).iso8601, withdrawn: (start + 40.days).iso8601))
        match
      end
      expect(ended.sole).to have_attributes(ended_why: "withdrawn", outcome: "none", overdue_since: start + 30.days)
    end

    it "is overdue when its day passes and nothing else happens" do
      travel_to(start + 30.days)
      expect(described_class.due?).to be(false)
      travel_to(start + 30.days + 1.second)
      expect(described_class.due?).to be(true)
      expect(state.state).to eq("overdue") # before the host was counted again too
      work
      expect(deadline).to have_attributes(overdue_since: start + 30.days, overdue_policy_id: DeadlinePolicy.sole.id)
      expect(counts).to have_attributes(overdue: 1, due: 0, next_due_at: nil)
      expect(described_class.due?).to be(false)
    end

    it "ends with the host" do
      at(start + 3.days) { host.retire!(actor: create(:operator)) }
      expect(ended.sole).to have_attributes(ended_why: "retired", outcome: "none")
      expect(HostDeadlines.count).to eq(0)
      expect(state).to have_attributes(state: "none", reason: "retired")
    end

    it "gives a finding that returns a new deadline, and leaves the old one as it ended" do
      at(start + 3.days) do
        report_packages(host, fixed)
        match
      end
      at(start + 60.days) do
        report_packages(host, vulnerable)
        match
      end
      expect(finding).to have_attributes(state: "reopened", first_seen_at: start)
      expect(ended.sole).to have_attributes(outcome: "met", ended_at: start + 3.days)
      expect(deadline).to have_attributes(started_at: start + 60.days, due_at: start + 90.days, overdue_since: nil)
    end

    it "does not call the old one met when the finding resolved and returned before it was worked out" do
      travel_to(start + 3.days)
      report_packages(host, fixed)
      match
      at(start + 4.days) do
        report_packages(host, vulnerable)
        match
      end
      expect(ended.sole).to have_attributes(ended_at: start + 3.days, ended_why: "unknown", outcome: "unknown")
      expect(deadline).to have_attributes(started_at: start + 4.days)
    end
  end

  describe "a decision" do
    def decide(kind)
      FindingDecisions.record!(operator: create(:operator), host:, advisory: Advisory.sole, stepped_up: false, operator_session: nil,
                               params: { kind:, reason: "Only reachable from the storage network", expires_on: 80.days.from_now.to_date.iso8601, host_ids: [ host.id ], confirmed_ids: [ host.id ] })
    end

    %w[accepted control].each do |kind|
      it "(#{kind}) ends when the fix appears, which is when the time starts, whole" do
        policy
        advisory(fix: nil, severity: :critical)
        expect(decide(kind)).to be_saved
        at(start + 20.days)
        expect(FindingDeadline.count).to eq(0)
        at(start + 20.days) { advisory(severity: :critical) }
        expect(FindingDecision.sole.ended_why).to eq("fixed")
        expect(deadline).to have_attributes(started_at: start + 20.days, due_at: start + 35.days)
      end
    end

    it "cannot be made on a finding with a deadline, so none pauses one" do
      policy
      advisory
      expect(decide("accepted")).not_to be_saved
    end
  end

  describe "what the finding is" do
    before { policy({ known_exploited: 7, critical: 15, high: 30 }) }

    it "moves the day with the severity, both ways, always from the same start, and keeps that it was overdue" do
      advisory
      work
      at(start + 10.days) { advisory(severity: :critical) }
      expect(deadline).to have_attributes(term: "critical", due_at: start + 15.days, overdue_since: nil)
      at(start + 16.days)
      expect(counts.overdue).to eq(1)
      at(start + 17.days) { advisory(severity: :high) }
      expect(deadline).to have_attributes(term: "high", started_at: start, due_at: start + 30.days, overdue_since: start + 15.days)
      expect(counts).to have_attributes(overdue: 0, due: 1)
      at(start + 18.days) { advisory(severity: :critical) }
      at(start + 19.days) { advisory(severity: :high) }
      expect(deadline).to have_attributes(due_at: start + 30.days, overdue_since: start + 15.days) # the first time, still
      policy({ high: 60 })
      work
      expect(deadline).to have_attributes(due_at: start + 60.days, overdue_since: start + 15.days)
      DeadlineQueueEntry.create!(host_id: host.id, kind: DeadlineQueueEntry::CHANGED)
      expect(state).to have_attributes(state: "unknown", reason: "not_worked_out")
    end

    it "takes the days of a known exploited flaw once CISA lists it, whatever CISA's own date is" do
      advisory
      work
      travel_to(start + 2.days)
      import_kev(kev_file("CVE-2026-11111", "CVE-2026-92001"))
      expect(state).to have_attributes(state: "unknown", reason: "not_worked_out") # listed, and the run has not flagged it yet
      expect(Deadlines::Totals.load(DeadlinePolicy.current)).to have_attributes(due: 0, because: include("not_worked_out" => 1))
      perform_evaluation_jobs
      work
      expect(deadline).to have_attributes(term: "known_exploited", known_exploited: true, due_at: start + 7.days)
      expect(KevEntry.find_by!(cve_id: "CVE-2026-92001").due_date).to eq(Date.new(2026, 11, 23))
    end

    it "calls a fix met on an old list of CISA's only by the day it would have had if it were listed" do
      { 6.days => "met", 8.days => "unknown" }.each do |after, outcome|
        ApplicationRecord.transaction(requires_new: true) do
          advisory
          work
          SignalImport.update_all(finished_at: 60.days.ago) # rubocop:disable Rails/SkipsModelValidations
          at(start + after) do
            report_packages(host, fixed)
            match
          end
          expect(ended.sole.outcome).to eq(outcome)
          raise ActiveRecord::Rollback
        end
        travel_to(start)
      end
    end

    it "ends when the severity has no days any more, and counts an unknown severity as medium" do
      advisory
      work
      at(start + 1.day) { advisory(severity: :medium) }
      expect(ended.sole).to have_attributes(ended_why: "policy", outcome: "none")
      expect(state).to have_attributes(state: "none", reason: "no_days")
      policy({ medium: 90 })
      Advisory.sole.update!(severity: "unknown")
      work
      expect(deadline).to have_attributes(term: "medium", days: 90)
    end
  end

  # Review of #665, B1: the host is worked out a minute after the change, and the fix came in between.
  describe "a fix between a change and when its host is worked out" do
    def fix_at(time)
      travel_to(time)
      SignalImport.update_all(finished_at: time) # rubocop:disable Rails/SkipsModelValidations -- a list that is not old
      report_packages(host, fixed)
      match
      at(time + 1.minute)
      ended.sole
    end

    before do
      policy({ known_exploited: 7, critical: 15, high: 30, medium: 90 })
      at(start) { advisory }
    end

    it "is not met when CISA had listed the flaw, whether a run had flagged the finding or not" do
      [ true, false ].each do |flagged|
        ApplicationRecord.transaction(requires_new: true) do
          travel_to(start + 10.days)
          import_kev(kev_file("CVE-2026-11111", "CVE-2026-92001"))
          perform_evaluation_jobs if flagged
          expect(VulnerabilityFinding.sole.kev).to be(flagged)
          expect(fix_at(start + 10.days + 40.seconds)).to have_attributes(outcome: "unknown", overdue_since: nil)
          raise ActiveRecord::Rollback
        end
      end
    end

    it "is not met when the severity had risen, and not missed when it had fallen" do
      { critical: 20.days, medium: 31.days }.each do |severity, after|
        ApplicationRecord.transaction(requires_new: true) do
          travel_to(start + after)
          advisory(severity:)
          expect(fix_at(start + after + 30.seconds).outcome).to eq("unknown")
          raise ActiveRecord::Rollback
        end
        travel_to(start)
      end
    end

    it "is not met when the change waits behind more rows than are read at once" do
      stub_const("Deadlines::QUEUE_ROWS", 1)
      DeadlineQueueEntry.create!(host_id: host.id) # a routine look, first in the queue
      travel_to(start + 20.days)
      advisory(severity: :critical)
      expect(fix_at(start + 20.days + 30.seconds).outcome).to eq("unknown")
    end

    it "is met within the shortest days there are, and by its own days when the change came after it" do
      travel_to(start + 5.days)
      advisory(severity: :critical)
      expect(fix_at(start + 5.days + 30.seconds).outcome).to eq("met")
    end

    it "is judged by the days it had when the change came after the fix" do
      travel_to(start + 20.days)
      SignalImport.update_all(finished_at: Time.current) # rubocop:disable Rails/SkipsModelValidations
      report_packages(host, fixed)
      match
      travel_to(start + 20.days + 30.seconds)
      host.update!(tags: %w[prod])
      work
      expect(ended.sole.outcome).to eq("met")
    end

    it "keeps that it was overdue when a longer policy came before anyone saw its day pass" do
      travel_to(start + 31.days)
      policy({ high: 90 })
      expect(fix_at(start + 31.days + 30.seconds)).to have_attributes(outcome: "met", due_at: start + 90.days, overdue_since: start + 30.days, overdue_policy_id: DeadlinePolicy.minimum(:id))
    end

    it "is not judged by a policy that was not in force when it was fixed" do
      travel_to(start + 10.days)
      policy({ high: 9 })
      travel_to(start + 10.days + 10.seconds)
      report_packages(host, fixed)
      match
      travel_to(start + 10.days + 20.seconds)
      policy({ high: 60 })
      work
      expect(ended.sole.outcome).to eq("unknown") # 9 days held then, and the host was worked out by neither
    end

    it "does not say since when it was overdue by days that had been replaced" do
      travel_to(start + 29.days)
      advisory(severity: :medium)
      at(start + 31.days)
      expect(deadline).to have_attributes(term: "medium", overdue_since: nil)
    end
  end

  # Review of #665, S1, S2, S4, N2, N3.
  describe "what is not known" do
    before { policy({ known_exploited: 7, critical: 15 }) }

    it "never says that there are no days while CISA's list is old and would give some" do
      at(start) { advisory }
      expect(state).to have_attributes(state: "none", reason: "no_days")
      SignalImport.update_all(finished_at: 60.days.ago) # rubocop:disable Rails/SkipsModelValidations
      expect(state).to have_attributes(state: "unknown", reason: "known_exploited_data_stale")
      expect(Deadlines::Totals.load(DeadlinePolicy.current)).to have_attributes(unknown: 1, due: 0, because: include("known_exploited_data_stale" => 1))
    end

    it "lets a triage run in progress leave a deadline due, and a fix met" do
      at(start) { advisory(severity: :critical) }
      EvaluationRun.create!(kind: "triage", scope: { "reason" => "daily" }, state: "queued")
      described_class.queue_fleet! # a routine look
      expect(state.state).to eq("due")
      at(start + 10.days) do
        SignalImport.update_all(finished_at: Time.current) # rubocop:disable Rails/SkipsModelValidations
        report_packages(host, fixed)
        match
      end
      expect(ended.sole.outcome).to eq("met")
    end

    it "does not say that there is no fix on old data, and tells a fix the host does not need" do
      at(start) { advisory(fix: nil) }
      expect(state).to have_attributes(state: "none", reason: "no_fix")
      expect(state(caveats: %w[package_report_old advisory_data_stale])).to have_attributes(state: "unknown", reason: "package_report_old")
      finding.update!(last_fixed_version: "3.5.1-1", bucket: 4, bucket_rule: 1)
      expect(state).to have_attributes(state: "none", reason: "not_needed")
    end

    it "keeps the latest start of a fix from before the record when deadlines are turned off and on again" do
      at(start) { advisory(severity: :critical) }
      VulnerabilityFinding.update_all(fix_since: nil) # rubocop:disable Rails/SkipsModelValidations
      described_class.queue_fleet!
      at(start + 16.days)
      expect(state.state).to eq("overdue")
      at(start + 17.days) { described_class.turn_off!(actor: Audit::SYSTEM) }
      travel_to(start + 18.days)
      advisory(fix: "3.5.2-1", severity: :critical) # writes the finding
      at(start + 19.days) { policy({ critical: 15 }) }
      expect(deadline).to have_attributes(start_exact: false, started_at: start, due_at: start + 15.days)
    end
  end

  describe "tags" do
    it "takes the shortest days of the host's tags, and moves with them" do
      policy({ high: 30 }, { "prod" => { "high" => 10 }, "web" => { "high" => 20 } })
      advisory
      work
      expect(deadline).to have_attributes(tag: "web", days: 20)
      at(start + 1.day) { host.update!(tags: %w[prod web]) }
      expect(deadline).to have_attributes(tag: "prod", days: 10, due_at: start + 10.days)
      at(start + 2.days) { host.update!(tags: []) }
      expect(deadline).to have_attributes(tag: nil, days: 30, due_at: start + 30.days)
    end
  end

  describe "a new policy" do
    before do
      policy({ high: 10 })
      advisory
      work
    end

    it "moves open deadlines, keeps that they were overdue and by which policy, and changes none that ended" do
      first = DeadlinePolicy.current
      travel_to(start + 11.days) # it passed, and no job has seen it yet
      policy({ high: 90 })
      expect(state).to have_attributes(state: "unknown", reason: "not_worked_out")
      at(start + 12.days)
      expect(deadline).to have_attributes(due_at: start + 90.days, overdue_since: start + 10.days, overdue_policy_id: first.id)
      expect(state.state).to eq("due")

      at(start + 13.days) do
        report_packages(host, fixed)
        match
      end
      before = ended.sole.attributes
      expect(before).to include("outcome" => "met", "overdue_since" => start + 10.days)
      at(start + 14.days) { policy({ high: 2 }) }
      expect(ended.sole.attributes).to eq(before)
    end

    it "judges a finding fixed before the change by the old days, and one fixed after it by the new, whenever it is worked out" do
      travel_to(start + 5.days)
      report_packages(host, fixed)
      match
      travel_to(start + 6.days)
      policy({ high: 3 })
      at(start + 7.days)
      expect(ended.sole).to have_attributes(outcome: "met", due_at: start + 10.days)
    end

    it "judges one fixed after the change by the new days" do
      travel_to(start + 4.days)
      policy({ high: 3 })
      travel_to(start + 5.days)
      report_packages(host, fixed)
      match
      at(start + 6.days)
      expect(ended.sole).to have_attributes(outcome: "missed", due_at: start + 3.days)
    end

    it "ends them all when it is turned off, and counts from the fix again when it is set again" do
      travel_to(start + 5.days)
      expect(described_class.turn_off!(actor: Audit::SYSTEM)).to be(true)
      expect(state).to be_nil
      at(start + 6.days)
      expect(ended.sole).to have_attributes(ended_why: "policy", outcome: "none", ended_at: start + 5.days)
      expect(HostDeadlines.count).to eq(0)
      at(start + 20.days) { policy({ high: 10 }) }
      expect(deadline).to have_attributes(started_at: start, due_at: start + 10.days)
    end
  end

  it "works a batch out without compiling its statements" do
    policy
    seen = nil
    allow_any_instance_of(Deadlines::Sync).to receive(:call) { seen = ApplicationRecord.connection.select_value("SHOW jit") } # rubocop:disable RSpec/AnyInstance
    ApplicationRecord.connection.execute("SET LOCAL jit = on")
    Deadlines::Sync.next_batch!
    expect(seen).to eq("off")
  end

  describe "a run done twice, or late" do
    it "changes nothing" do
      policy
      advisory
      work
      at(start + 31.days)
      rows = -> { [ FindingDeadline.order(:id).map(&:attributes), HostDeadlines.all.map { |h| h.attributes.except("counted_at") } ] }
      before = rows.call
      described_class.queue_fleet!
      work
      expect(rows.call).to eq(before)
    end

    it "takes a fixed number of statements, however many findings there are" do
      policy
      many = Array.new(12) { |i| [ "lib#{i}", "1.0-1", "lib#{i}" ] }
      count = lambda do
        described_class.queue_fleet!
        list = []
        ActiveSupport::Notifications.subscribed(->(*, p) { list << p[:sql] unless p[:name].in?(%w[SCHEMA TRANSACTION]) }, "sql.active_record") { Deadlines::Sync.next_batch! }
        list.size
      end
      advisory
      few = count.call
      report_packages(host, vulnerable + many)
      import_advisories(*many.map { |package, *| osv_record(id: "DSA-#{package[3..].to_i + 7000}-1", package:, fixed: "1.0-2") })
      match
      debian_host(name: "Web 2", packages: vulnerable + many).then { |other| VulnerabilityMatcher.match!([ other.id ]) }
      expect(count.call).to eq(few)
      expect(FindingDeadline.open.count).to eq(2) # the others' severity is unknown, medium: no days
    end
  end
end
