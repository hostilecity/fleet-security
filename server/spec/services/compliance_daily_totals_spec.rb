require "rails_helper"

# The fleet's daily compliance totals (CIS-TREND #552, FR-6.7): a day's rows are the sums of the active hosts' summaries by
# distribution, written once, so running the job twice changes nothing; the days on which rules changed are marked; a
# missed day stays missing; old rows go after FLEET_DAILY_TOTALS_DAYS.
RSpec.describe ComplianceDailyTotals do
  let(:now) { Time.utc(2026, 12, 2, 0, 10) }
  let(:day) { Date.new(2026, 12, 1) }
  let(:rules) { compliance_rules(1).transform_values(&:first) } # one rule of each severity, for Debian 13

  before { allow(CisEvaluationJob).to receive(:perform_later) }

  # An active host whose inventory names the os (none: it has not reported), with the CIS results given by severity.
  def host_with(os, results = {})
    enrolled_host.first.tap do |host|
      report_os!(host, *os) if os
      cis_results!(host, results.transform_keys { |severity| rules.fetch(severity) })
    end
  end

  def report_os!(host, id, version_id)
    record_inventory(host, "os" => { "id" => id, "version_id" => version_id, "pretty_name" => "#{id} #{version_id}" })
  end

  def debian(results = {}) = host_with(%w[debian 13], results)

  def rows(on = day) = ComplianceDailyTotal.where(day: on).index_by(&:distribution)

  it "writes a row per distribution, each the sum of its active hosts' summaries, and one with zeros for a distribution with no host" do
    debian("critical" => "fail", "high" => "fail", "medium" => "pass", "low" => "not_readable")
    debian("high" => "fail", "low" => "fail", "medium" => "not_applicable")
    debian # reported, nothing evaluated
    host_with(%w[debian 12])
    host_with(nil)
    debian("critical" => "fail").retire!(actor: create(:operator))
    EvaluationRun.delete_all # the one that defining the rules started

    expect { expect(described_class.build!(now:)).to be(true) }.to change(ComplianceDailyTotal, :count).by(4)
    expect(rows.keys).to match_array(FleetDistributions.values.keys)
    expect(rows["debian-13"].attributes.symbolize_keys).to eq(
      day:, distribution: "debian-13", taken_at: now, hosts_evaluated: 2, hosts_not_evaluated: 1, passed: 1, failed: 4, not_readable: 1,
      critical: 1, high: 2, medium: 0, low: 1, rules_changed: false,
      excepted_critical: 0, excepted_high: 0, excepted_medium: 0, excepted_low: 0
    )
    expect(rows["not_in_profile"]).to have_attributes(hosts_evaluated: 0, hosts_not_evaluated: 1, failed: 0, evaluated?: false)
    expect(rows["not_reported"]).to have_attributes(hosts_evaluated: 0, hosts_not_evaluated: 1)
    expect(rows["ubuntu-26.04"]).to have_attributes(hosts_evaluated: 0, hosts_not_evaluated: 0)
  end

  it "adds up to the Compliance page's totals" do
    debian("critical" => "fail", "medium" => "pass")
    host_with(%w[ubuntu 26.04], "low" => "fail", "high" => "not_readable")
    host_with(nil)
    described_class.build!(now:)
    totals = FleetCompliance.cis_totals
    sum = ->(column) { rows.values.sum(&column) }
    expect([ sum.(:hosts_evaluated) + sum.(:hosts_not_evaluated), sum.(:hosts_evaluated), sum.(:passed) ]).to eq([ totals.hosts, totals.cis_evaluated, totals.cis_passed ])
    expect(sum.(:passed) + sum.(:failed) + sum.(:not_readable)).to eq(totals.cis_counted)
    expect(described_class::SEVERITIES.index_with { |severity| sum.(severity.to_sym) }).to eq(totals.cis)
    rows.each_value { |row| expect(described_class::SEVERITIES.sum { |severity| row[severity] }).to eq(row.failed) }
  end

  it "writes a day once, so running the job twice, or after the counts moved, changes nothing" do
    debian("high" => "fail")
    expect(ComplianceDailyTotalsJob.perform_now(now:)).to be(true)
    before = rows.transform_values(&:attributes)
    debian("critical" => "fail")
    expect(ComplianceDailyTotalsJob.perform_now(now: now + 1.hour)).to be(false)
    allow(ComplianceDailyTotal).to receive(:exists?).and_return(false) # another run wrote the day after this one looked
    expect(ComplianceDailyTotalsJob.perform_now(now: now + 1.hour)).to be(false)
    expect(rows.transform_values(&:attributes)).to eq(before)
    expect(rows.values).to all(be_readonly)
  end

  # CIS-EXCEPTIONS (#550): a row is kept as it is written, so it is never taken while an exception is on some of its hosts only.
  it "stores the excepted failures by severity, once every exception's hosts are counted" do
    debian("high" => "fail", "low" => "fail").edit!({ tags: %w[web] }, actor: Audit::SYSTEM)
    debian("high" => "fail")
    params = { tag: "web", reason: "This is what the host is for.", expires_on: (Date.current + 5).iso8601 }
    expect(CisExceptions.record!(rule: rules.fetch("high"), actor: Audit::SYSTEM, params:)).to be_saved
    expect(Rails.logger).to receive(:warn).with(/not written yet: an exception's hosts are being recounted/)
    expect { expect(described_class.build!(now:)).to be(false) }.not_to change(ComplianceDailyTotal, :count)

    CisExceptions::Recount.drain!
    expect(described_class.build!(now: now + 1.hour)).to be(true)
    expect(rows["debian-13"]).to have_attributes(failed: 3, high: 2, low: 1, excepted_critical: 0, excepted_high: 1, excepted_medium: 0, excepted_low: 0)
  end

  it "writes an empty fleet's day, so it is not taken for a missed one, and never fills in a day no run wrote" do
    expect(described_class.build!(now:)).to be(true)
    expect(rows.size).to eq(4)
    expect(described_class.build!(now: now + 3.days)).to be(true)
    expect(ComplianceDailyTotal.distinct.order(:day).pluck(:day)).to eq([ day, day + 3 ])
  end

  it "waits while a host's distribution is not known yet, rather than count it under another or leave it out" do
    host = debian("high" => "fail")
    HostComplianceSummary.where(host_id: host.id).update_all(distribution: SummaryDistributionBackfill::UNSYNCED)
    log = captured_log { expect(described_class.build!(now:)).to be(false) }
    expect(log).to include("2026-12-01 not written yet")
    expect(ComplianceDailyTotal.count).to eq(0)
    SummaryDistributionBackfill.run!
    expect(described_class.build!(now: now + 1.hour)).to be(true)
    expect(rows["debian-13"].failed).to eq(1)
  end

  it "keeps FLEET_DAILY_TOTALS_DAYS days, the setting of the Risk page's totals" do
    allow(VulnerabilityDailyTotals).to receive(:days_kept).and_return(90)
    [ 91, 90 ].each { |age| ComplianceDailyTotal.insert_all!(described_class.rows(now.to_date - age, now)) }
    described_class.build!(now:)
    expect(ComplianceDailyTotal.distinct.order(:day).pluck(:day)).to eq([ now.to_date - 90, day ])
  end

  it "reads the fleet in a fixed number of statements" do
    debian("high" => "fail")
    count = lambda do |on|
      statements = 0
      callback = ->(*, payload) { statements += 1 unless payload[:name].in?(%w[SCHEMA TRANSACTION]) }
      ActiveSupport::Notifications.subscribed(callback, "sql.active_record") { described_class.build!(now:, day: on) }
      statements
    end
    count.(day - 2) # loads the schema
    first = count.(day - 1)
    3.times { debian("low" => "fail") }
    expect(count.(day)).to eq(first)
  end

  describe "the days on which rules changed" do
    include ActiveJob::TestHelper

    let(:ubuntu_only) { { applies_to: [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ] } }

    def changed(on = day) = rows(on).select { |_, row| row.rules_changed }.keys

    # Stores a new version of a rule at a time, and returns the run it starts.
    def edit!(at, key: "high-0", **definition)
      travel_to(at) { define_cis_rules(cis_rule_hash(key:, severity: "high", **definition)) }
      EvaluationRun.order(:id).last
    end

    def finish!(run, at, **values) = run.update!(state: "finished", started_at: run.created_at, finished_at: at, **values)

    before do
      travel_to(Time.utc(2026, 11, 1)) { rules }
      EvaluationRun.delete_all # defining the rules started one
    end

    # Which releases the hosts outside the profile run is not known, so they are marked with any change.
    it "marks the distributions the changed rules apply to, and leaves the others alone" do
      finish!(edit!(Time.utc(2026, 12, 1, 12), title: "Another title"), Time.utc(2026, 12, 1, 12, 5))
      described_class.build!(now:)
      expect(changed).to contain_exactly("debian-13", "not_in_profile", "not_reported")
    end

    it "marks a distribution that a rule stopped applying to, and not again for the rule's later changes" do
      finish!(edit!(Time.utc(2026, 12, 1, 12), **ubuntu_only), Time.utc(2026, 12, 1, 12, 5))
      described_class.build!(now:)
      expect(changed).to include("debian-13", "ubuntu-26.04")
      finish!(edit!(Time.utc(2026, 12, 2, 12), title: "Another title", **ubuntu_only), Time.utc(2026, 12, 2, 12, 5))
      described_class.build!(now: now + 1.day)
      expect(changed(day + 1)).to contain_exactly("ubuntu-26.04", "not_in_profile", "not_reported")
    end

    it "marks a distribution a rule stopped applying to when the run that carries it out superseded that change's own" do
      older = edit!(Time.utc(2026, 12, 1, 23, 50), **ubuntu_only)
      newer = edit!(Time.utc(2026, 12, 1, 23, 55), title: "Another title", **ubuntu_only)
      older.update!(state: "superseded", superseded_by: newer, finished_at: Time.utc(2026, 12, 1, 23, 56))
      described_class.build!(now:)
      finish!(newer, now + 1.minute)
      described_class.build!(now: now + 1.day)
      expect([ changed, changed(day + 1) ]).to all(include("debian-13"))
    end

    it "does not mark another kind of run, or a day with none" do
      EvaluationRun.create!(kind: "advisories", state: "finished", shown_changed: true, started_at: Time.utc(2026, 12, 1, 6), finished_at: Time.utc(2026, 12, 1, 7))
      described_class.build!(now:)
      expect(changed).to be_empty
    end

    it "covers the time since the previous rows were taken, the missed days' too, and gives each change to one day" do
      finish!(edit!(now - 3.days - 5.minutes, title: "Second title"), now - 3.days - 1.minute) # in the rows of 11-28
      described_class.build!(now: now - 3.days)
      expect(changed(day - 3)).to include("debian-13")
      described_class.build!(now: now - 2.days)
      expect(changed(day - 2)).to be_empty
      finish!(edit!(now - 1.day - 5.minutes, title: "Third title"), now - 1.day) # 11-30 is missed: shown on the next day written
      described_class.build!(now:)
      expect(changed).to include("debian-13")
    end

    it "marks every day whose rows are taken before the change has reached every host: queued, running, or failed" do
      run = edit!(now - 1.minute, title: "Another title")
      { "queued" => nil, "running" => nil, "failed" => now + 1.day }.each_with_index do |(state, finished_at), i|
        run.update!(state:, finished_at:)
        described_class.build!(now: now + i.days)
        expect(changed(day + i)).to include("debian-13"), state
      end
      finish!(run, now + 2.days + 1.minute)
      described_class.build!(now: now + 3.days)
      expect(changed(day + 3)).to include("debian-13")
      described_class.build!(now: now + 4.days)
      expect(changed(day + 4)).to be_empty
    end

    # Runs that moved the line without having seen it (review of #593): performed for real, not made up.
    describe "by a run that did not see a result change" do
      let!(:host) do
        enrolled_host.first.tap do |host|
          report_os!(host, "debian", "13")
          record_config(host, "sshd.permitrootlogin" => ok_fact("yes"))
          CisEvaluation.evaluate!([ host.id ])
        end
      end

      before { clear_enqueued_jobs }

      def edit_severity!(severity) = define_cis_rules(cis_rule_hash(key: "high-0", title: "High check 0", severity:))
      def batch_job = enqueued_jobs.reverse.find { |job| job["job_class"] == "EvaluationBatchJob" }
      def build_today! = ComplianceDailyTotals.build!(now: Time.current + 1.minute, day: Date.current)

      it "marks a change made by a batch still working when its run was superseded" do
        edit_severity!("medium")
        perform_enqueued_jobs(only: EvaluationRunJob)
        job = batch_job
        clear_enqueued_jobs
        allow(CisEvaluation).to receive(:evaluate!).and_wrap_original do |original, *args, **options|
          RSpec::Mocks.space.proxy_for(CisEvaluation).reset
          edit_severity!("low") # edited again while the first run's batch works, which writes the newest version
          original.call(*args, **options).tap { perform_evaluation_jobs }
        end
        EvaluationBatchJob.perform_now(*job["arguments"])
        expect(EvaluationRun.order(:id).pluck(:state, :shown_changed)).to eq([ [ "superseded", false ], [ "finished", false ] ])
        build_today!
        expect(rows(Date.current)["debian-13"]).to have_attributes(critical: 1, high: 0, medium: 1, low: 2, rules_changed: true)
      end

      it "marks a change made by a batch that failed after it" do
        edit_severity!("low")
        perform_enqueued_jobs(only: EvaluationRunJob)
        allow(EvaluationRun).to receive(:batch_done!).and_raise(ActiveRecord::StatementInvalid, "boom")
        expect { perform_enqueued_jobs(only: EvaluationBatchJob) while batch_job }.to raise_error(ActiveRecord::StatementInvalid)
        expect(EvaluationRun.sole).to have_attributes(state: "failed", shown_changed: false)
        build_today!
        expect(rows(Date.current)["debian-13"].rules_changed).to be(true)
      end

      it "marks a change that the host's own evaluation made before the run reached it" do
        edit_severity!("low")
        CisEvaluation.evaluate!([ host.id ])
        perform_evaluation_jobs
        expect(EvaluationRun.sole).to have_attributes(state: "finished", shown_changed: false)
        build_today!
        expect(rows(Date.current)["debian-13"].rules_changed).to be(true)
      end
    end
  end

  it "is scheduled every hour in production" do
    task = YAML.safe_load_file(Rails.root.join("config/recurring.yml")).dig("production", "compliance_daily_totals")
    expect(task).to eq("class" => "ComplianceDailyTotalsJob", "schedule" => "every hour at minute 10")
  end
end
