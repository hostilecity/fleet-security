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

  def finished_run(at, rule_ids: rules.values.map(&:id), started: at - 1.minute, **options)
    EvaluationRun.create!(kind: "cis_rules", scope: { "rule_ids" => rule_ids }, state: "finished", shown_changed: true, started_at: started, finished_at: at, **options)
  end

  it "writes a row per distribution, each the sum of its active hosts' summaries, and one with zeros for a distribution with no host" do
    debian("critical" => "fail", "high" => "fail", "medium" => "pass", "low" => "not_readable")
    debian("high" => "fail", "low" => "fail", "medium" => "not_applicable")
    debian # reported, nothing evaluated
    host_with(%w[debian 12])
    host_with(nil)
    debian("critical" => "fail").retire!(actor: create(:operator))

    expect { expect(described_class.build!(now:)).to be(true) }.to change(ComplianceDailyTotal, :count).by(4)
    expect(rows.keys).to match_array(FleetDistributions.values.keys)
    expect(rows["debian-13"].attributes.symbolize_keys).to eq(
      day:, distribution: "debian-13", taken_at: now, hosts_evaluated: 2, hosts_not_evaluated: 1, passed: 1, failed: 4, not_readable: 1,
      critical: 1, high: 2, medium: 0, low: 1, rules_changed: false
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
    def changed(on = day) = rows(on).select { |_, row| row.rules_changed }.keys

    before do
      rules
      EvaluationRun.delete_all # defining the rules started one
    end

    # Which releases the hosts outside the profile run is not known, so they are marked with any change.
    it "marks the distributions the changed rules apply to, and leaves the others alone" do
      finished_run(Time.utc(2026, 12, 1, 12))
      described_class.build!(now:)
      expect(changed).to contain_exactly("debian-13", "not_in_profile", "not_reported")
    end

    it "marks a distribution that a rule stopped applying to" do
      ubuntu = [ { "distribution" => "ubuntu", "versions" => [ "26.04" ] } ]
      rule = define_cis_rules(cis_rule_hash(key: "high-0", severity: "high", applies_to: ubuntu)).first # it applied to Debian 13
      EvaluationRun.delete_all
      finished_run(Time.utc(2026, 12, 1, 12), rule_ids: [ rule.id ])
      described_class.build!(now:)
      expect(changed).to include("debian-13", "ubuntu-26.04")
    end

    it "does not mark a change that no host shows, another kind of run, a run not started, or a day with none" do
      finished_run(Time.utc(2026, 12, 1, 12), shown_changed: false)
      EvaluationRun.create!(kind: "advisories", state: "finished", shown_changed: true, started_at: Time.utc(2026, 12, 1, 6), finished_at: Time.utc(2026, 12, 1, 7))
      EvaluationRun.create!(kind: "cis_rules", scope: { "rule_ids" => [ rules["high"].id ] }, state: "queued")
      described_class.build!(now:)
      expect(changed).to be_empty
    end

    it "covers the time since the previous rows were taken, the missed days' too, and gives each change to one day" do
      described_class.build!(now: now - 3.days)
      finished_run(now - 3.days - 1.minute) # in the rows of 11-28
      finished_run(now - 2.days) # 11-29 and 11-30 are missed: shown on the next day written
      described_class.build!(now:)
      expect(changed(day - 3)).to be_empty
      expect(changed).to include("debian-13")
      described_class.build!(now: now + 1.day)
      expect(changed(day + 1)).to be_empty
    end

    it "marks both days when a run is still going as the rows are taken, since each holds part of its change" do
      run = finished_run(nil, state: "running", shown_changed: false, started: now - 1.minute)
      described_class.build!(now:)
      run.update!(state: "finished", shown_changed: true, finished_at: now + 1.minute)
      described_class.build!(now: now + 1.day)
      expect([ changed, changed(day + 1) ]).to all(include("debian-13"))
    end
  end

  it "is scheduled every hour in production" do
    task = YAML.safe_load_file(Rails.root.join("config/recurring.yml")).dig("production", "compliance_daily_totals")
    expect(task).to eq("class" => "ComplianceDailyTotalsJob", "schedule" => "every hour at minute 10")
  end
end
