# The fleet's compliance history (CIS-TREND #552, FR-6.7), built as VulnerabilityDailyTotals is: once a day, just after
# midnight UTC (ComplianceDailyTotalsJob), the rows of the UTC day that just ended, one per distribution, summed from the
# active hosts' summaries as they stand then (ADR 0026), never from the CIS results:
#
# - the hosts evaluated and not evaluated, the passing, failing and not readable results, and the failures by severity,
#   counted as the Compliance page counts them (FleetCompliance). Its summaries split only failures by severity.
# - every distribution the fleet views offer (FleetDistributions.values) has a row, one with no host too. So a day is
#   either there for all of them or missing, and a missing day never has to be told from an empty fleet.
# - rules_changed: whether a rule change reached the distribution's hosts between the previous rows' taken_at and these
#   rows', because a changed rule moves the line without any host changing. Per distribution: a change to Debian's rules
#   does not move Ubuntu's line.
#
# A day is written once, all its rows in one statement: the first write wins (INSERT ... ON CONFLICT DO NOTHING), so
# running the job twice, or a retry, changes nothing. The job runs hourly, so a run lost to a restart is caught up an
# hour later. A day no run wrote has no rows, and is never filled in. Rows older than FLEET_DAILY_TOTALS_DAYS (400) days
# are deleted by the same run.
module ComplianceDailyTotals
  SEVERITIES = FleetCompliance::CIS_SEVERITIES
  COLUMNS = [ :hosts_evaluated, :hosts_not_evaluated, :passed, :failed, :not_readable, *SEVERITIES.map(&:to_sym) ].freeze
  # In COLUMNS' order. A host is evaluated when a result passed, failed or could not be read, as in FleetCompliance.
  SUMS = [ "count(*) FILTER (WHERE cis_counted > 0)", "count(*) FILTER (WHERE cis_counted = 0)", "sum(cis_passed)", "sum(cis_failed)",
           "sum(cis_not_readable)", *SEVERITIES.map { |severity| "sum(cis_#{severity})" } ].freeze

  module_function

  # One setting for both daily totals.
  def days_kept = VulnerabilityDailyTotals.days_kept

  # Writes the rows of day (by default the UTC day before now) unless they exist, and deletes rows past days_kept.
  # Returns whether it wrote them.
  def build!(now: Time.current, day: now.utc.to_date - 1)
    return false if ComplianceDailyTotal.exists?(day:) # the hourly runs after the first

    rows = rows(day, now) or return false
    written = ComplianceDailyTotal.insert_all(rows, unique_by: %i[day distribution], returning: :day).rows.any?
    pruned = ComplianceDailyTotal.where(day: ...(now.utc.to_date - days_kept)).delete_all
    Rails.logger.info("[compliance_daily_totals] wrote #{day.iso8601}; deleted #{pruned} rows older than #{days_kept} days") if written
    written
  end

  # The day's rows, or nil while some host's distribution is not known: its summary has not been copied since an upgrade
  # (SummaryDistributionBackfill, minutes), and its results would be counted under the wrong distribution or under none.
  # The next hourly run tries again.
  def rows(day, now)
    sums = HostComplianceSummary.where(enrollment_state: "active").group(:distribution)
                                .pluck(:distribution, *SUMS.map { |sql| Arel.sql(sql) }).to_h { |distribution, *values| [ distribution, values.map(&:to_i) ] }
    unknown = sums.keys - FleetDistributions.values.values
    if unknown.any?
      Rails.logger.warn("[compliance_daily_totals] #{day.iso8601} not written yet: active hosts whose distribution is not copied to their summary (#{unknown.join(', ')})")
      return
    end

    changed = changed_distributions(day, now)
    FleetDistributions.values.map do |slug, distribution|
      { day:, distribution: slug, taken_at: now, **COLUMNS.zip(sums.fetch(distribution) { Array.new(COLUMNS.size, 0) }).to_h, rules_changed: changed.include?(slug) }
    end
  end

  # The distributions (the filter's values) that a rule change reached after the previous rows were taken (or since day
  # began, with no earlier rows) and up to now. A run that ended counts when it changed what a host shows. One still
  # going counts whatever it changed: these rows may hold part of its work, and the next ones hold the rest.
  def changed_distributions(day, now)
    from = ComplianceDailyTotal.where(day: ...day).maximum(:taken_at) || day.in_time_zone("UTC").beginning_of_day
    runs = EvaluationRun.where(kind: "cis_rules", started_at: ..now)
    runs = runs.where(finished_at: nil).or(runs.where(shown_changed: true).where("finished_at > ?", from))
    rule_ids = runs.pluck(:scope).flat_map { |scope| EvaluationRun::CisRules.new(scope).rule_ids }.uniq
    return [] if rule_ids.empty?

    # Every version of the rules: a rule that no longer applies to a distribution moved its line by leaving it.
    platforms = CisRuleVersion.where(cis_rule_id: rule_ids).distinct.pluck(:applies_to)
    FleetDistributions.values.filter_map { |slug, distribution| slug if reached?(platforms, Ecosystems::TABLE.key(distribution)) }
  end

  # Whether any of the rules applies to a release. Which releases the hosts outside the fleet profile run is not known
  # here (os is nil), so any rule change counts for them.
  def reached?(platforms, os)
    return true if os.nil?

    platforms.any? { |applies_to| CisRules::Evaluator.applies?(applies_to, { "id" => os.first, "version_id" => os.last }) }
  end
end
