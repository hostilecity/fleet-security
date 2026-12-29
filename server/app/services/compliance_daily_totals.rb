# The fleet's compliance history (CIS-TREND #552, FR-6.7), built as VulnerabilityDailyTotals is: once a day, just after
# midnight UTC (ComplianceDailyTotalsJob), the rows of the UTC day that just ended, one per distribution, summed from the
# active hosts' summaries as they stand then (ADR 0026), never from the CIS results:
#
# - the hosts evaluated and not evaluated, the passing, failing and not readable results, and the failures by severity,
#   counted as the Compliance page counts them (FleetCompliance). Its summaries split only failures by severity.
# - of those failures, the excepted ones by severity (#550, ADR 0044), as the exceptions stand when the rows are taken.
# - every distribution the fleet views offer (FleetDistributions.values) has a row, one with no host too. So a day is
#   either there for all of them or missing, and a missing day never has to be told from an empty fleet.
# - rules_changed: whether a rule change can have reached the distribution's hosts since the previous rows' taken_at,
#   because a changed rule moves the line without any host changing. Per distribution: a change to Debian's rules does not
#   move Ubuntu's line.
#
# A day is written once, all its rows in one statement: the first write wins (INSERT ... ON CONFLICT DO NOTHING), so
# running the job twice, or a retry, changes nothing. The job runs hourly, so a run lost to a restart is caught up an
# hour later. A day no run wrote has no rows, and is never filled in. Rows older than FLEET_DAILY_TOTALS_DAYS (400) days
# are deleted by the same run.
module ComplianceDailyTotals
  SEVERITIES = FleetCompliance::CIS_SEVERITIES
  COLUMNS = [ :hosts_evaluated, :hosts_not_evaluated, :passed, :failed, :not_readable, *SEVERITIES.map(&:to_sym), *SEVERITIES.map { |severity| :"excepted_#{severity}" } ].freeze
  # In COLUMNS' order. A host is evaluated when a result passed, failed or could not be read, as in FleetCompliance.
  SUMS = [ "count(*) FILTER (WHERE cis_counted > 0)", "count(*) FILTER (WHERE cis_counted = 0)", "sum(cis_passed)", "sum(cis_failed)",
           "sum(cis_not_readable)", *SEVERITIES.map { |severity| "sum(cis_#{severity})" }, *SEVERITIES.map { |severity| "sum(cis_excepted_#{severity})" } ].freeze
  # Whether an exception's hosts are still being recounted (CisExceptions::Recount, 1,000 at a time), read with the sums:
  # an exception not queued in that snapshot is counted on every host or on none.
  RECOUNTING = "(SELECT EXISTS (SELECT 1 FROM cis_exception_recounts))".freeze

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

  # The day's rows, or nil while a count would be wrong, and a day is kept as it is written: some host's distribution is not
  # known, since its summary has not been copied since an upgrade (SummaryDistributionBackfill, minutes), or an exception's
  # hosts are half recounted (seconds). The next hourly run tries again.
  def rows(day, now)
    sums = HostComplianceSummary.where(enrollment_state: "active").group(:distribution)
                                .pluck(:distribution, *[ *SUMS, RECOUNTING ].map { |sql| Arel.sql(sql) })
    if sums.any?(&:last)
      Rails.logger.warn("[compliance_daily_totals] #{day.iso8601} not written yet: an exception's hosts are being recounted")
      return
    end

    sums = sums.to_h { |distribution, *values, _recounting| [ distribution, values.map(&:to_i) ] }
    unknown = sums.keys - FleetDistributions.values.values
    if unknown.any?
      Rails.logger.warn("[compliance_daily_totals] #{day.iso8601} not written yet: active hosts whose distribution is not copied to their summary (#{unknown.join(', ')})")
      return
    end

    changed = changed_distributions(day)
    FleetDistributions.values.map do |slug, distribution|
      { day:, distribution: slug, taken_at: now, **COLUMNS.zip(sums.fetch(distribution) { Array.new(COLUMNS.size, 0) }).to_h, rules_changed: changed.include?(slug) }
    end
  end

  # The distributions (the filter's values) whose hosts a rule change can have reached since the previous rows were taken
  # (or since day began, with no earlier rows). Every rule change starts a run, and one counts here when it ended since
  # then or has not evaluated every host: queued, running, or failed (until its retry or a later run ends). Whether the
  # run itself saw a result change (shown_changed) is not asked, since a run can end without having seen what it moved: a
  # batch in flight when its run was superseded, a batch that failed after some of its hosts, or a host's own report
  # evaluated with the new rule first. A mark too many says the line can move; one too few would be a false statement.
  def changed_distributions(day)
    from = ComplianceDailyTotal.where(day: ...day).maximum(:taken_at) || day.in_time_zone("UTC").beginning_of_day
    runs = EvaluationRun.where(kind: "cis_rules")
    platforms = platforms_reached(runs.where(state: %w[queued running failed]).or(runs.where("finished_at > ?", from)).to_a)
    return [] if platforms.empty?

    FleetDistributions.values.filter_map { |slug, distribution| slug if reached?(platforms, Ecosystems::TABLE.key(distribution)) }
  end

  # The applies_to of the rule versions these runs moved hosts between: for each rule, the version in force before its
  # first run here, so a release the rule stopped applying to is marked, and every one since. Not older versions: they
  # were left behind by runs that ended before. A run that superseded others does their work too, so theirs count.
  def platforms_reached(runs)
    superseded = runs
    superseded = EvaluationRun.where(superseded_by_id: superseded.map(&:id)).to_a.tap { |older| runs |= older } while superseded.any?
    since = runs.each_with_object({}) { |run, first| run.work.rule_ids.each { |id| first[id] = [ first[id], run.created_at ].compact.min } }
    versions = CisRuleVersion.where(cis_rule_id: since.keys).order(:version).pluck(:cis_rule_id, :created_at, :applies_to).group_by(&:first)
    versions.flat_map do |rule_id, rows|
      before, later = rows.partition { |_, created_at, _| created_at <= since.fetch(rule_id) }
      before.last(2) + later # the run's own version is stored just before the run is
    end.map(&:last).uniq
  end

  # Whether any of the rules applies to a release. Which releases the hosts outside the fleet profile run is not known
  # here (os is nil), so any rule change counts for them.
  def reached?(platforms, os)
    return true if os.nil?

    platforms.any? { |applies_to| CisRules::Evaluator.applies?(applies_to, { "id" => os.first, "version_id" => os.last }) }
  end
end
