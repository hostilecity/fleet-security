# The compliance totals of the UTC day that just ended (CIS-TREND #552): one grouped sum over the active hosts' summaries
# (ComplianceDailyTotals). It runs every hour (config/recurring.yml): a day is written once, so the runs after the first
# change nothing, and a run lost to a restart is caught up at the next hour rather than leaving the day empty.
class ComplianceDailyTotalsJob < ApplicationJob
  queue_as :default
  limits_concurrency key: "compliance_daily_totals", duration: 1.hour, on_conflict: :discard

  def perform(now: Time.current) = ComplianceDailyTotals.build!(now:)
end
