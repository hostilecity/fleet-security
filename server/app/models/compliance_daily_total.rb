# One UTC day of one distribution's compliance totals (CIS-TREND #552): written once a day by ComplianceDailyTotals from
# the active hosts' summaries, never changed after, and deleted after FLEET_DAILY_TOTALS_DAYS days. distribution is the
# value the fleet views' filter uses (FleetDistributions). critical to low are the failures by severity; they add up to
# failed. excepted_critical to excepted_low are the ones an exception covered, a part of those. A distribution with no evaluated host has zeros here, which say nothing about it: check evaluated? first.
class ComplianceDailyTotal < ApplicationRecord
  self.primary_key = %i[day distribution]

  def readonly? = persisted?

  def evaluated? = hosts_evaluated.positive?
end
