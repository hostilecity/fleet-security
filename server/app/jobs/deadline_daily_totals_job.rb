# The deadlines' row of the UTC day that just ended (Deadlines::DailyTotals, SLA-POLICY #551). It runs every hour, as the other
# daily totals do: the first run writes the day, the rest change nothing, and a run lost to a restart is caught up.
class DeadlineDailyTotalsJob < ApplicationJob
  queue_as :default
  limits_concurrency key: "deadline_daily_totals", duration: 1.hour, on_conflict: :discard

  def perform(now: Time.current) = Deadlines::DailyTotals.build!(now:)
end
