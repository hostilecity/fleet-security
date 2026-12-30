module Deadlines
  # The deadlines' history (SLA-POLICY #551, ADR 0051), built as VulnerabilityDailyTotals is: one row for the UTC day that just
  # ended, with the open deadlines as they stand then and how those that ended in it ended. Written once a day while there is
  # a policy, naming it, and never again: a policy that comes later changes no day before it. A day no run wrote has no row.
  # Kept FLEET_DAILY_TOTALS_DAYS (400) days, longer than the deadlines themselves.
  module DailyTotals
    module_function

    # Returns whether it wrote the row.
    def build!(now: Time.current, day: now.utc.to_date - 1)
      policy = DeadlinePolicy.current
      return false if policy.nil? || policy.created_at >= (day + 1).in_time_zone("UTC") || DeadlineDailyTotal.exists?(day:)
      # What ended or changed in the day and is not worked out yet would be missing: the next hourly run tries again.
      return false if DeadlineQueueEntry.waiting.exists?(queued_at: ...(day + 1).in_time_zone("UTC"))
      # Half the fleet by one policy and half by another would be no count of either.
      return false if HostDeadlines.where.not(policy_id: policy.id).exists?

      totals = Totals.load(policy, now:)
      from = day.in_time_zone("UTC").beginning_of_day
      ended = FindingDeadline.where(ended_at: from...(from + 1.day)).group(:outcome).count
      row = { day:, taken_at: now, policy_id: policy.id, data_stale: totals.stale, met: ended.fetch("met", 0), missed: ended.fetch("missed", 0), ended_unknown: ended.fetch("unknown", 0),
              **totals.to_h.slice(*Totals::COUNTS - [ :hosts_not_worked_out ]), unknown: totals.unknown, start_unknown: totals.because["start_not_known"] }
      written = DeadlineDailyTotal.insert(row, unique_by: :day, returning: :day).rows.any?
      DeadlineDailyTotal.where(day: ...(now.utc.to_date - VulnerabilityDailyTotals.days_kept)).delete_all
      Deadlines.queue_fleet! if written
      written
    end
  end
end
