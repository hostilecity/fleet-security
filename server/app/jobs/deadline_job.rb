# Works out the deadlines of the queued hosts (Deadlines::Sync, SLA-POLICY #551, ADR 0051) for SLICE_SECONDS at most, one job at
# a time. What is left waits for DeadlineSweepJob's next minute, so after a new policy the default queue is never held for
# long. Idempotent.
class DeadlineJob < ApplicationJob
  queue_as :default
  limits_concurrency key: "deadlines", duration: 10.minutes, on_conflict: :discard
  SLICE_SECONDS = 40

  def perform = Deadlines.work!(seconds: SLICE_SECONDS)
end
