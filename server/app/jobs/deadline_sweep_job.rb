# Queues DeadlineJob when a host's deadlines have to be worked out again (SLA-POLICY #551, ADR 0051). It runs every minute on
# the realtime queue, so it only looks: two index probes, on tables that are empty without a policy.
class DeadlineSweepJob < ApplicationJob
  queue_as :realtime

  def perform
    DeadlineJob.perform_later if Deadlines.due?
  end
end
