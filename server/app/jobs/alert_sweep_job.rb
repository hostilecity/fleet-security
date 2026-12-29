# Queues the alert jobs that have something to do (FR-6.5, ADR 0042). It runs every minute on the realtime queue, so it
# only looks: a few index probes on tables that are empty without alert rules. The work is on the default queue.
class AlertSweepJob < ApplicationJob
  queue_as :realtime

  def perform
    AlertDispatchJob.perform_later if Alerts::Dispatch.due?
    AlertDeliveryJob.perform_later if Alerts::Deliver.due?
  end
end
