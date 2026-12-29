# Turns alert events into deliveries (Alerts::Dispatch), then has them sent. Idempotent; one at a time.
class AlertDispatchJob < ApplicationJob
  queue_as :default

  def perform
    AlertDeliveryJob.perform_later if Alerts::Dispatch.run!.positive?
  end
end
