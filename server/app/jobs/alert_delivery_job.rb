# Sends the alert deliveries that are due (Alerts::Deliver). A receiver's failure is recorded on its delivery and tried
# again on that delivery's schedule, so it never fails this job.
class AlertDeliveryJob < ApplicationJob
  queue_as :default

  def perform
    Alerts::Deliver.run!
  end
end
