# Raises and clears the alert conditions that come with time, not with a change (Alerts::Watch): stale advisory data and
# failed jobs. Every 5 minutes.
class AlertWatchJob < ApplicationJob
  queue_as :default

  def perform
    Alerts::Watch.run!
  end
end
