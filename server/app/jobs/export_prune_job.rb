# Deletes exports whose day is over, and ends those that no longer move (Exports.prune!, #556). Every 10 minutes (config/recurring.yml).
class ExportPruneJob < ApplicationJob
  queue_as :default

  def perform = Exports.prune!
end
