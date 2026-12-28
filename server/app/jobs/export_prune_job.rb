# Deletes exports whose day is over, and takes up those whose job was lost (Exports.prune!, #556). Every 2 minutes (config/recurring.yml),
# so a killed worker does not hold an operator's place for long.
class ExportPruneJob < ApplicationJob
  queue_as :default

  def perform = Exports.prune!
end
