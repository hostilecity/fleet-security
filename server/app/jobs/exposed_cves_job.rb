# Counts the CVEs with the most affected hosts for the CVE search page (ExposedCves, CVE-SEARCH #554): once an hour
# (config/recurring.yml, due: true), and whenever a run over the fleet's findings ends (EvaluationRun#finish!), since an advisory
# import or a KEV listing changes the most. One at a time: one that would overlap another is dropped, and the next hour's counts
# what it would have.
class ExposedCvesJob < ApplicationJob
  queue_as :default
  limits_concurrency key: "exposed_cves", duration: 1.hour, on_conflict: :discard

  def perform(due: false) = (ExposedCves.build! if !due || ExposedCves.due?)
end
