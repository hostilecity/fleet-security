# Counts the CVEs with the most affected hosts for the CVE search page (ExposedCves, CVE-SEARCH #554): once an hour
# (config/recurring.yml, due: true), and whenever a run over the fleet's findings ends (EvaluationRun#finish!), since an advisory
# import or a KEV listing changes the most. One at a time: one asked for while another counts waits for it, since that one may
# have read the findings before the run ended. Of several that waited, the first counts and the others find it done.
class ExposedCvesJob < ApplicationJob
  queue_as :default
  limits_concurrency key: "exposed_cves", duration: 1.hour

  def perform(due: false)
    ExposedCves.build! if due ? ExposedCves.due? : !counted_since_asked?
  end

  private

  # Whether a count began after this job was asked for: it read everything this one would.
  def counted_since_asked? = enqueued_at.present? && ExposedCves.built_at.then { |at| !at.nil? && at > enqueued_at }
end
