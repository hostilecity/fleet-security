# Ends the exceptions past their last day, and those on a retired host (CIS-EXCEPTIONS #550), each audited as the system, a
# minute past every hour (config/recurring.yml), so soon after midnight UTC. No trigger can see a date pass: until it has run,
# the summaries still count the failures of an exception that covers nothing any more. Also starts a recount whose job was lost.
class CisExceptionExpiryJob < ApplicationJob
  queue_as :default
  limits_concurrency key: "cis_exception_expiry", duration: 1.hour, on_conflict: :discard

  def perform(now: Time.current)
    ended = CisExceptions::Lifecycle.sweep!(now:)
    Rails.logger.info("[cis_exceptions] #{ended} exceptions ended (past their last day, or host retired)") if ended.positive?
    CisExceptions::Recount.later if CisExceptions::Recount.queued?
    ended
  end
end
