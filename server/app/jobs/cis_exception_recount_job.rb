# Recounts the hosts of the exceptions made, suspended or ended since it last ran (CisExceptions::Recount), then refreshes open
# pages once. One at a time; one enqueued meanwhile runs after it, so nothing queued late is left. Idempotent.
class CisExceptionRecountJob < ApplicationJob
  queue_as :default
  limits_concurrency key: "cis_exception_recount", duration: 30.minutes

  def perform
    hosts = CisExceptions::Recount.drain!
    FleetBroadcast.refresh if hosts.positive?
    hosts
  end
end
