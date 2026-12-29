# The checks behind GET /health (P1-S11, P1-O01, HealthController) and the health series of GET /metrics (OPS-METRICS #580,
# FleetMetrics), and those that end a load test (LoadTest::RealServer). Each is ok, warning (something to fix that has not stopped anything yet) or failing.
#
# - database: a query succeeds.
# - releases: the binaries of the newest release and of a running rollout's target are on disk with the
#   recorded size (Releases::StoreCheck).
# - backup: the last complete backup is recent enough (Backup::Status).
# - failed_jobs: no background job has failed all its retries in the last day (JobHealth, P1-O02).
# - job_liveness: the recurring liveness job has finished within the last few minutes, so the scheduler, a
#   worker, and the queue database are working (JobHealth).
# - live_updates: this process's Solid Cable listener, once started, is still running (CableHealth, #194). With
#   several Puma processes, each answers for itself.
# - partitions: the history tables' partitions (ADR 0027, #195). Failing when the audit log has fewer than 2 months
#   of partitions ahead (it has no default partition, so audited actions would start failing); a warning when a
#   default partition has rows, fewer than 2 partitions are ahead, or a partition has been due for retirement, or
#   missing ahead, for 3 days (Partitions.health).
# - audit_guard: a warning until the PostgreSQL superuser has installed the audit log's event triggers and taken the
#   guard function (ops/postgres/audit-guard.sql); the app works without them.
# - finding_changes: a warning while the index that the operator API follows changes by is missing: an upgrade leaves it
#   out on a large findings table, and each follow-up reads the whole table until bin/rails vulnerabilities:index_changes
#   has built it (FindingChanges, #553).
module HealthChecks
  CHECKS = {
    "database" => -> { ActiveRecord::Base.connection.select_value("SELECT 1") == 1 },
    "releases" => -> { Releases::StoreCheck.healthy? },
    "backup" => -> { Backup::Status.fresh? },
    "failed_jobs" => -> { !JobHealth.failing? },
    "job_liveness" => -> { JobHealth.liveness_recent? },
    "live_updates" => -> { CableHealth.listening? },
    "partitions" => -> { { ok: true, warning: :warning, failing: false }.fetch(Partitions.health) },
    "audit_guard" => -> { Partitions.audit_guard_installed? || :warning },
    "finding_changes" => -> { FindingChanges.index_ready? || :warning }
  }.freeze
  STATES = { true => "ok", warning: "warning", false => "failing" }.freeze

  module_function

  # { check => "ok", "warning" or "failing" }.
  def run = CHECKS.keys.index_with { |name| result(name) }

  # One check's word. A block is given the check to call, to run it in something of its own (FleetMetrics' time limit): what
  # that raises counts as the check's own error.
  def result(name, &around)
    check = CHECKS.fetch(name)
    STATES.fetch(state(around ? -> { around.call(check) } : check))
  end

  # Whether one check passes, for the load test's automatic stop (LoadTest::RealServer). A warning passes.
  def passes?(name) = result(name) != "failing"

  # true, :warning, or false (anything else a check returns counts as true or false).
  def state(check)
    state = check.call
    state == :warning ? state : !!state
  rescue StandardError => e
    Rails.logger.error("[health] a check raised #{e.class}")
    false
  end
  private_class_method :state
end
