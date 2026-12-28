# What GET /metrics says (OPS-METRICS #580, ADR 0045, FR-6.14; docs/operations/monitoring.md is the contract).
#
# The numbers are the dashboard's own, from the same code: the fleet list's status counts (FleetList), the Risk page's
# totals (FleetRisk), the Compliance page's (FleetCompliance), the data's freshness, the job tables (JobHealth) and
# /health's checks (HealthChecks). So a scrape reads the per-host summaries (ADR 0026), never findings, results or reports,
# in a number of statements that does not grow with the fleet.
#
# Labels. Every value is a word of this server's own code: a status, a bucket, a tier, a distribution of the fleet profile,
# a queue, a check. Never a host, a package, a CVE or anything an agent sent, so the series stay few (about 60).
#
# Honesty (FR-6.4, unknown is never shown as safe):
# - hosts not evaluated are a series of their own beside those evaluated;
# - while no active host is evaluated there are no findings, tiers or checks to count, and those families are left out,
#   as the operator API gives null and never zero;
# - data never imported has no time, and is stale;
# - a known exploited host that stops being evaluated keeps its findings, so it stays in known_exploited_hosts, though it has
#   no tier any more. That count is left out, not zero, while nothing could have found one: no host is evaluated, or the KEV
#   catalog was never imported.
#
# Threads (review of #615, S1). Puma has 3 a process by default, so a slow source must not collect them:
# - one thread at a time builds, and nobody waits for it: the others get the last answer while it is at most
#   KEPT_WHILE_BUILDING old, else Busy;
# - a build has BUILD_FOR in all. Each step runs in a short transaction whose statements may take what is left of it, a wait
#   for a lock included, on the primary and the queue database. A file system that hangs is not bounded by this, and holds
#   the one thread.
class FleetMetrics
  CACHE_FOR = 15.seconds
  # Less than CACHE_FOR, so that an answer is still worth keeping when the slowest build ends, and than the example's scrape
  # timeout (20 s).
  BUILD_FOR = 10.seconds
  # The example scrapes once a minute: with two Prometheus servers asking together, the second gets the last minute's answer.
  KEPT_WHILE_BUILDING = 90.seconds
  PREFIX = "fleet_security_".freeze
  # The queues of config/queue.yml that the app's jobs use, each with a sample when nothing waits in it.
  QUEUES = %w[realtime default evaluation].freeze
  # A release whose advisory data no refresh and no import covers: stale, as Advisories::Freshness.stale_for? says.
  UNLISTED = Advisories::Freshness::Status.new(ecosystem: nil, updated_at: nil, stale: true)
  HEALTH = { "ok" => 0, "warning" => 1, "failing" => 2 }.freeze

  # The checks of /health that read the queue database, not the primary.
  QUEUE_CHECKS = %w[failed_jobs job_liveness].freeze

  # Another thread is building, and there is no recent answer to give.
  Busy = Class.new(StandardError)
  # The build used up BUILD_FOR.
  TooSlow = Class.new(StandardError)

  # read_at: when its reads began, on the monotonic clock.
  Kept = Data.define(:text, :read_at) do
    def younger_than?(age) = FleetMetrics.clock - read_at < age.to_f
  end
  LOCK = Mutex.new

  class << self
    # The answer, built at most once every CACHE_FOR in each process, counted from when its reads began. Never waits for
    # another thread's build. A failure is not kept, and drops the answer before it: a source that cannot be read is not
    # hidden behind old numbers.
    def text
      kept(CACHE_FOR) || (LOCK.try_lock ? build_unless_kept : kept(KEPT_WHILE_BUILDING)) || raise(Busy)
    end

    def clear = LOCK.synchronize { @kept = nil }

    def clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)

    private

    # The last answer's text if it is younger than age. @kept is replaced as a whole and read once here, so no lock is needed.
    def kept(age)
      answer = @kept
      answer.text if answer&.younger_than?(age)
    end

    # With the lock. Another thread may have finished an answer just before it was taken.
    def build_unless_kept
      kept(CACHE_FOR) || build
    ensure
      LOCK.unlock
    end

    def build
      read_at = clock
      text = PrometheusText.render(new.families)
      @kept = Kept.new(text:, read_at:)
      text
    rescue StandardError
      @kept = nil
      raise
    end
  end

  def initialize(now: Time.current)
    @now = now
    @deadline = self.class.clock + BUILD_FOR.to_f
  end

  # The data's age is read before the counts, as the operator API's reads do: an import between the two leaves a newer count
  # beside an older age, never the reverse.
  def families
    data = bounded { data_families }
    [ bounded { hosts }, *bounded { vulnerability_families }, *bounded { cis_families }, *data, *bounded(SolidQueue::Record) { job_families }, health ]
  end

  private

  attr_reader :now

  # The block's value, each of its statements on that database ended by PostgreSQL once the build's time is up.
  def bounded(database = ApplicationRecord)
    left = time_left!
    ScopedLockTimeout.within(database.connection, "#{(left * 1000).ceil}ms", setting: "statement_timeout") { yield }
  end

  def time_left!
    left = @deadline - self.class.clock
    left.positive? ? left : raise(TooSlow, "the metrics took longer than #{BUILD_FOR.to_i} seconds to read")
  end

  def family(name, help, samples) = PrometheusText::Family.new(name: "#{PREFIX}#{name}", help:, samples:)

  def by(label, values) = values.to_h { |value, number| [ { label => value }, number ] }

  def risk = @risk ||= FleetRisk.new(now:)

  def hosts
    family("hosts", "Hosts that are not retired, by status. Only online, stale, offline and awaiting (no heartbeat yet) are active.", by(:status, FleetList.counts))
  end

  def vulnerability_families
    totals = risk.totals
    buckets = FleetRisk::BUCKETS.keys.to_h { |bucket| [ bucket, totals.bucket(bucket) ] }.merge("not_triaged" => totals.untriaged)
    tiers = VulnerabilityExposure::TIERS.keys.sort.reverse.to_h { |tier| [ tier, totals.tier(tier) ] }
    [
      family("vulnerability_hosts", "Active hosts, by whether their packages are evaluated for vulnerabilities now.", evaluation(totals.evaluated, totals.not_evaluated)),
      family("open_findings", "Open findings of active hosts, by triage bucket, those kept on hosts not evaluated now included. Absent while no host is evaluated.",
             totals.evaluated.zero? ? {} : by(:bucket, buckets)),
      family("exposure_tier_hosts", "Active hosts by exposure tier, 4 (known exploited) to 0. Absent while no host has a tier.", totals.scored.zero? ? {} : by(:tier, tiers)),
      family("exposure_tier_unknown_hosts", "Active hosts with no exposure tier: not evaluated, or not triaged yet.", { {} => totals.hosts - totals.scored }),
      family("known_exploited_hosts", "Active hosts with an open known exploited vulnerability, those kept on hosts not evaluated now included. Absent while none is known and " \
                                      "no host is evaluated or the KEV catalog was never imported.", { {} => known_exploited(totals) })
    ]
  end

  # nil: none is known, and nothing could have found one.
  def known_exploited(totals)
    blind = totals.evaluated.zero? || signals.find { |signal| signal.signal == Signals::KEV }.never?
    totals.kev_hosts unless totals.kev_hosts.zero? && blind
  end

  def signals = @signals ||= Signals::Freshness.statuses(now:)

  def cis_families
    totals = FleetCompliance.cis_totals
    known = totals.cis_evaluated.positive?
    [
      family("cis_hosts", "Active hosts, by whether CIS-aligned checks are evaluated on them.", evaluation(totals.cis_evaluated, totals.hosts - totals.cis_evaluated)),
      family("cis_failed_checks", "Failing CIS-aligned checks on active hosts, by severity. Absent while no host is evaluated.", known ? by(:severity, totals.cis) : {}),
      family("cis_excepted_checks", "Of the failing checks, those an exception covers, by severity. Absent while no host is evaluated.", known ? by(:severity, totals.excepted) : {}),
      family("cis_passed_checks", "Passing CIS-aligned checks on active hosts. Absent while no host is evaluated.", known ? { {} => totals.cis_passed } : {}),
      family("cis_counted_checks", "CIS-aligned checks that passed, failed or could not be read on active hosts: the pass rate's divisor. Absent while no host is evaluated.",
             known ? { {} => totals.cis_counted } : {})
    ]
  end

  def evaluation(evaluated, not_evaluated) = by(:evaluation, "evaluated" => evaluated, "not_evaluated" => not_evaluated)

  def data_families
    statuses = data_statuses
    [
      family("data_updated_timestamp_seconds", "When the data was last refreshed. Absent when it never was.", statuses.transform_values(&:updated_at)),
      family("data_stale", "1 when the data is older than its limit or was never imported, otherwise 0.", statuses.transform_values { |status| status.stale ? 1 : 0 })
    ]
  end

  # { labels => status }: the advisories and the triage data of each fleet profile release that an active host uses, and the two
  # exploitation signals. A release no host uses is left out: its data may be refreshed by nothing, and is needed by nothing.
  # So is a signal that is turned off and has no data. One turned off with data stays: the data is still used, and can be
  # imported from a file, so its age matters.
  def data_statuses
    advisories = Advisories::Freshness.statuses(now:, refused: false)
    trackers = DebianTriage::Freshness.statuses(now:)
    signals # read before the counts
    statuses = {}
    distributions_in_use.each do |distribution|
      statuses[{ source: "advisories", distribution: }] = Advisories::Freshness.for_profile(advisories, distribution) || UNLISTED
      tracker = DebianTriage::Freshness.for_profile(trackers, distribution)
      statuses[{ source: "triage", distribution: }] = tracker if tracker
    end
    signals.each { |signal| statuses[{ source: signal.signal }] = signal unless signal.off? && signal.never? }
    statuses
  end

  # Every release while some host's distribution is not copied to its summary yet (FleetDistributions::UNSYNCED).
  def distributions_in_use
    used = risk.by_distribution.keys
    used.include?(FleetDistributions::UNSYNCED) ? Ecosystems.supported : Ecosystems.supported & used
  end

  def job_families
    waiting = JobHealth.waiting
    failed, failed_recently = JobHealth.failed_counts(now:)
    [
      family("jobs_waiting", "Background jobs ready to run that no worker has taken, by queue.", by(:queue, QUEUES.index_with(0).merge(waiting.transform_values(&:first)))),
      family("jobs_oldest_waiting_timestamp_seconds", "When the job that has waited longest became ready, by queue. Absent when none waits.",
             by(:queue, waiting.transform_values(&:last))),
      family("jobs_failed", "Background jobs that failed every retry and are still kept.", { {} => failed }),
      family("jobs_failed_last_day", "Of those, the jobs that failed in the last 24 hours.", { {} => failed_recently })
    ]
  end

  # Each check in a step of its own, so that one that fails or is ended leaves the next ones as they are. When the time is up
  # the whole scrape fails: a check that was cut short is not a failing one.
  def health
    states = HealthChecks::CHECKS.keys.index_with do |name|
      time_left!
      HealthChecks.result(name) { |check| bounded(QUEUE_CHECKS.include?(name) ? SolidQueue::Record : ApplicationRecord) { check.call } }
    end
    time_left!
    family("health_check", "The checks of /health: 0 ok, 1 warning, 2 failing.", by(:check, states.transform_values { |state| HEALTH.fetch(state) }))
  end
end
