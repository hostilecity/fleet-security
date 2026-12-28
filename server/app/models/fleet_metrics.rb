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
# - data never imported has no time, and is stale.
class FleetMetrics
  CACHE_FOR = 15.seconds
  PREFIX = "fleet_security_".freeze
  # The queues of config/queue.yml that the app's jobs use, each with a sample when nothing waits in it.
  QUEUES = %w[realtime default evaluation].freeze
  # A release whose advisory data no refresh and no import covers: stale, as Advisories::Freshness.stale_for? says.
  UNLISTED = Advisories::Freshness::Status.new(ecosystem: nil, updated_at: nil, stale: true)
  HEALTH = { "ok" => 0, "warning" => 1, "failing" => 2 }.freeze

  Cached = Data.define(:text, :expires_at)
  LOCK = Mutex.new

  class << self
    # The answer, built at most once every CACHE_FOR in each process, counted from when its reads began. Scrapes that
    # arrive while it is built wait for it instead of reading the same again. A failure is not kept.
    def text
      LOCK.synchronize do
        started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
        unless @cached && @cached.expires_at > started
          @cached = nil
          @cached = Cached.new(text: PrometheusText.render(new.families), expires_at: started + CACHE_FOR.to_f)
        end
        @cached.text
      end
    end

    def clear = LOCK.synchronize { @cached = nil }
  end

  def initialize(now: Time.current)
    @now = now
  end

  # The data's age is read before the counts, as the operator API's reads do: an import between the two leaves a newer count
  # beside an older age, never the reverse.
  def families
    data = data_families
    [ hosts, *vulnerability_families, *cis_families, *data, *job_families, health ]
  end

  private

  attr_reader :now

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
      family("exposure_tier_unknown_hosts", "Active hosts with no exposure tier: not evaluated, or not triaged yet.", { {} => totals.hosts - totals.scored })
    ]
  end

  def cis_families
    totals = FleetCompliance.cis_totals
    known = totals.cis_evaluated.positive?
    [
      family("cis_hosts", "Active hosts, by whether CIS-aligned checks are evaluated on them.", evaluation(totals.cis_evaluated, totals.hosts - totals.cis_evaluated)),
      family("cis_failed_checks", "Failing CIS-aligned checks on active hosts, by severity. Absent while no host is evaluated.", known ? by(:severity, totals.cis) : {}),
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
  def data_statuses
    advisories = Advisories::Freshness.statuses(now:, refused: false)
    trackers = DebianTriage::Freshness.statuses(now:)
    signals = Signals::Freshness.statuses(now:)
    statuses = {}
    distributions_in_use.each do |distribution|
      statuses[{ source: "advisories", distribution: }] = Advisories::Freshness.for_profile(advisories, distribution) || UNLISTED
      tracker = DebianTriage::Freshness.for_profile(trackers, distribution)
      statuses[{ source: "triage", distribution: }] = tracker if tracker
    end
    signals.each { |signal| statuses[{ source: signal.signal }] = signal }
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

  def health
    family("health_check", "The checks of /health: 0 ok, 1 warning, 2 failing.", by(:check, HealthChecks.run.transform_values { |state| HEALTH.fetch(state) }))
  end
end
