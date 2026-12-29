# The overview (UX-OVERVIEW #541, FR-6.2; approved mockups docs/mockups/enterprise/overview.html and panel.html): the fleet's
# exposure as a panel of lamps, its open findings with their last DAYS days, its CIS-aligned checks and its agents. What to do next
# is FleetNextActions, what changed FleetActivity, and the data's age DataFreshness.
#
# Everything here comes from the active hosts' summaries (ADR 0026) in one statement, grouped by exposure tier: a group for each tier
# and one for the hosts with none, which are not evaluated or not triaged yet and are never counted as low. The totals are the groups'
# sums, so the panel and the sections below it always agree. Two more statements read the daily totals and, up to LAMPS_MAX hosts, one
# row a host for its lamp.
#
# The panel (ux-design.md): up to NAMED_MAX hosts each lamp has its name, up to LAMPS_MAX there is one for each host, and above that one
# stands for `scale` hosts, rounded up in each group, so one host is enough to light a lamp. A lamp is lit while its host was heard
# from in the last day, and a ring when it was not: its tier is then the last known. Where a lamp stands for many hosts each group
# says how many are silent instead.
class FleetOverview
  DAYS = 30
  NAMED_MAX = 24
  LAMPS_MAX = 200
  LAMPS_ABOUT = 100
  TIERS = VulnerabilityExposure::TIERS.keys.sort.reverse.freeze # worst first
  BUCKETS = FleetCompliance::BUCKETS
  CIS_SEVERITIES = FleetCompliance::CIS_SEVERITIES
  STATUSES = LikelyTerminated::ACTIVE_STATUSES

  # As FleetList's silent filter, which the count links to.
  SILENT = FleetList::SILENT
  COUNTS = [
    [ :hosts, "count(*)" ],
    [ :silent, "count(*) FILTER (WHERE #{SILENT})" ],
    [ :likely_terminated, "count(*) FILTER (WHERE summaries.offline_last_seen_at < :terminated_before)" ],
    *STATUSES.map { |status| [ :"status_#{status}", "count(*) FILTER (WHERE summaries.status_rank = #{FleetList::STATUS_RANKS.fetch(status)})" ] },
    [ :evaluated, "count(*) FILTER (WHERE summaries.vuln_evaluated)" ],
    [ :open, "COALESCE(sum(summaries.vuln_open), 0)" ],
    *BUCKETS.map { |bucket, column| [ bucket.to_sym, "COALESCE(sum(summaries.#{column}), 0)" ] },
    [ :reboot_hosts, "count(*) FILTER (WHERE summaries.exposure_tier IS NOT NULL AND summaries.work_reboot)" ],
    [ :new_kernel_hosts, "count(*) FILTER (WHERE summaries.exposure_tier IS NOT NULL AND summaries.work_kernel_install)" ],
    [ :cis_hosts, "count(*) FILTER (WHERE summaries.cis_counted > 0)" ],
    [ :cis_passed, "COALESCE(sum(summaries.cis_passed), 0)" ],
    [ :cis_counted, "COALESCE(sum(summaries.cis_counted), 0)" ],
    [ :cis_not_readable, "COALESCE(sum(summaries.cis_not_readable), 0)" ],
    *CIS_SEVERITIES.map { |severity| [ :"cis_#{severity}", "COALESCE(sum(summaries.cis_#{severity}), 0)" ] },
    [ :cis_excepted, "COALESCE(sum(#{CIS_SEVERITIES.map { |severity| "summaries.cis_excepted_#{severity}" }.join(' + ')}), 0)" ]
  ].freeze

  Counts = Data.define(*COUNTS.map(&:first)) do
    # The bucket counts do not add up to the open ones while a host's findings wait for their first triage.
    def untriaged = open - BUCKETS.keys.sum { |bucket| public_send(bucket) }
    def status(name) = public_send(:"status_#{name}")
    def cis_failing(severity) = public_send(:"cis_#{severity}")
    def cis_pass_rate = (cis_passed.fdiv(cis_counted) if cis_counted.positive?)
    # Given only beside the rate without exceptions (ADR 0044).
    def cis_pass_rate_with_exceptions = ((cis_passed + cis_excepted).fdiv(cis_counted) if cis_counted.positive? && cis_excepted.positive?)
  end
  NONE = Counts.new(**COUNTS.to_h { |name, _| [ name, 0 ] })

  # One host's lamp. silent_since: its last heartbeat when that is over a day ago. unheard: it has sent none since it enrolled.
  Lamp = Data.define(:host_id, :name, :tier, :silent_since, :unheard) do
    def lit? = silent_since.nil? && !unheard
  end

  attr_reader :now, :today, :terminated_after

  def initialize(now: Time.current)
    @now = now
    @today = now.utc.to_date
    @terminated_after = LikelyTerminated.after
  end

  # { tier or nil => Counts }: a group for every tier, worst first, then the hosts with none.
  def groups
    @groups ||= begin
      binds = { silent_since: now - FleetList::SILENT_AFTER, terminated_before: LikelyTerminated.cutoff(now:, after: terminated_after) }
      sql = ApplicationRecord.sanitize_sql_array([ "SELECT summaries.exposure_tier, #{COUNTS.map(&:last).join(', ')} FROM host_compliance_summaries summaries " \
                                                   "WHERE summaries.enrollment_state = 'active' GROUP BY summaries.exposure_tier", binds ])
      rows = ApplicationRecord.connection.select_rows(sql).to_h { |tier, *values| [ tier, Counts.new(**COUNTS.map(&:first).zip(values.map(&:to_i)).to_h) ] }
      [ *TIERS, nil ].to_h { |tier| [ tier, rows.fetch(tier, NONE) ] }
    end
  end

  def totals = @totals ||= Counts.new(**COUNTS.to_h { |name, _| [ name, groups.values.sum(&name) ] })

  def hosts = totals.hosts
  # The hosts with a tier: what the panel's sentence counts over.
  def scored = hosts - groups.fetch(nil).hosts
  def known_exploited = groups.fetch(4).hosts

  def named? = hosts <= NAMED_MAX
  def scaled? = hosts > LAMPS_MAX

  # How many hosts a lamp stands for: 1, or 5, 10, 20, 50, ... so about LAMPS_ABOUT are drawn.
  def scale
    return 1 unless scaled?

    @scale ||= begin
      share = hosts.fdiv(LAMPS_ABOUT)
      power = 10**Math.log10(share).floor
      [ 1, 2, 5, 10 ].map { |step| step * power }.find { |step| step >= share }
    end
  end

  # How many lamps a group has.
  def lamp_count(tier) = groups.fetch(tier).hosts.fdiv(scale).ceil

  # { tier or nil => [Lamp] }, worst host first and the silent last; empty when a lamp stands for many hosts.
  def lamps
    @lamps ||= scaled? ? {} : read_lamps.group_by(&:tier)
  end

  # The daily totals of the last DAYS days, oldest first.
  def days = @days ||= VulnerabilityDailyTotal.where(day: (today - DAYS)...today).order(:day).to_a

  private

  def read_lamps
    rank = "summaries.status_rank"
    HostComplianceSummary.from("host_compliance_summaries summaries").where("summaries.enrollment_state = 'active'")
                         .joins("JOIN hosts ON hosts.id = summaries.host_id").joins("LEFT JOIN host_liveness heard ON heard.host_id = summaries.host_id")
                         .order(Arel.sql("summaries.exposure_points DESC NULLS LAST, summaries.name_key, summaries.host_id")).limit(LAMPS_MAX)
                         .pluck("summaries.host_id", "hosts.name", "summaries.exposure_tier", Arel.sql(rank), Arel.sql("heard.last_seen_at"))
                         .map { |id, name, tier, status, seen| lamp(id, name, tier, status, seen) }
                         .partition(&:lit?).flatten
  end

  def lamp(host_id, name, tier, status, seen)
    silent = seen && status != FleetList::STATUS_RANKS.fetch("online") && seen < now - FleetList::SILENT_AFTER
    Lamp.new(host_id:, name:, tier:, silent_since: (seen if silent), unheard: seen.nil?)
  end
end
