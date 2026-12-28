# "Do next" on the overview (UX-OVERVIEW #541, FR-6.2): up to MAX actions in a published order, each with its hosts and what it clears.
#
# 1. A known exploited flaw with a fix. 2. Overdue findings: none until deadlines exist (SLA-POLICY). 3. Reboots that finish an
# update. 4. The update that clears the most findings. 5. Hosts silent for over a day. 6. Data out of date.
#
# What an action says is what it does. The update task covers every package of a host, on at most `limit` hosts (the setting in Settings:
# Tasks, never above 25; ADR 0014, ADR 0016), so an action for that many hosts or fewer updates them all, and one for more lists them. Reboots, new kernels and silent
# hosts are listed: no task does those (DEC-14, DEC-16).
#
# The number of hosts is the list's behind the link, read at the same moment: from the summaries, or from the open findings through the
# index the quick wins are built with. The daily quick wins only choose which source packages to look at, so one that every host has
# installed since is not shown. The findings a reboot or a new kernel clears are the daily build's.
#
# At most three statements: the known exploited findings of the hosts that have any, when they are at most `limit` (beyond, the quick
# wins name the packages); the quick wins; and the hosts and findings of the packages they name.
class FleetNextActions
  MAX = 5
  # Quick wins looked at again, so the largest is still named when hosts have taken the first since the build.
  LOOKED_AT = 3
  RULES = { fix: %w[F1 F2], reboot: %w[K1], new_kernel: %w[K2] }.transform_values { |ids| ids.map { |id| VulnerabilityTriage::RULE_IDS.fetch(id) } }.freeze

  # kind: update (all packages of host_ids), package (hosts with a fix in source, too many to update at once), reboot, new_kernel,
  # silent, or data. filter: the host list's parameters. cves and sources: what is known exploited and where its fix is.
  Action = Data.define(:kind, :hosts, :host_ids, :filter, :known_exploited, :source, :sources, :cves, :findings, :most) do
    def initialize(kind:, hosts: 0, host_ids: [], filter: {}, known_exploited: false, source: nil, sources: [], cves: [], findings: nil, most: false) = super
  end

  # The known exploited findings that count for a host's tier: all but the ignorable ones.
  KNOWN_EXPLOITED = <<~SQL.squish.freeze
    SELECT DISTINCT f.host_id, f.bucket_rule, f.last_source, k.cve_id, k.date_added
      FROM host_compliance_summaries s
      JOIN vulnerability_findings f ON f.host_id = s.host_id AND f.state IN ('open', 'reopened') AND f.kev AND f.bucket <> #{VulnerabilityTriage::BUCKETS.fetch('ignorable')}
      JOIN advisories a ON a.id = f.advisory_id
      LEFT JOIN kev_entries k ON k.cve_id = ANY (#{AdvisoryCves.sql('a')})
     WHERE s.enrollment_state = 'active' AND s.exposure_tier = 4
  SQL
  WAITING = <<~SQL.squish.freeze
    SELECT f.last_source, count(*), count(DISTINCT f.host_id), count(*) FILTER (WHERE f.kev), array_to_json((array_agg(DISTINCT f.host_id))[1:#{TaskBatches::MAX_HOSTS}])
      FROM vulnerability_findings f
      JOIN host_compliance_summaries summaries ON summaries.host_id = f.host_id
     WHERE #{VulnerabilityQuickWins::WAITING} AND f.last_source = ANY (ARRAY[:sources]::varchar[]) AND #{FleetList::SCORED}
     GROUP BY f.last_source
  SQL

  Exploited = Data.define(:host_id, :rule, :source, :cve_id, :listed_on)
  Waiting = Data.define(:source, :findings, :hosts, :known_exploited, :host_ids)

  attr_reader :limit

  # overview: its FleetOverview. freshness: DataFreshness. limit: the most hosts one update task takes.
  def initialize(overview:, freshness:, limit: TaskSettings.max_hosts_per_batch)
    @limit = limit
    @overview = overview
    @totals = overview.totals
    @freshness = freshness
  end

  def to_a
    @to_a ||= begin
      kernels = [ (new_kernel if @totals.new_kernel_hosts.positive?), (reboot if @totals.reboot_hosts.positive?) ].compact
      urgent, later = kernels.partition(&:known_exploited)
      [ *known_exploited, *urgent, *later.select { |action| action.kind == :reboot }, quick_win(later), silent, data ].compact.first(MAX)
    end
  end

  def any? = to_a.any?

  # The known exploited findings behind the panel's first group: read only while at most `limit` hosts have any.
  def exploited
    @exploited ||= if @overview.known_exploited.between?(1, limit)
      FleetNextActions.select(KNOWN_EXPLOITED).map { |host_id, rule, source, cve_id, listed_on| Exploited.new(host_id:, rule:, source:, cve_id:, listed_on: listed_on&.to_date) }
    else
      []
    end
  end

  # Whether every known exploited flaw in the first group came onto CISA's list on this day or later.
  def exploited_since?(date) = exploited.any? && exploited.all? { |finding| finding.listed_on && finding.listed_on >= date }

  # When the findings that kernels clear were counted.
  def built_at = quick_wins.map(&:built_at).max

  def self.select(sql, **binds) = ApplicationRecord.connection.select_rows(ApplicationRecord.sanitize_sql_array([ sql, binds ]))

  private

  # One action for the hosts whose fix an update brings. On more hosts than one update covers, one for the package most of them wait for.
  def known_exploited
    return [ widest_known_exploited ].compact if @overview.known_exploited > limit

    fixes = exploited.select { |finding| RULES[:fix].include?(finding.rule) }
    return [] if fixes.empty?

    ids = fixes.map(&:host_id).uniq.sort
    @updated = ids
    [ Action.new(kind: :update, hosts: ids.size, host_ids: ids, known_exploited: true, sources: fixes.filter_map(&:source).uniq.sort, cves: fixes.filter_map(&:cve_id).uniq.sort) ]
  end

  def widest_known_exploited
    found = waiting.values.select { |package| package.known_exploited.positive? }.sort_by { |package| [ -package.hosts, package.source ] }
    return if found.empty?

    @named = found.first.source
    package(found.first, known_exploited: true, sources: found.map(&:source))
  end

  def reboot = Action.new(kind: :reboot, hosts: @totals.reboot_hosts, filter: { vulns: "reboot" }, findings: built("reboot"), known_exploited: exploited_by?(:reboot))
  def new_kernel = Action.new(kind: :new_kernel, hosts: @totals.new_kernel_hosts, filter: { vulns: "new_kernel" }, findings: built("kernel_install"), known_exploited: exploited_by?(:new_kernel))
  def exploited_by?(step) = exploited.any? { |finding| RULES[step].include?(finding.rule) }

  # The update that clears the most: a source package's, or the new kernels'. Not one the first action has done already.
  def quick_win(kernels)
    kernel = kernels.find { |action| action.kind == :new_kernel }
    left = waiting.values.reject { |package| package.source == @named || (package.hosts <= limit && (package.host_ids - @updated.to_a).empty?) }
    best = left.min_by { |package| [ -package.findings, package.source ] }
    most = best && waiting.values.all? { |package| package.findings <= best.findings }
    return kernel&.with(most: true) if kernel && kernel.findings.to_i > waiting.values.map(&:findings).max.to_i

    package(best, most:) if best
  end

  def package(waiting, known_exploited: false, sources: [], most: false)
    small = waiting.hosts <= limit
    Action.new(kind: small ? :update : :package, hosts: waiting.hosts, host_ids: small ? waiting.host_ids : [], filter: { fix: waiting.source }, known_exploited:, source: waiting.source,
               sources:, findings: waiting.findings, most:)
  end

  def silent = (Action.new(kind: :silent, hosts: @totals.silent, filter: { silent: "day" }) if @totals.silent.positive?)
  def data = (Action.new(kind: :data) unless @freshness.current?)

  def quick_wins = @quick_wins ||= VulnerabilityQuickWin.order(:kind, :position).to_a
  def built(kind) = quick_wins.find { |win| win.kind == kind }&.findings

  # { source => Waiting } for the source packages the quick wins put first, over every distribution: updating one is the same work on each.
  def waiting
    @waiting ||= begin
      upgrades = quick_wins.select { |win| win.kind == "upgrade" }.group_by(&:source)
      sources = upgrades.sort_by { |source, wins| [ -wins.sum(&:findings), source ] }.first(LOOKED_AT).map(&:first)
      if @overview.known_exploited > limit
        sources |= upgrades.select { |_, wins| wins.sum { |win| win.known_exploited.to_i }.positive? }.sort_by { |source, wins| [ -wins.sum(&:hosts), source ] }.first(LOOKED_AT).map(&:first)
      end
      rows = sources.empty? ? [] : FleetNextActions.select(WAITING, sources:, profiles: VulnerabilityQuickWins::PROFILES)
      rows.to_h { |source, findings, hosts, kev, ids| [ source, Waiting.new(source:, findings:, hosts:, known_exploited: kev, host_ids: JSON.parse(ids)) ] }
    end
  end
end
