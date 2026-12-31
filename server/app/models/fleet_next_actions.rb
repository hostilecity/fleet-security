# "Do next" on the overview (UX-OVERVIEW #541, FR-6.2): up to MAX actions in a published order, each with its hosts and what it clears.
#
# 1. A known exploited flaw, those with a fix first. 2. Overdue findings, while there are deadlines (SLA-POLICY #551). 3. Reboots that finish
# an update. 4. The update that clears the most findings. 5. Hosts silent for over a day. 6. Data out of date.
#
# What an action says is what it does. The update task covers every package of a host, on at most `limit` hosts (the setting in Settings:
# Tasks, never above 25; ADR 0014, ADR 0016). It is offered for the hosts that can take it: their agent supports and enables it
# (Host.takes_task_sql; on by default, off where the VM's own configuration or an older agent's default says so) and was heard from in the last day. The others are counted beside it. For
# more hosts than `limit`, or when none can take it, the action lists the hosts instead. Reboots, new kernels and silent hosts are
# listed: no task does those (DEC-14, DEC-16).
#
# The number of hosts is the list's behind the link, read at the same moment: from the summaries, or from the open findings through the
# index the quick wins are built with. The daily quick wins only choose which source packages to look at: the first few, and further down
# while the best of those clears less than the next one did at the build, so one that every host has installed since hides nothing. The
# findings a reboot or a new kernel clears are the daily build's.
#
# Two statements, the quick wins and their first packages, and at most six more: with known exploited hosts, their findings while they
# are at most `limit`, and beyond that which steps fix any and whether the list has changed since the build (the quick wins then name the
# packages); and packages further down.
class FleetNextActions
  MAX = 5
  # How far down the quick wins to look, a statement each; then all of them.
  LOOKED_AT = [ 3, 12 ].freeze
  RULES = { fix: %w[F1 F2], reboot: %w[K1], new_kernel: %w[K2] }.transform_values { |ids| ids.map { |id| VulnerabilityTriage::RULE_IDS.fetch(id) } }.freeze
  UPDATE = "apply_package_updates".freeze

  # kind: update (all packages of host_ids), package (hosts to update, more than one update takes or none that can take it; with a fix in
  # source, or for what is known exploited), flaw (known exploited, and no update to name: unranked, or no fix), reboot, new_kernel,
  # overdue, silent, or data. on: for overdue findings, the host with the most and how many (FleetDeadlines::Worst). filter: the host list's parameters. cves and sources: what is known exploited and where its fix is. left_silent and
  # left_out: hosts with the same fix waiting that are silent, or cannot take the update task. unfixed: on the first action for what is
  # known exploited, how many more hosts have such a flaw that nothing fixes yet; 0 when only the hosts an action is for have one, or
  # when they are too many to count; nil without one.
  Action = Data.define(:kind, :hosts, :host_ids, :filter, :known_exploited, :source, :sources, :cves, :findings, :most, :left_silent, :left_out, :unranked, :unfixed, :on) do
    def initialize(kind:, hosts: 0, host_ids: [], filter: {}, known_exploited: false, source: nil, sources: [], cves: [], findings: nil, most: false, left_silent: 0, left_out: 0, unranked: false, unfixed: nil, on: nil) = super

    # Whether any of its hosts can take the update task.
    def updatable? = kind == :update || (kind == :package && left_silent + left_out < hosts)
  end

  # The known exploited findings that count for a host's tier: all but the ignorable ones.
  KNOWN_EXPLOITED = <<~SQL.squish.freeze
    SELECT DISTINCT f.host_id, f.bucket_rule, f.last_source, k.cve_id, k.date_added, %{takes}, #{FleetList::SILENT}
      FROM host_compliance_summaries summaries
      JOIN hosts ON hosts.id = summaries.host_id
      JOIN vulnerability_findings f ON f.host_id = summaries.host_id AND f.state IN ('open', 'reopened') AND f.kev AND f.bucket <> #{VulnerabilityTriage::BUCKETS.fetch('ignorable')}
      JOIN advisories a ON a.id = f.advisory_id
      LEFT JOIN kev_entries k ON k.cve_id = ANY (#{AdvisoryCves.sql('a')})
     WHERE #{FleetList::SCORED} AND summaries.exposure_tier = 4
  SQL
  # Which steps fix a known exploited flaw anywhere, when there are too many hosts to list what each has: one pass, from CISA's list to the
  # findings by their advisory, so it reads the known exploited ones alone. NULL where there is none.
  STEPS = <<~SQL.squish.freeze
    WITH listed AS MATERIALIZED (#{VulnerabilityQuickWins::KNOWN_EXPLOITED})
    SELECT #{[ *RULES.values.map { |ids| "bool_or(f.bucket_rule IN (#{ids.join(', ')}))" }, "bool_or(f.bucket = #{VulnerabilityTriage::BUCKETS.fetch('attention')})", "bool_and(f.bucket_rule = #{VulnerabilityTriage::RULE_IDS.fetch('O1')}) FILTER (WHERE f.bucket <> #{VulnerabilityTriage::BUCKETS.fetch('ignorable')})" ].join(', ')}
      FROM listed JOIN vulnerability_findings f ON f.advisory_id = listed.id JOIN host_compliance_summaries summaries ON summaries.host_id = f.host_id
     WHERE f.state IN ('open', 'reopened') AND f.kev AND #{FleetList::SCORED} AND summaries.exposure_tier = 4
  SQL
  # By source and host first, so each host's own columns are read once for each. ready: heard from, and can take the update task.
  WAITING = <<~SQL.squish.freeze
    WITH waiting AS MATERIALIZED (
      SELECT f.last_source AS source, f.host_id, count(*) AS findings, count(*) FILTER (WHERE f.kev) AS known_exploited FROM vulnerability_findings f
       WHERE #{VulnerabilityQuickWins::WAITING} AND f.last_source = ANY (ARRAY[:sources]::varchar[]) GROUP BY f.last_source, f.host_id),
    states AS (
      SELECT waiting.*, #{FleetList::SILENT} AS silent, %{takes} AS takes
        FROM waiting JOIN host_compliance_summaries summaries ON summaries.host_id = waiting.host_id JOIN hosts ON hosts.id = waiting.host_id WHERE #{FleetList::SCORED})
    SELECT source, sum(findings)::bigint, count(*), sum(known_exploited)::bigint, array_to_json((array_agg(host_id))[1:#{TaskBatches::MAX_HOSTS}]),
           count(*) FILTER (WHERE takes AND NOT silent), COALESCE(sum(findings) FILTER (WHERE takes AND NOT silent), 0)::bigint,
           COALESCE(array_to_json((array_agg(host_id ORDER BY host_id) FILTER (WHERE takes AND NOT silent))[1:#{TaskBatches::MAX_HOSTS}]), '[]'), count(*) FILTER (WHERE silent)
      FROM states GROUP BY source
  SQL

  Exploited = Data.define(:host_id, :rule, :source, :cve_id, :listed_on, :takes, :silent) do
    def ready? = takes && !silent
  end
  # ready: how many of the hosts can take the update now, with their findings and ids.
  Waiting = Data.define(:source, :findings, :hosts, :known_exploited, :host_ids, :ready, :ready_findings, :ready_ids, :silent)

  attr_reader :limit

  # overview: its FleetOverview. freshness: DataFreshness. deadlines: FleetDeadlines. limit: the most hosts one update task takes.
  def initialize(overview:, freshness:, deadlines: FleetDeadlines.new, limit: TaskSettings.max_hosts_per_batch)
    @limit = limit
    @overview = overview
    @totals = overview.totals
    @freshness = freshness
    @deadlines = deadlines
  end

  def to_a
    @to_a ||= begin
      kernels = [ (new_kernel if @totals.new_kernel_hosts.positive?), (reboot if @totals.reboot_hosts.positive?) ].compact
      urgent, later = kernels.partition(&:known_exploited)
      first = [ known_exploited, *urgent ].compact
      first = first.empty? ? [ flaw_without_fix ].compact : [ first.first.with(unfixed:), *first.drop(1) ]
      NextActionOrder.sort([ *first, overdue, *later.select { |action| action.kind == :reboot }, quick_win(later), silent, data ].compact, &:known_exploited).first(MAX)
    end
  end

  # The first action when it is for something known exploited: the overview's strip has it (OVERVIEW-STRIP). And what follows it in "Do next".
  def urgent = to_a.first&.then { |action| action if action.known_exploited }
  def following = urgent ? to_a.drop(1) : to_a

  # Whether each known exploited flaw is under a control. Not known while the hosts wait to be checked against CISA's list as it is now:
  # above `limit` the flaws are looked up from that list, and one it has dropped would be missed.
  def controlled?
    return exploited.any? && exploited.all? { |finding| finding.rule == VulnerabilityTriage::RULE_IDS.fetch("O1") } unless many_exploited?

    steps[:controlled] == true && @freshness.signal(Signals::KEV).retriage.nil?
  end

  # How many known exploited hosts the urgent action does nothing for, beside those with no fix yet: where nothing has one, those under a
  # control. nil when they are too many to look at each.
  def beyond
    return if urgent.nil? || many_exploited?

    return @overview.known_exploited - unfixed.to_i if urgent.kind == :flaw

    rules = RULES.fetch({ update: :fix, package: :fix }.fetch(urgent.kind, urgent.kind))
    @overview.known_exploited - exploited.select { |finding| rules.include?(finding.rule) }.map(&:host_id).uniq.size - urgent.unfixed.to_i
  end

  # Whether the published order has overdue findings in it.
  def deadlines? = @deadlines.on?

  # Whether findings with a fix wait that no ranked package has: no build yet (a new server, an index an operator has to build), or they
  # came since. Those that a reboot or a new kernel clears are not an update's.
  def unranked? = to_a && waiting.empty? && @totals.fix > built("reboot").to_i + built("kernel_install").to_i

  # The known exploited findings behind the overview's strip: read only while at most `limit` hosts have any.
  def exploited
    @exploited ||= if @overview.known_exploited.between?(1, limit)
      read(KNOWN_EXPLOITED).map { |host_id, rule, source, cve_id, listed_on, takes, silent| Exploited.new(host_id:, rule:, source:, cve_id:, listed_on: listed_on&.to_date, takes:, silent:) }
    else
      []
    end
  end

  # Whether every known exploited flaw in the first group came onto CISA's list on this day or later.
  def exploited_since?(date) = exploited.any? && exploited.all? { |finding| finding.listed_on && finding.listed_on >= date }

  # When the findings that kernels clear were counted.
  def built_at = quick_wins.map(&:built_at).max

  private

  def read(sql, **binds)
    sql = sql.sub("%{takes}") { Host.takes_task_sql(TaskCatalog.current.entry(UPDATE)) }
    ApplicationRecord.connection.select_rows(ApplicationRecord.sanitize_sql_array([ sql, { silent_since: @overview.now - FleetList::SILENT_AFTER, **binds } ]))
  end

  def many_exploited? = @overview.known_exploited > limit

  # One action for the hosts whose fix an update brings. On more hosts than one update covers, one for the package most of them wait for.
  def known_exploited
    return widest_known_exploited if many_exploited?

    fixes = exploited.select { |finding| RULES[:fix].include?(finding.rule) }
    return if fixes.empty?

    @covered = fixes.map(&:host_id).uniq.sort
    ready = fixes.select(&:ready?)
    silent = fixes.select(&:silent).map(&:host_id).uniq.size
    ids = ready.map(&:host_id).uniq.sort
    named = ready.presence || fixes
    Action.new(kind: ready.any? ? :update : :package, hosts: ready.any? ? ids.size : @covered.size, host_ids: ids, filter: { fix: FleetList::EXPLOITED }, known_exploited: true,
               sources: named.filter_map(&:source).uniq.sort, cves: named.filter_map(&:cve_id).uniq.sort, left_silent: silent, left_out: @covered.size - ids.size - silent)
  end

  def widest_known_exploited
    found = known_exploited_packages
    return (flaw(unranked: true) if steps[:fix]) if found.nil? || newly_listed?

    @named = found.first.source
    package(found.first, known_exploited: true, sources: found.map(&:source))
  end

  # Whether CISA's list has changed what hosts show since the packages were ranked: those named then may not be the ones that matter now.
  def newly_listed? = VulnerabilityQuickWins.known_exploited_changed?(built_at)

  # The packages with a fix for what is known exploited, by hosts; nil when the quick wins name none that still waits.
  def known_exploited_packages
    [ LOOKED_AT.first, upgrades.size ].each do |count|
      waiting!((upgrades.first(LOOKED_AT.first) + upgrades.select { |upgrade| upgrade.known_exploited.positive? }.sort_by { |upgrade| [ -upgrade.hosts, upgrade.source ] }.first(count)).map(&:source))
      found = waiting.values.select { |package| package.known_exploited.positive? }.sort_by { |package| [ -package.hosts, package.source ] }
      return found if found.any?
    end
    nil
  end

  # What is known exploited where no update, reboot or kernel fixes it. Not while each is under a control.
  def flaw_without_fix = (flaw if unfixed)

  def unfixed
    return (0 if steps[:attention]) if many_exploited?

    attention = exploited.select { |finding| VulnerabilityTriage::RULES.fetch(VulnerabilityTriage.rule_for(finding.rule)) == "attention" }
    (attention.map(&:host_id) - exploited.select { |finding| RULES.values.flatten.include?(finding.rule) }.map(&:host_id)).uniq.size if attention.any?
  end

  def flaw(unranked: false) = Action.new(kind: :flaw, hosts: @overview.known_exploited, filter: { vulns: "known_exploited" }, known_exploited: true, unranked:)

  # { fix, reboot, new_kernel, attention => whether a known exploited flaw is there; controlled => whether each is under a control }.
  def steps = @steps ||= [ *RULES.keys, :attention, :controlled ].zip(read(STEPS, prefixes: Ecosystems::ADVISORY_PREFIXES).first).to_h

  def reboot = Action.new(kind: :reboot, hosts: @totals.reboot_hosts, filter: { vulns: "reboot" }, findings: built("reboot"), known_exploited: exploited_by?(:reboot))
  def new_kernel = Action.new(kind: :new_kernel, hosts: @totals.new_kernel_hosts, filter: { vulns: "new_kernel" }, findings: built("kernel_install"), known_exploited: exploited_by?(:new_kernel))
  def exploited_by?(step) = many_exploited? ? steps[step] : exploited.any? { |finding| RULES[step].include?(finding.rule) }

  # The update that clears the most: a source package's, or the new kernels'. Not one the first action has done already.
  def quick_win(kernels)
    kernel = kernels.find { |action| action.kind == :new_kernel }
    best = largest_waiting
    return kernel&.with(most: true) if kernel && kernel.findings.to_i > waiting.values.map(&:findings).max.to_i

    package(best, most: waiting.values.all? { |package| package.findings <= best.findings }) if best
  end

  # Looks down the quick wins until none further down can clear more: each cleared at most its figure at the build.
  def largest_waiting
    [ *LOOKED_AT, upgrades.size ].each do |count|
      waiting!(upgrades.first(count).map(&:source))
      best = waiting.values.reject { |package| package.source == @named || (package.hosts <= limit && (package.host_ids - @covered.to_a).empty?) }.min_by { |package| [ -package.findings, package.source ] }
      further = upgrades[count]
      return best if further.nil? || (best && best.findings >= further.findings)
    end
  end

  # The hosts that can take it when one update takes them all, or the list of all that wait. How much an update clears is said of the
  # hosts it is for, so "more than any other" only when that is all of them.
  def package(waiting, known_exploited: false, sources: [], most: false)
    update = waiting.ready.between?(1, limit)
    rest = waiting.hosts - waiting.ready
    Action.new(kind: update ? :update : :package, hosts: update ? waiting.ready : waiting.hosts, host_ids: update ? waiting.ready_ids : [], filter: { fix: waiting.source }, known_exploited:,
               source: waiting.source, sources:, findings: update ? waiting.ready_findings : waiting.findings, most: most && (!update || rest.zero?), left_silent: waiting.silent, left_out: rest - waiting.silent)
  end

  # Not while the hosts are worked out by a new policy: a part of them is no count of the fleet.
  def overdue
    return unless @deadlines.counted? && @deadlines.totals.overdue.positive?

    Action.new(kind: :overdue, hosts: @deadlines.totals.hosts_overdue, findings: @deadlines.totals.overdue, filter: { deadline: "overdue" }, on: @deadlines.worst)
  end

  def silent = (Action.new(kind: :silent, hosts: @totals.silent, filter: { silent: "day" }) if @totals.silent.positive?)
  def data = (Action.new(kind: :data) unless @freshness.current?)

  def quick_wins = @quick_wins ||= VulnerabilityQuickWin.order(:kind, :position).to_a
  def built(kind) = quick_wins.find { |win| win.kind == kind }&.findings

  # The source packages of the quick wins, most findings first, over every distribution: updating one is the same work on each.
  Upgrade = Data.define(:source, :findings, :hosts, :known_exploited)
  def upgrades
    @upgrades ||= quick_wins.select { |win| win.kind == "upgrade" }.group_by(&:source).map do |source, wins|
      Upgrade.new(source:, findings: wins.sum(&:findings), hosts: wins.sum(&:hosts), known_exploited: wins.sum { |win| win.known_exploited.to_i })
    end.sort_by { |upgrade| [ -upgrade.findings, upgrade.source ] }
  end

  # { source => Waiting } of the sources read so far that still have a finding waiting.
  def waiting = @waiting ||= {}

  # Reads the sources not read yet.
  def waiting!(sources)
    @looked_at ||= []
    sources = sources.uniq - @looked_at
    return if sources.empty?

    @looked_at += sources
    read(WAITING, sources:, profiles: VulnerabilityQuickWins::PROFILES).each do |source, findings, hosts, kev, ids, ready, ready_findings, ready_ids, silent|
      waiting[source] = Waiting.new(source:, findings:, hosts:, known_exploited: kev, host_ids: JSON.parse(ids), ready:, ready_findings:, ready_ids: JSON.parse(ready_ids), silent:)
    end
  end
end
