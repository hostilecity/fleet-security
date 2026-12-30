# The fleet list and its counts (FR-1.5, FR-6.2, P1-D02, UX-FLEET #542). Built from query parameters so every view is linkable:
# q (name or hostname), tag, status, distribution (UB-DASH #392), baseline (UB-DEVIATIONS #388), recovery (#232), exposure, findings and
# work (VT-SCORES #262, #335, #541), restarts (#251), terminated (#343), fix and silent (#541), sort, dir, and a keyset cursor, after or
# before (#193). vulns, one parameter for what exposure, findings and work are now, is still read, for the links that have it. Retired
# hosts are never listed or counted. A page is PER_PAGE rows read in index order after the cursor host (KeysetPage), from each host's
# HostComplianceSummary, which carries the sort keys, the distribution, and FleetCompliance's counts, so the
# list costs the same whatever the fleet size; the counts are one more query over the summaries.
class FleetList
  # As many as one task takes (TaskBatches::MAX_HOSTS), so a whole page can be ticked for one.
  PER_PAGE = 25

  # Display statuses: liveness for active hosts, enrollment state otherwise (FR-1.1, FR-1.4). Their order is the status
  # sort's, the summary's status_rank (db/functions/host_compliance_summaries_sync_v01.sql).
  STATUSES = {
    "online" => "Online",
    "stale" => "Stale",
    "offline" => "Offline",
    "awaiting" => "Awaiting first contact",
    "pending" => "Pending enrollment",
    "revoked" => "Credential revoked"
  }.freeze
  STATUS_RANKS = STATUSES.keys.each_with_index.to_h.freeze

  IN_FLEET = "summaries.enrollment_state <> 'retired'".freeze
  # The host's heartbeat state, for the "last seen" sort (#192). LEFT: a host awaiting first contact has none. The
  # planner drops the join from every query that does not read it.
  LIVENESS = "LEFT JOIN host_liveness liveness ON liveness.host_id = hosts.id".freeze

  # Each sort's key and whether it can be NULL (sorted last in either direction); ties go by name, then id. Every key
  # but last seen has an index on host_compliance_summaries in each direction. Last seen sorts the filtered fleet by
  # host_liveness.last_seen_at, which changes on every heartbeat: an index on it would make every heartbeat a
  # non-HOT update with two index entries, so it has none (ADR 0029).
  SORTS = {
    "name" => [ "summaries.name_key", false ],
    "status" => [ "summaries.status_rank", false ],
    "last_seen" => [ "liveness.last_seen_at", true ],
    "hostname" => [ "summaries.hostname", false ],
    # UB-DASH (#392): by the distribution's display name, then host name, as the approved mockup fleet.html says (review
    # of #437): "Debian 13", "Not reported", "Ubuntu 26.04 LTS", "Ubuntu 26.10: not in the fleet profile", in byte order
    # (the column is collated "C"), read in the indexes host_compliance_summaries_distribution_name and _desc. Never
    # NULL (host_distribution_name). It replaced the operating system sort.
    "distribution" => [ "summaries.distribution_name", false ],
    # Numeric by release (0.10.0 after 0.9.0), pre-release and build suffixes ignored (review of #53).
    "agent" => [ "summaries.agent_key", true ],
    # By the tag list as displayed (in entry order); hosts without tags sort last in either direction.
    "tags" => [ "summaries.tags_key", true ],
    # The two compliance columns (P2-D05, owner decision Q8). Hosts that are not active or not evaluated sort last in
    # either direction, so they are never taken for 0% or for no findings.
    "cis" => [ "summaries.fleet_cis_key", true ],
    "vulns" => [ "summaries.fleet_vulns_key", true ]
  }.freeze
  # Exposure and Work (VT-SCORES #262, VT-D06, owner decision 19), highest first only: by tier, then points (so one
  # known exploited host always ranks above any number of medium findings, S6), or by work items; then name. Hosts not
  # active or not scored (not evaluated, or not triaged yet) are NULL and sort last. Each is one index on the summaries
  # (host_compliance_summaries_exposure and _work), read in order.
  ACTIVE_KEY = "CASE WHEN summaries.enrollment_state::text = 'active'::text THEN %s END".freeze
  RANKED = {
    "exposure" => [ format(ACTIVE_KEY, "summaries.exposure_tier"), format(ACTIVE_KEY, "summaries.exposure_points") ],
    "work" => [ format(ACTIVE_KEY, "summaries.work_items") ]
  }.freeze

  # Highest exposure first, unless asked otherwise (the approved mockup): the hosts to act on lead the list.
  DEFAULT_SORT = "exposure".freeze

  # The exposure, findings and work filters (VT-D06), from each host's summary, never from the findings (ADR 0026). A tier, a kernel
  # step and nothing to install: scored hosts (evaluated, every open finding triaged). A bucket or a severity (#335, moved here
  # from the Compliance page): active hosts whose summary counts an open finding in it, as the Findings page's bucket strip
  # and severity line count them, so a host not evaluated now is listed for the findings kept from its last evaluation
  # and a host never evaluated is in none of them. Not evaluated: active hosts matching could not evaluate now.
  SCORED = "summaries.enrollment_state = 'active' AND summaries.exposure_tier IS NOT NULL".freeze
  ACTIVE = "summaries.enrollment_state = 'active'".freeze
  UNSCORED = "#{ACTIVE} AND summaries.exposure_tier IS NULL".freeze
  NOT_EVALUATED = "#{ACTIVE} AND NOT summaries.vuln_evaluated".freeze
  ACT_FIRST = "#{SCORED} AND summaries.exposure_tier >= 3".freeze
  REBOOT_WAITING = "#{SCORED} AND summaries.work_reboot".freeze
  TIER_FILTERS = { "exposed_no_fix" => 3, "fixes_waiting" => 2, "low_exposure" => 1, "minimal_exposure" => 0 }.to_h do |key, tier|
    [ key, [ VulnerabilityExposure::TIERS.fetch(tier), "#{SCORED} AND summaries.exposure_tier = #{tier}" ] ]
  end.freeze
  EXPOSURE_FILTERS = {
    "act_first" => [ "Known exploited, or exposed with no fix", ACT_FIRST ],
    "known_exploited" => [ "Known exploited", "#{SCORED} AND summaries.exposure_tier = 4" ],
    **TIER_FILTERS,
    "no_exposure" => [ "Not evaluated or not triaged yet", UNSCORED ],
    "not_evaluated" => [ "Not evaluated", NOT_EVALUATED ]
  }.freeze
  BUCKET_FILTERS = FleetCompliance::BUCKETS.to_h do |bucket, column|
    [ bucket, [ VulnerabilityTriage::BUCKET_NAMES.fetch(bucket), "#{ACTIVE} AND summaries.#{column} > 0" ] ]
  end.freeze
  SEVERITY_FILTERS = FleetCompliance::VULN_SEVERITIES.to_h do |s|
    [ s, [ s == "unknown" ? "Unknown severity" : "#{s.capitalize} severity", "#{ACTIVE} AND summaries.vuln_#{s} > 0" ] ]
  end.freeze
  FINDINGS_FILTERS = { **BUCKET_FILTERS, **SEVERITY_FILTERS }.freeze
  WORK_FILTERS = {
    "nothing_to_install" => [ "Nothing to install", "#{SCORED} AND summaries.work_items = 0" ],
    "reboot" => [ "Reboot waiting", REBOOT_WAITING ],
    "new_kernel" => [ "New kernel waiting", "#{SCORED} AND summaries.work_kernel_install" ]
  }.freeze
  # Every value of the vulns parameter, and the filter each belongs to now.
  VULN_FILTERS = { **EXPOSURE_FILTERS, **FINDINGS_FILTERS, **WORK_FILTERS }.freeze
  # "Nothing to install" is claimed only where the cell says it: not on a host whose package report is older than the
  # badge setting, which reads "Not known" (review of #305, S6).
  FRESH_REPORT = "EXISTS (SELECT 1 FROM host_package_sets p WHERE p.host_id = summaries.host_id AND p.received_at >= ?)".freeze

  # Nor where the agent could not tell whether a reboot is required, which reads "Not known" too (#503; a partial index
  # holds those hosts).
  REBOOT_KNOWN = "NOT EXISTS (SELECT 1 FROM host_applicability a WHERE a.host_id = summaries.host_id AND a.reboot_unknown_reason IS NOT NULL)".freeze

  # The Baseline filter (UB-DEVIATIONS #388, approved mockup ubuntu/fleet.html): active hosts with any deviation code, "not
  # known" included, and those outside the fleet profile; not a host whose only note is vendor_packages_untracked. The
  # partial index host_compliance_summaries_baseline, in name order.
  BASELINE_FILTERS = { "deviates" => "Deviates or not known" }.freeze
  OFF_BASELINE = "#{ACTIVE} AND summaries.baseline_state > 0".freeze

  COLUMNS = [ "summaries.baseline_state", "hosts.*", *FleetCompliance::DISTRIBUTION_COLUMNS, *FleetCompliance::COLUMNS,
              *FleetCompliance::EXCEPTED.map { |column| "summaries.#{column}" } ].freeze

  # The recovery-mode filter (#232): active hosts that have sent a heartbeat and do not report recovery mode as set up
  # (Host#recovery_mode_coverage :not_set_up, :unchecked, or :not_reported). Matches the partial index
  # index_hosts_without_recovery_mode, so it reads only those hosts.
  RECOVERY_FILTERS = { "missing" => "Not set up" }.freeze
  WITHOUT_RECOVERY_MODE = "hosts.enrollment_state = 'active' AND hosts.first_seen_at IS NOT NULL AND hosts.agent_recovery_coverage IS DISTINCT FROM 'set_up'".freeze

  # The restart-loop filter (#251): hosts whose agent systemd restarted more than the restart-loop limit within its
  # window (config.x.restart_loop, 3 times in 24 hours by default). agent_restart_loop_at is the (limit + 1)th newest
  # restart, within the window exactly when there were more than limit; it is the partial index index_hosts_restart_loops,
  # so the page reads only the hosts that loop, whatever the fleet's size (review of #307, S1). The array condition is
  # the same rule read from agent_recent_restarts, for a host whose column was stored under a higher limit; after
  # lowering FLEET_RESTART_LOOP_RESTARTS, `bin/rails restart_loops:refresh` (Host.refresh_restart_loops!) stores it again.
  RESTART_FILTERS = %w[loop].freeze
  RESTART_LOOP = "hosts.agent_restart_loop_at >= :since AND hosts.agent_recent_restarts[:position] >= :since".freeze

  # The "Likely terminated" filter (#343): active hosts offline for longer than the setting (LikelyTerminated). Its ids
  # come from the partial index host_compliance_summaries_likely_terminated first (LikelyTerminated::FILTER_SQL), so a
  # page reads only the flagged hosts, whatever the sort. Ignored while the flag is off (the setting is 0).
  TERMINATED_FILTERS = %w[likely].freeze
  # The Agent and Agent health fields each stand for more than one parameter; these are their values for the others.
  STATUS_TERMINATED = "likely_terminated".freeze
  HEALTH = { "restarts" => { restarts: "loop" }, "recovery" => { recovery: "missing" } }.freeze

  # UX-OVERVIEW (#541), from the overview's actions. fix: the hosts with a fix waiting in one source package, for the findings the quick
  # wins count (rules F1 and F2), or, with EXPLOITED for its name, which no source package can have, the known exploited hosts with such a
  # finding known exploited, whatever its package. silent: active hosts not heard from for over a day, whatever their status is called (the thresholds
  # are settings); an online host was heard from within a day at most, so only the others' heartbeats are read
  # (STATUS_RANKS: 1 is stale, 2 offline).
  FIX_FORMAT = /\A[A-Za-z0-9][A-Za-z0-9+._-]{0,127}\z/
  EXPLOITED = "known_exploited".freeze
  EXPLOITED_FIX = "#{SCORED} AND summaries.exposure_tier = 4 AND EXISTS (SELECT 1 FROM vulnerability_findings f WHERE f.host_id = summaries.host_id " \
                  "AND f.state IN ('open', 'reopened') AND f.kev AND f.bucket_rule IN (:rules))".freeze
  # or_not_evaluated (UX-FLEET #542): those and the hosts with no tier, in two groups, the silent first.
  SILENT_OR_NOT_EVALUATED = "or_not_evaluated".freeze
  SILENT_FILTERS = { "day" => "Silent for over a day", SILENT_OR_NOT_EVALUATED => "Silent for over a day, or not evaluated" }.freeze
  SILENT_AFTER = 1.day
  SILENT = "#{ACTIVE} AND summaries.status_rank IN (1, 2) " \
           "AND EXISTS (SELECT 1 FROM host_liveness heard WHERE heard.host_id = summaries.host_id AND heard.last_seen_at < :silent_since)".freeze
  # The ids first (an InitPlan, run once), then their rows by primary key, as LikelyTerminated::FILTER_SQL and for the same reason: the
  # two groups lead the order, which no index has, so a page after the first walked a whole index once for each part of its boundary
  # (346 ms at 10,000 hosts, against 52). A union rather than SILENT, whose subquery made the planner expect so much that it compiled
  # the statement first (4 s).
  UNHEARD = "summaries.host_id = ANY (ARRAY(" \
            "SELECT quiet.host_id FROM host_compliance_summaries quiet JOIN host_liveness heard ON heard.host_id = quiet.host_id " \
            "WHERE quiet.enrollment_state = 'active' AND quiet.status_rank IN (1, 2) AND heard.last_seen_at < :silent_since " \
            "UNION SELECT summaries.host_id FROM host_compliance_summaries summaries WHERE #{UNSCORED}))".freeze

  # SLA-POLICY (#551), while there are deadlines: the hosts behind the overview's counts. Overdue also on old data; not known is every
  # host with a finding whose deadline cannot be relied on (Deadlines::Totals), which can be overdue on others.
  # no_data: those of them behind "hosts without recent data"; only linked to, so the Filter form has it only while it is on.
  NO_DATA = "no_data".freeze
  DEADLINE_FILTERS = { "overdue" => "Overdue", "unknown" => "Not known", NO_DATA => "Not known, no recent data" }.freeze
  OVERDUE = "#{ACTIVE} AND summaries.host_id = ANY (ARRAY(SELECT late.host_id FROM host_deadlines late WHERE late.policy_id = :policy AND (late.overdue > 0 OR late.next_due_at < :now)))".freeze
  DEADLINE_UNKNOWN = "summaries.host_id = ANY (ARRAY(#{Deadlines::Totals::UNKNOWN_HOSTS}))".freeze
  DEADLINE_NO_DATA = "summaries.host_id = ANY (ARRAY(#{Deadlines::Totals::NO_DATA_HOSTS}))".freeze

  FILTERS = %i[q exposure status terminated findings deadline work distribution baseline tag restarts recovery fix silent].freeze
  # The query parameters of a list: an old link to the front page with any of them is one to the list.
  PARAMS = [ *FILTERS, :vulns, :health, :sort, :dir, :after, :before ].freeze
  # A saved view's: what the list shows, never a page of it.
  VIEW_PARAMS = (PARAMS - %i[after before]).freeze

  # The views every operator has, as the tabs show them: name and parameters. Their counts are Counts.
  VIEWS = {
    all: [ "All hosts", {} ],
    act_first: [ "Act first", { exposure: "act_first" } ],
    reboot: [ "Reboot waiting", { work: "reboot" } ],
    unheard: [ "Silent or not evaluated", { silent: SILENT_OR_NOT_EVALUATED } ]
  }.freeze

  attr_reader(*FILTERS, :sort, :direction, :now)

  def initialize(params = {})
    @now = Time.current
    @q = params[:q].to_s.strip.first(100).presence
    @tag = params[:tag].present? ? Host.normalize_tag(params[:tag]) : nil
    @status = params[:status].presence_in(STATUSES.keys)
    @distribution = FleetDistributions.parse(params[:distribution])
    @baseline = params[:baseline].presence_in(BASELINE_FILTERS.keys)
    { exposure: EXPOSURE_FILTERS, findings: FINDINGS_FILTERS, work: WORK_FILTERS }.each do |name, values|
      instance_variable_set(:"@#{name}", params[name].presence_in(values.keys) || params[:vulns].presence_in(values.keys))
    end
    health = HEALTH.fetch(params[:health].to_s, {})
    @recovery = (health[:recovery] || params[:recovery]).presence_in(RECOVERY_FILTERS.keys)
    @restarts = (health[:restarts] || params[:restarts]).presence_in(RESTART_FILTERS)
    @terminated_asked = params[:terminated].presence_in(TERMINATED_FILTERS) || (TERMINATED_FILTERS.first if params[:status] == STATUS_TERMINATED)
    @terminated_cutoff = @terminated_asked && LikelyTerminated.cutoff(now:)
    @terminated = @terminated_cutoff && @terminated_asked
    @fix = params[:fix].to_s.match?(FIX_FORMAT) ? params[:fix] : nil
    @deadline = params[:deadline].presence_in(DEADLINE_FILTERS.keys)
    @silent = params[:silent].presence_in(SILENT_FILTERS.keys)
    read_sort(params)
    @cursor = KeysetPage.cursor(params)
  end

  # "vulns-desc" is a sort and its direction in one value, for the Sort by field.
  def read_sort(params)
    name, descending = params[:sort].to_s.then { |sort| [ sort.delete_suffix("-desc"), sort.end_with?("-desc") ] }
    # A link with a direction and no sort is from when the list was by name.
    @sort = SORTS.key?(name) || RANKED.key?(name) ? name : (params[:dir].present? && name.empty? ? "name" : DEFAULT_SORT)
    @direction = RANKED.key?(@sort) || descending || params[:dir] == "desc" ? "desc" : "asc"
  end
  private :read_sort

  # The parameters in a list's query string that a form sent back. What is not one string is left out, and so is a string that is not a
  # query at all.
  def self.parse(query)
    Rack::Utils.parse_query(query.to_s).select { |_, value| value.is_a?(String) && value.valid_encoding? }.with_indifferent_access
  rescue ArgumentError, RangeError
    {}.with_indifferent_access
  end

  # Whether the list was asked for likely terminated hosts while that flag is off, so it shows every host instead.
  def terminated_off? = @terminated_asked.present? && terminated.nil?

  # Whether the list was asked for by deadline while there are none. It lists no host then: every host would read as overdue.
  def deadlines_off? = !deadline.nil? && deadline_policy.nil?

  # The deadlines in force, or nil.
  def deadline_policy
    return @deadline_policy if defined?(@deadline_policy)

    @deadline_policy = DeadlinePolicy.current
  end

  # { host id => overdue findings } of this page's hosts that have any.
  def overdue
    @overdue ||= deadline_policy ? HostDeadlines.overdue(hosts.map(&:id), deadline_policy, now:) : {}
  end

  def exploited_fix? = fix == EXPLOITED

  def self.base_scope = Host.in_fleet.joins(FleetCompliance::SUMMARIES).joins(LIVENESS).where(IN_FLEET).select(*COLUMNS)

  # The fleet in the filters, unordered.
  def scope
    scope = self.class.base_scope
    scope = scope.where("hosts.name ILIKE :p OR hosts.hostname ILIKE :p", p: "%#{Host.sanitize_sql_like(q)}%") if q
    scope = scope.tagged(tag) if tag
    scope = scope.where(WITHOUT_RECOVERY_MODE) if recovery
    scope = scope.where(RESTART_LOOP, since: now - Rollouts.restart_loop.window, position: Rollouts.restart_loop.limit + 1) if restarts
    summary_filters(scope)
  end

  # The filters that read the summaries alone.
  def summary_filters(scope)
    scope = scope.where(summaries: { status_rank: STATUS_RANKS.fetch(status) }) if status
    scope = scope.where(FleetDistributions.condition(distribution)) if distribution
    scope = scope.where(OFF_BASELINE) if baseline
    [ exposure, findings, work ].compact.each { |value| scope = scope.where(VULN_FILTERS.fetch(value).last) }
    scope = scope.where(FRESH_REPORT, now - Setting.vulnerability_badges[:report_max_age]).where(REBOOT_KNOWN) if work == "nothing_to_install"
    scope = scope.where(LikelyTerminated::FILTER_SQL, cutoff: @terminated_cutoff) if terminated
    scope = scope.where(EXPLOITED_FIX, rules: [ VulnerabilityQuickWins::F1, VulnerabilityQuickWins::F2 ]) if exploited_fix?
    scope = scope.where(VulnerabilityQuickWins::HOSTS_WAITING, source: fix, profiles: VulnerabilityQuickWins::PROFILES) if fix && !exploited_fix?
    return scope.where("false") if deadlines_off?

    scope = scope.where(OVERDUE, policy: deadline_policy.id, now:) if deadline == "overdue"
    scope = scope.where(DEADLINE_UNKNOWN, Deadlines::Totals.binds(deadline_policy, now:)) if deadline == "unknown"
    scope = scope.where(DEADLINE_NO_DATA, Deadlines::Totals.binds(deadline_policy, now:)) if deadline == NO_DATA
    scope = scope.where(silent == SILENT_OR_NOT_EVALUATED ? UNHEARD : SILENT, silent_since:) if silent
    scope
  end

  # The restart filter's words, with the settings in force: "More than 3 times in 24 hours".
  def self.restart_filter_label
    settings = Rollouts.restart_loop
    "More than #{ActionController::Base.helpers.pluralize(settings.limit, 'time')} in #{ActionController::Base.helpers.pluralize(settings.window.in_hours.to_i, 'hour')}"
  end

  def silent_since = now - SILENT_AFTER

  # Whether a host of this page is silent: its row then shows what was last known.
  def silent?(host) = host.enrollment_state == "active" && host.liveness_status.in?(%w[stale offline]) && host.last_seen_at < silent_since

  # The two groups of silent hosts and hosts not evaluated: the silent first, whatever the sort.
  def grouped? = silent == SILENT_OR_NOT_EVALUATED

  def keys
    return sort_keys unless grouped?

    # SILENT, from the heartbeats the list has joined already: a subquery here is planned once for each part of a page's boundary.
    silent_first = "(CASE WHEN #{ACTIVE} AND summaries.status_rank IN (1, 2) AND liveness.last_seen_at < :silent_since THEN 0 ELSE 1 END)"
    [ KeysetPage::Key.new(sql: ApplicationRecord.sanitize_sql_array([ silent_first, { silent_since: } ])), *sort_keys ]
  end

  def sort_keys
    if RANKED.key?(sort)
      return [ *RANKED.fetch(sort).map { |sql| KeysetPage::Key.new(sql:, descending: true, nullable: true) }, FleetCompliance::NAME, FleetCompliance::ID ]
    end

    sql, nullable = SORTS.fetch(sort)
    key = KeysetPage::Key.new(sql:, descending: direction == "desc", nullable:)
    sort == "name" ? [ key, FleetCompliance::ID ] : [ key, FleetCompliance::NAME, FleetCompliance::ID ]
  end

  def page
    @page ||= KeysetPage.new(scope:, keys:, lookup: Host.joins(FleetCompliance::SUMMARIES).joins(LIVENESS), per_page: PER_PAGE, **@cursor)
  end

  # This page's hosts, with their distribution, the compliance counts, and their liveness (one more query for the page).
  def hosts = @hosts ||= page.rows.tap { |rows| ActiveRecord::Associations::Preloader.new(records: rows, associations: :liveness).call }

  # Hosts matching the filters: the page's "of N". counts: the page's FleetList.view_counts, already read, which have the answer for
  # the views every operator has. With no filter on hosts' own columns (search, tag, recovery mode, restarts), a count over the
  # summaries alone, without the join to hosts (review of #437: two thirds of the count at 1,000,000 hosts); otherwise the page's scope.
  def total(counts = nil)
    @total ||= if counts && (view = built_in_view) then counts.public_send(view)
    elsif [ q, tag, recovery, restarts ].all?(&:nil?)
                 summary_filters(HostComplianceSummary.from("host_compliance_summaries summaries").where(IN_FLEET)).count(:all)
    else
                 scope.count(:all)
    end
  end

  # The view of VIEWS these filters are, whatever the sort, or nil.
  def built_in_view = VIEWS.find { |_, (_, params)| params == filters }&.first

  # Hosts by display status, for the metrics and the bulk retire's warning: one query over the summaries, which an index-only scan
  # answers.
  def self.counts
    rows = HostComplianceSummary.where.not(enrollment_state: "retired").group(:status_rank).count
    STATUS_RANKS.transform_values { |rank| rows.fetch(rank, 0) }
  end

  # The whole fleet's counts beside the list, whatever its filters: the views' tabs, the groups, and what the notes say. One scan of the
  # summaries, reading host_liveness only for the hosts that are stale or offline.
  COUNTS = {
    all: "count(*)",
    act_first: "count(*) FILTER (WHERE #{ACT_FIRST})",
    reboot: "count(*) FILTER (WHERE #{REBOOT_WAITING})",
    silent: "count(*) FILTER (WHERE #{SILENT})",
    unheard: "count(*) FILTER (WHERE (#{SILENT}) OR (#{UNSCORED}))",
    active: "count(*) FILTER (WHERE #{ACTIVE})",
    unscored: "count(*) FILTER (WHERE #{UNSCORED})",
    not_evaluated: "count(*) FILTER (WHERE #{NOT_EVALUATED})",
    likely_terminated: "count(*) FILTER (WHERE #{ACTIVE} AND summaries.offline_last_seen_at < :terminated_before)"
  }.freeze
  Counts = Data.define(*COUNTS.keys)

  # terminated_before: LikelyTerminated.cutoff, nil while the flag is off (none is then counted).
  def self.view_counts(terminated_before:, now: Time.current)
    sql = ApplicationRecord.sanitize_sql_array([ "SELECT #{COUNTS.values.join(', ')} FROM host_compliance_summaries summaries WHERE #{IN_FLEET}",
                                                 { silent_since: now - SILENT_AFTER, terminated_before: } ])
    Counts.new(**COUNTS.keys.zip(ApplicationRecord.connection.select_rows(sql).first.map(&:to_i)).to_h)
  end

  # The tags in use, from the summaries' tag lists, which are much narrower than hosts (a tag never holds a comma:
  # Host::TAG_FORMAT).
  def self.tags = tags_of(HostComplianceSummary.where.not(enrollment_state: "retired"))

  def self.tags_of(summaries) = summaries.distinct.pluck(Arel.sql("unnest(string_to_array(tags_key, ','))")).sort

  # The display status key for one host, matching STATUSES.
  def self.status_of(host)
    case host.enrollment_state
    when "active" then host.liveness_status || "awaiting"
    when "pending" then "pending"
    else host.enrollment_state
    end
  end

  # A bucket or severity filter: it lists a host not evaluated now for its kept findings only (#335).
  def kept_findings_filter? = findings.present?

  # The filters set, { parameter => value }.
  def filters = FILTERS.index_with { |name| public_send(name) }.compact
  def filtered? = filters.any?
  # Whether name is the one filter set: an empty list then says what that means.
  def only_filter?(name) = filters.keys == [ name ]

  # Whether the page was asked for by a cursor (Previous or Next), so an empty page may only mean its hosts moved on.
  def cursor? = @cursor.any?

  # Query parameters for a link that sorts by column, toggling direction when it is already the sort (Exposure and
  # Work sort highest first only). A new sort starts at the first page.
  def sort_params(column)
    dir = sort == column && direction == "asc" ? "desc" : "asc"
    { **filters, sort: column, dir: (dir unless RANKED.key?(column)) }.compact
  end

  # The filters and sort, defaults left out, for the pager's links (which add a cursor) and the first page.
  def list_params
    { **filters, sort: (sort unless sort == DEFAULT_SORT), dir: (direction unless direction == "asc" || RANKED.key?(sort)) }.compact
  end

  # What a saved view keeps, as a query string in one order, so the same list is always the same string. A filter for likely terminated
  # hosts stays in it while that flag is off.
  def view_query = { **list_params, terminated: @terminated_asked }.compact.sort.to_h.to_query

  def aria_sort(column)
    return "none" unless sort == column

    direction == "asc" ? "ascending" : "descending"
  end
end
