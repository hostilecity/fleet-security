# The hosts behind one CVE's answer, for its page (CVE-SEARCH #554, FR-6.4): the figures of the three answers, and the hosts of
# one of them in pages of PER_PAGE by name, each with what the page says of it. A fixed number of statements, whatever the
# number of hosts; FleetCve decides each host's answer.
class FleetCveHosts
  PER_PAGE = 50
  # The lists, by their condition on an answer (a). last_known: not affected as far as was last known, since the host has been
  # silent for over a day. fixed: not affected, and an update resolved a finding of the CVE.
  NOT_AFFECTED = "a.open = 0 AND a.reason IS NULL".freeze
  LISTS = { "affected" => "a.open > 0", "not_known" => "a.reason IS NOT NULL", "not_affected" => NOT_AFFECTED, "last_known" => "#{NOT_AFFECTED} AND a.silent",
            "fixed" => "#{NOT_AFFECTED} AND a.fixed_at IS NOT NULL" }.freeze

  # The figures. last_known: hosts an answer counts that have been silent for over a day, or, among the affected, are not
  # evaluated now. holding: the not affected hosts that have a package the CVE is about.
  Figures = Data.define(:affected, :affected_last_known, :not_affected, :last_known, :holding, :fixed, :fixed_at, :not_known, :unknown) do
    def hosts = affected + not_affected + not_known
    def of(list) = public_send(list)
  end
  FIGURES_SQL = <<~SQL.squish.freeze
    SELECT a.reason, a.open > 0, count(*), count(*) FILTER (WHERE a.silent OR NOT a.evaluated), count(*) FILTER (WHERE HOLDING),
           count(*) FILTER (WHERE a.fixed_at IS NOT NULL), max(a.fixed_at) FROM answers a GROUP BY 1, 2
  SQL

  # What would clear the open findings on the affected hosts: how many hosts have an update waiting (fix: rules F1 and F2, or a
  # fixed version before triage), wait for a reboot (K1), need a new kernel package (K2), or have only ignorable findings (a
  # kernel that is installed and not running has a fix, and nothing to do), each host once, in that order; and the first hosts
  # with an update, by id. The rest have no fix yet.
  Work = Data.define(:fix, :reboot, :kernel, :ignorable, :fix_ids)
  WORK_RULES = { fix: VulnerabilityTriage::RULE_IDS.values_at("F1", "F2"), reboot: VulnerabilityTriage::RULE_IDS.fetch("K1"), kernel: VulnerabilityTriage::RULE_IDS.fetch("K2"),
                 ignorable: VulnerabilityTriage::BUCKETS.fetch("ignorable") }.freeze
  FIX_SQL = "COALESCE(f.bucket_rule IN (:fix), f.last_fixed_version IS NOT NULL)".freeze
  REBOOT_SQL = "COALESCE(bool_or(f.bucket_rule = :reboot), false)".freeze
  KERNEL_SQL = "COALESCE(bool_or(f.bucket_rule = :kernel), false)".freeze
  IGNORABLE_SQL = "COALESCE(bool_and(COALESCE(f.bucket = :ignorable, false)), false)".freeze
  WORK_SQL = <<~SQL.squish.freeze
    SELECT count(*) FILTER (WHERE h.fix), count(*) FILTER (WHERE h.reboot AND NOT h.fix), count(*) FILTER (WHERE h.kernel AND NOT h.reboot AND NOT h.fix), count(*) FILTER (WHERE h.ignorable),
           ARRAY(SELECT w.host_id FROM waiting w WHERE w.fix ORDER BY w.host_id LIMIT :limit) FROM waiting h
  SQL
  WAITING_SQL = <<~SQL.squish.freeze
    WITH waiting AS (
      SELECT f.host_id, bool_or(#{FIX_SQL}) AS fix, #{REBOOT_SQL} AS reboot, #{KERNEL_SQL} AS kernel, #{IGNORABLE_SQL} AS ignorable
        FROM vulnerability_findings f JOIN host_compliance_summaries s ON s.host_id = f.host_id AND s.enrollment_state = 'active'
       WHERE f.advisory_id IN (:ids) AND f.state <> 'resolved' GROUP BY f.host_id
    )
  SQL

  # One host of a list. findings: its open ones of the CVE, with details. decision: the newest one in force or suspended.
  # listening: whether it is known which packages the host's listeners load. evaluation: its evaluation's reason, when that is why.
  Row = Data.define(:host, :reason, :silent, :evaluated, :holding, :fixed_at, :findings, :decision, :listening, :evaluation, :packages_received_at) do
    def last_known? = silent || !evaluated
    # The bucket that comes first for the operator; nil while none of its findings is triaged.
    def bucket = %w[attention fix low_risk ignorable].find { |name| findings.any? { |finding| finding.bucket == VulnerabilityTriage::BUCKETS.fetch(name) } }
    # The rules (VulnerabilityTriage::RULES) of its findings in that bucket.
    def rules = findings.select { |finding| finding.bucket == VulnerabilityTriage::BUCKETS[bucket] }.filter_map { |finding| VulnerabilityTriage.rule_for(finding.bucket_rule) }.uniq
    def listener = findings.filter_map(&:listener).max
    # [[installed, fixed in or nil]], each once.
    def versions = findings.map { |finding| [ finding.installed_version, finding.fixed_version ] }.uniq
  end

  Page = Data.define(:rows, :previous, :next)

  attr_reader :cve

  def initialize(cve, now: Time.current)
    @cve = cve
    @now = now
  end

  def figures
    @figures ||= begin
      rows = @cve.over_answers(FIGURES_SQL)
      affected, rest = rows.partition { |_, open, *| open }
      clear, unknown = rest.partition { |reason, *| reason.nil? }
      sum = ->(list, column) { list.sum { |row| row[column] } }
      Figures.new(affected: sum.(affected, 2), affected_last_known: sum.(affected, 3), not_affected: sum.(clear, 2), last_known: sum.(clear, 3), holding: sum.(clear, 4),
                  fixed: sum.(clear, 5), fixed_at: clear.first&.last, not_known: sum.(unknown, 2),
                  unknown: FleetCve::UNKNOWN.filter_map { |code| (row = unknown.find { |reason, *| reason == code }) && [ code, row[2] ] }.to_h)
    end
  end

  # The list the page opens with: the affected hosts, else those that keep the answer from being one, else the rest.
  def first_list = %w[affected not_known not_affected].find { |list| figures.of(list).positive? }

  # limit: how many hosts with an update to name, one more than the caller can use.
  def work(limit:)
    @work ||= if figures.affected.zero? then Work.new(fix: 0, reboot: 0, kernel: 0, ignorable: 0, fix_ids: [])
    else
      binds = { ids: @cve.advisories.map(&:id), limit:, **WORK_RULES }
      fix, reboot, kernel, ignorable, ids = ApplicationRecord.connection.select_all(ApplicationRecord.sanitize_sql_array([ "#{WAITING_SQL} #{WORK_SQL}", binds ])).cast_values.first
      Work.new(fix:, reboot:, kernel:, ignorable:, fix_ids: ids)
    end
  end

  # A page of a list by name, after or before a host (its id): { after: id }, { before: id } or neither. The first page when
  # that host is gone, or when going back leaves less than a page.
  def page(list, after: nil, before: nil)
    cursor = before || after
    rows = answers(list, cursor, reverse: !before.nil?) if cursor && HostComplianceSummary.exists?(host_id: cursor)
    if rows.nil? || (before && rows.size <= PER_PAGE)
      rows = answers(list, nil)
      cursor = before = nil
    end
    more = rows.size > PER_PAGE
    rows = rows.first(PER_PAGE)
    rows.reverse! if before
    ids = rows.map(&:first)
    Page.new(rows: detailed(rows), previous: (ids.first if cursor), next: (ids.last if before || more))
  end

  # The hosts an update fixed last, at most limit: the hosts alone.
  def recently_fixed(limit)
    return [] if figures.fixed.zero?

    ids = @cve.over_answers("SELECT a.host_id FROM answers a WHERE #{LISTS.fetch('fixed')} ORDER BY a.fixed_at DESC, a.host_id LIMIT :limit", limit:)
    hosts = Host.where(id: ids).index_by(&:id)
    ids.filter_map { |id| hosts[id] }
  end

  private

  def answers(list, cursor, reverse: false)
    past = "AND (a.name_key, a.host_id) #{reverse ? '<' : '>'} (SELECT c.name_key, c.host_id FROM host_compliance_summaries c WHERE c.host_id = :cursor)" if cursor
    order = reverse ? "DESC" : "ASC"
    @cve.over_answers("SELECT a.host_id, a.reason, a.silent, a.evaluated, HOLDING, a.fixed_at FROM answers a WHERE #{LISTS.fetch(list)} #{past} ORDER BY a.name_key #{order}, a.host_id #{order} LIMIT :limit",
                      cursor:, limit: PER_PAGE + 1)
  end

  def detailed(rows)
    ids = rows.map(&:first)
    return [] if ids.empty?

    hosts = Host.where(id: ids).joins(FleetCompliance::SUMMARIES).select("hosts.*", *FleetCompliance::DISTRIBUTION_COLUMNS).preload(:liveness).index_by(&:id)
    affected = rows.any? { |_, reason, *| reason.nil? } ? findings(ids) : {}
    decisions = affected.any? ? decisions(ids) : {}
    listening = affected.any? ? VulnerabilityTriage::HostFacts.listener_coverages(ids, now: @now) : {}
    unknown = rows.any? { |_, reason, *| reason }
    evaluations = unknown ? evaluations(ids) : {}
    received = unknown ? HostPackageSet.where(host_id: ids).pluck(:host_id, :received_at).to_h : {}
    rows.filter_map do |id, reason, silent, evaluated, holding, fixed_at|
      host = hosts[id] or next # deleted since
      Row.new(host:, reason:, silent:, evaluated:, holding:, fixed_at:, findings: affected.fetch(id, []), decision: decisions[id], listening: listening[id] == :known,
              evaluation: evaluations[id], packages_received_at: received[id])
    end
  end

  def findings(ids) = VulnerabilityFinding.with_details.where(host_id: ids, advisory_id: @cve.advisories.map(&:id)).active.order(:host_id, :id).group_by(&:host_id)

  # { host id => its newest decision about an advisory of the CVE that is in force, past its last day, or suspended }.
  def decisions(ids)
    latest = FindingDecision.where(host_id: ids, advisory_id: @cve.advisories.map(&:id)).select("DISTINCT ON (host_id, advisory_id) finding_decisions.*").order(:host_id, :advisory_id, id: :desc)
    latest.to_a.select { |decision| decision.active? || decision.suspended? }.group_by(&:host_id).transform_values { |list| list.max_by(&:id) }
  end

  # { host id => why it is not evaluated }: its evaluation's reason, or, for one matching has not run on, what it waits for.
  def evaluations(ids)
    known = HostVulnerabilityEvaluation.where(host_id: ids).pluck(:host_id, :reason).to_h
    waiting = ids - known.keys
    waiting.empty? ? known : known.merge(HostContext.load(waiting).to_h { |context| [ context.host_id, context.reason ] })
  end
end
