# The hosts behind one CVE's answer, for its page (CVE-SEARCH #554, FR-6.4): the figures of the three answers, and the hosts of
# one of them in pages of PER_PAGE by name, each with what the page says of it. A fixed number of statements, whatever the
# number of hosts; FleetCve decides each host's answer.
class FleetCveHosts
  PER_PAGE = 50
  # The lists, by their condition on an answer (a). last_known: not affected as far as was last known, since the host has been
  # silent for over a day. fixed: not affected, and an update resolved a finding of the CVE, on a host with nothing but its
  # distribution's packages (h: FleetCve::OTHER_SOFTWARE_SQL): elsewhere the update may have been to a vendor's build.
  NOT_AFFECTED = "a.open = 0 AND a.reason IS NULL".freeze
  LISTS = { "affected" => "a.open > 0", "not_known" => "a.reason IS NOT NULL", "not_affected" => NOT_AFFECTED, "last_known" => "#{NOT_AFFECTED} AND a.silent",
            "fixed" => "#{NOT_AFFECTED} AND a.fixed_at IS NOT NULL AND NOT #{FleetCve::BESIDE_SQL}" }.freeze

  # The figures. last_known: hosts an answer counts that have been silent for over a day, or, among the affected, are not
  # evaluated now. holding: the not affected hosts that have a package the CVE is about. beside: those that have, or may
  # have, software that is never compared (FleetCve::BESIDES), so what is said of their packages holds for the
  # distribution's only; beside_holding: those of them that hold such a package. besides: how many each code is about.
  Figures = Data.define(:affected, :affected_last_known, :not_affected, :last_known, :holding, :beside, :beside_holding, :besides, :fixed, :fixed_at, :not_known, :unknown) do
    def hosts = affected + not_affected + not_known
    def of(list) = public_send(list)
  end
  # OFFSET 0: the package lookup is read twice and done once.
  FIGURES_SQL = <<~SQL.squish.freeze
    SELECT a.reason, a.open > 0, count(*), count(*) FILTER (WHERE a.silent OR NOT a.evaluated), count(*) FILTER (WHERE a.holding),
           count(*) FILTER (WHERE #{FleetCve::BESIDE_SQL}), count(*) FILTER (WHERE a.holding AND #{FleetCve::BESIDE_SQL}),
           count(*) FILTER (WHERE a.fixed_at IS NOT NULL AND NOT #{FleetCve::BESIDE_SQL}), max(a.fixed_at) FILTER (WHERE NOT #{FleetCve::BESIDE_SQL}), #{FleetCve::BESIDES_COUNTS_SQL}
      FROM (SELECT a.*, HOLDING AS holding FROM answers a OFFSET 0) a #{FleetCve::OTHER_SOFTWARE_SQL} GROUP BY 1, 2
  SQL

  # What is left to do about the open findings of the CVE on a host (f, grouped by host), leaving out the ignorable ones (a
  # kernel that is installed and not running has a fix, and nothing to do):
  # - fix, reboot, kernel: everything open has a fix. An update is waiting (rules F1 and F2, or a fixed version before
  #   triage), else it waits for a reboot (K1), or needs a new kernel package (K2);
  # - pro: everything open has a fix, in Ubuntu Pro alone, which the host cannot install;
  # - part: some of it has a fix, so the host stays affected after it;
  # - none: no fix yet. ignorable: nothing but ignorable findings.
  WORK = %w[fix reboot kernel part pro ignorable none].freeze
  WORK_RULES = { fix: VulnerabilityTriage::RULE_IDS.values_at("F1", "F2"), reboot: VulnerabilityTriage::RULE_IDS.fetch("K1"), kernel: VulnerabilityTriage::RULE_IDS.fetch("K2"),
                 ignorable: VulnerabilityTriage::BUCKETS.fetch("ignorable") }.freeze
  UPDATE_SQL = "COALESCE(f.bucket_rule IN (:fix), f.last_fixed_version IS NOT NULL)".freeze
  FIXED_SQL = "(#{UPDATE_SQL} OR COALESCE(f.bucket_rule IN (:reboot, :kernel), false))".freeze
  LEFT_SQL = "f.bucket IS DISTINCT FROM :ignorable".freeze
  WORK_SQL = <<~SQL.squish.freeze
    CASE WHEN bool_or(#{LEFT_SQL}) IS NOT TRUE THEN 'ignorable'
         WHEN bool_and(#{FIXED_SQL}) FILTER (WHERE #{LEFT_SQL}) THEN
           CASE WHEN bool_or(#{UPDATE_SQL}) FILTER (WHERE #{LEFT_SQL}) THEN 'fix' WHEN bool_or(f.bucket_rule = :reboot) THEN 'reboot' ELSE 'kernel' END
         WHEN bool_and(f.pro_fix AND NOT #{FIXED_SQL}) FILTER (WHERE #{LEFT_SQL}) THEN 'pro'
         WHEN bool_or(f.pro_fix OR #{FIXED_SQL}) FILTER (WHERE #{LEFT_SQL}) THEN 'part' ELSE 'none' END
  SQL
  # hosts: { one of WORK => affected hosts }, each host once. updatable: how many have an update waiting, for all of it or
  # for a part, and update_ids the first of them, by id.
  Work = Data.define(:hosts, :updatable, :update_ids)
  WAITING_SQL = <<~SQL.squish.freeze
    WITH waiting AS MATERIALIZED (
      SELECT f.host_id, #{WORK_SQL} AS work, COALESCE(bool_or(#{UPDATE_SQL}) FILTER (WHERE #{LEFT_SQL}), false) AS updatable
        FROM vulnerability_findings f JOIN host_compliance_summaries s ON s.host_id = f.host_id AND s.enrollment_state = 'active'
       WHERE f.advisory_id IN (:ids) AND f.state <> 'resolved' GROUP BY f.host_id
    ) SELECT #{WORK.map { |work| "count(*) FILTER (WHERE w.work = '#{work}')" }.join(', ')}, count(*) FILTER (WHERE w.updatable),
             ARRAY(SELECT u.host_id FROM waiting u WHERE u.updatable ORDER BY u.host_id LIMIT :limit) FROM waiting w
  SQL

  # One host of a list. findings: its open ones of the CVE, with details. decision: the newest one in force or suspended.
  # besides: the FleetCve::BESIDES codes of a not affected host. work: one of WORK for an affected one.
  # listening: whether it is known which packages the host's listeners load. evaluation: its evaluation's reason, when that is why.
  Row = Data.define(:host, :reason, :silent, :evaluated, :holding, :besides, :fixed_at, :findings, :work, :decision, :listening, :evaluation, :packages_received_at) do
    def last_known? = silent || !evaluated
    # The bucket that comes first for the operator; nil while none of its findings is triaged.
    def bucket = %w[attention fix low_risk ignorable].find { |name| findings.any? { |finding| finding.bucket == VulnerabilityTriage::BUCKETS.fetch(name) } }
    def listener = findings.filter_map(&:listener).max
    # [[installed, fixed in or nil, whether the fix is in Ubuntu Pro alone]], each once.
    def versions = findings.map { |finding| [ finding.installed_version, finding.fixed_version, finding.pro_fix ] }.uniq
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
                  beside: sum.(clear, 5), beside_holding: sum.(clear, 6), fixed: sum.(clear, 7), fixed_at: clear.first&.at(8),
                  besides: FleetCve::BESIDES.each_with_index.to_h { |code, i| [ code, sum.(clear, 9 + i) ] }.select { |_, hosts| hosts.positive? }, not_known: sum.(unknown, 2),
                  unknown: FleetCve::UNKNOWN.filter_map { |code| (row = unknown.find { |reason, *| reason == code }) && [ code, row[2] ] }.to_h)
    end
  end

  # The list the page opens with: the affected hosts, else those that keep the answer from being one, else the rest.
  def first_list = %w[affected not_known not_affected].find { |list| figures.of(list).positive? }

  # limit: how many hosts with an update to name, one more than the caller can use.
  def work(limit:)
    @work ||= if figures.affected.zero? then Work.new(hosts: {}, updatable: 0, update_ids: [])
    else
      *hosts, updatable, update_ids = ApplicationRecord.connection.select_all(ApplicationRecord.sanitize_sql_array([ WAITING_SQL, { limit:, **finding_binds } ])).cast_values.first
      Work.new(hosts: WORK.zip(hosts).to_h.select { |_, count| count.positive? }, updatable:, update_ids:)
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

  # The hosts of a list in the order of their ids, after an id: at most limit, for an export (#556). next: the id to go on after.
  def batch(list, after:, limit:)
    rows = @cve.over_answers("SELECT #{ANSWER_COLUMNS} FROM answers a #{FleetCve::OTHER_SOFTWARE_SQL} WHERE #{LISTS.fetch(list)} AND a.host_id > :after ORDER BY a.host_id LIMIT :limit", after:, limit: limit + 1)
    page = rows.first(limit)
    Page.new(rows: detailed(page), previous: nil, next: (page.last.first if rows.size > limit))
  end

  # The ids of a list's hosts.
  def ids(list)
    @cve.over_answers("SELECT a.host_id FROM answers a #{FleetCve::OTHER_SOFTWARE_SQL} WHERE #{LISTS.fetch(list)}").flatten
  end

  # The hosts an update fixed last, at most limit: the hosts alone.
  def recently_fixed(limit)
    return [] if figures.fixed.zero?

    ids = @cve.over_answers("SELECT a.host_id FROM answers a #{FleetCve::OTHER_SOFTWARE_SQL} WHERE #{LISTS.fetch('fixed')} ORDER BY a.fixed_at DESC, a.host_id LIMIT :limit", limit:)
    hosts = Host.where(id: ids).index_by(&:id)
    ids.filter_map { |id| hosts[id] }
  end

  private

  # What detailed takes.
  ANSWER_COLUMNS = "a.host_id, a.reason, a.silent, a.evaluated, HOLDING, a.fixed_at, h.codes, h.old".freeze
  private_constant :ANSWER_COLUMNS

  def answers(list, cursor, reverse: false)
    past = "AND (a.name_key, a.host_id) #{reverse ? '<' : '>'} (SELECT c.name_key, c.host_id FROM host_compliance_summaries c WHERE c.host_id = :cursor)" if cursor
    order = reverse ? "DESC" : "ASC"
    @cve.over_answers("SELECT #{ANSWER_COLUMNS} FROM answers a #{FleetCve::OTHER_SOFTWARE_SQL} WHERE #{LISTS.fetch(list)} #{past} ORDER BY a.name_key #{order}, a.host_id #{order} LIMIT :limit",
                      cursor:, limit: PER_PAGE + 1)
  end

  def detailed(rows)
    ids = rows.map(&:first)
    return [] if ids.empty?

    hosts = Host.where(id: ids).joins(FleetCompliance::SUMMARIES).select("hosts.*", *FleetCompliance::DISTRIBUTION_COLUMNS).preload(:liveness).index_by(&:id)
    affected = rows.any? { |_, reason, *| reason.nil? } ? findings(ids) : {}
    works = affected.any? ? works(affected.keys) : {}
    decisions = affected.any? ? decisions(ids) : {}
    listening = affected.any? ? VulnerabilityTriage::HostFacts.listener_coverages(ids, now: @now) : {}
    unknown = rows.any? { |_, reason, *| reason }
    evaluations = unknown ? evaluations(ids) : {}
    received = unknown ? HostPackageSet.where(host_id: ids).pluck(:host_id, :received_at).to_h : {}
    rows.filter_map do |id, reason, silent, evaluated, holding, fixed_at, codes, old|
      host = hosts[id] or next # deleted since
      Row.new(host:, reason:, silent:, evaluated:, holding:, fixed_at:, besides: (besides(codes, old) if !reason && !affected.key?(id)),
              findings: affected.fetch(id, []), work: works[id], decision: decisions[id], listening: listening[id] == :known,
              evaluation: evaluations[id], packages_received_at: received[id])
    end
  end

  def finding_binds = { ids: @cve.advisories.map(&:id), **WORK_RULES }

  # { host id => its one of WORK }.
  def works(ids)
    VulnerabilityFinding.from("vulnerability_findings f").where("f.state <> 'resolved' AND f.host_id IN (:hosts) AND f.advisory_id IN (:ids)", hosts: ids, **finding_binds)
                        .group("f.host_id").pluck(Arel.sql("f.host_id"), Arel.sql(ApplicationRecord.sanitize_sql_array([ WORK_SQL, WORK_RULES ]))).to_h
  end

  # As FleetCve::BESIDES_COUNTS_SQL counts them.
  def besides(codes, old) = FleetCve::BESIDES & [ *codes, ("baseline_unknown" if codes.nil? || old) ]

  def findings(ids)
    advisories = @cve.advisories.index_by(&:id)
    found = VulnerabilityFinding.with_details.where(host_id: ids, advisory_id: advisories.keys).active.order(:host_id, :id).to_a
    found.each { |finding| finding.association(:advisory).target = advisories.fetch(finding.advisory_id) }.group_by(&:host_id)
  end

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
