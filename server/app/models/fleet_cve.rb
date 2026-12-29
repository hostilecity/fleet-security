# Whether the fleet is affected by one CVE (API-FINDINGS #553, ADR 0041, FR-6.4): the query object behind the operator API's
# /cves/:id and the CVE pages (FleetCveHosts lists its hosts there, FleetCves answers many at once, by the same rules), and
# later exports. Three answers, never two, for each active host and for the fleet:
#
# - affected: the host has an open or reopened finding of an advisory naming the CVE. A finding kept from an earlier
#   evaluation counts: it was true when last looked at, and nothing has said otherwise.
# - not_known: it has none, and that proves nothing, for the first of these reasons (UNKNOWN):
#   not_evaluated             the host is not evaluated now;
#   cve_not_in_data           no advisory in force names the CVE for the host's distribution;
#   advisory_data_stale       the advisory data for its distribution is old or was never imported in full;
#   advisory_data_unreadable  the last full import could not read a record that may name this CVE (may_name?);
#   matching_failed           a re-matching run failed, or the host's own matching gave up;
#   matching_pending          such a run or job is waiting or running, or the newest import has not started its run yet;
#   package_report_old        its last package report is older than the dashboard's badge setting (3 days), or there is none;
#   package_report_pending    its newest package list has not been matched;
#   packages_not_checked      a package could not be compared with an advisory naming the CVE, the list of such pairs was
#                             cut, or the report left a package out (an interrupted installation, a line it could not read;
#                             a warning about what is in use says nothing about the list);
#   backport_not_compared     it has a backport of an affected source, and the release that is built from has no data for it
#                             (the matcher's keep_only verdict: the host release's fix is no evidence for a backport).
# - not_affected: none of these. Every package of the host was compared with current advisories that name the CVE for its
#   distribution, and none is affected.
#
# The fleet is affected when a host is, else not_known when a host is (or no host is active), else not_affected. It is about
# the packages of the distribution: snaps, vendor repositories and software installed without apt are never compared, so
# besides counts the not affected hosts that have such software (FR-6.4: unknown is never shown as safe).
#
# The CVE is found through AdvisoryCves, so a CVE record, a DSA and a USN all count. Read order: the advisories, then
# everything about hosts and runs in one statement, so an import that commits in between shows as matching_pending.
class FleetCve
  ANSWERS = %w[affected not_affected not_known].freeze
  UNKNOWN = %w[not_evaluated cve_not_in_data advisory_data_stale advisory_data_unreadable matching_failed matching_pending package_report_old package_report_pending
               packages_not_checked backport_not_compared].freeze
  # What a not affected host can have besides the distribution's packages, by the compliance read's caveat codes.
  BESIDES = BaselineEvaluation::UNCOMPARED
  # The most advisory entries (one per advisory, ecosystem and source package) an answer lists.
  PACKAGES_MAX = 1_000

  Summary = Data.define(:hosts, :affected, :not_affected, :not_known, :unknown, :open_findings, :resolved_findings) do
    def answer
      return "affected" if affected.positive?

      not_known.positive? || hosts.zero? ? "not_known" : "not_affected"
    end
  end
  HostAnswer = Data.define(:host_id, :answer, :reason, :open_findings, :resolved_findings)

  # The data behind one profile's hosts: when its advisories were last imported in full, whether that is too old, and how
  # many records that import could not read, those of its Ubuntu Pro data included; doubtful: one of them may name the CVE.
  Source = Data.define(:ecosystem, :updated_at, :stale, :unreadable, :doubtful)

  # A host not heard from for this long is shown as last known (docs/backlog/specs/ux-design.md: silent for over a day).
  SILENT_AFTER = 1.day

  # Whether an advisory run failed or is still to come. An import that kept data or changed some starts a run right after it
  # commits, so one newer than the newest run has not yet (within the time finished runs are kept).
  RUNS_SQL = <<~SQL.squish.freeze
    runs AS (
      SELECT EXISTS (SELECT 1 FROM evaluation_runs WHERE kind = 'advisories' AND state = 'failed') AS failed,
             EXISTS (SELECT 1 FROM evaluation_runs WHERE kind = 'advisories' AND state IN ('queued', 'running'))
               OR EXISTS (SELECT 1 FROM advisory_imports i WHERE i.state = 'succeeded' AND NOT jsonb_exists(i.counts, 'not_modified') AND i.finished_at > :runs_kept
                             AND (cardinality(i.ecosystems) > 0 OR COALESCE(i.changed_packages, '{}') <> '{}')
                             AND i.finished_at > COALESCE((SELECT max(created_at) FROM evaluation_runs WHERE kind = 'advisories'), '-infinity')) AS pending
    )
  SQL
  # The reasons that are the host's own, whatever the CVE: before those of the CVE's data, and after them. An evaluation's
  # list of pairs it could not compare is cut, so one that was may have left out this CVE.
  NOT_EVALUATED_SQL = "WHEN NOT s.vuln_evaluated OR e.host_id IS NULL THEN 'not_evaluated'".freeze
  # A package report this old says nothing of the host's packages now; report_since is report_max_age ago. Exports mark such hosts too.
  REPORT_OLD_SQL = "(p.received_at IS NULL OR p.received_at < :report_since)".freeze
  HOST_REASONS_SQL = <<~SQL.squish.freeze
    WHEN runs.failed OR (q.host_id IS NOT NULL AND q.check_at IS NULL) THEN 'matching_failed'
    WHEN runs.pending OR q.host_id IS NOT NULL THEN 'matching_pending'
    WHEN #{REPORT_OLD_SQL} THEN 'package_report_old'
    WHEN p.package_set_id IS DISTINCT FROM e.package_set_id THEN 'package_report_pending'
    WHEN jsonb_array_length(p.skipped) > 0 OR p.warnings @> '[{"field": "packages"}]' OR e.not_evaluated_count > jsonb_array_length(e.not_evaluated) THEN 'packages_not_checked'
  SQL
  HOSTS_SQL = <<~SQL.squish.freeze
    host_compliance_summaries s CROSS JOIN runs
    LEFT JOIN host_vulnerability_evaluations e ON e.host_id = s.host_id
    LEFT JOIN host_package_sets p ON p.host_id = s.host_id
    LEFT JOIN host_job_requests q ON q.host_id = s.host_id AND q.kind = 'matching'
    LEFT JOIN host_liveness l ON l.host_id = s.host_id
  SQL
  SILENT_SQL = "COALESCE(GREATEST(l.last_seen_at, p.received_at), '-infinity') < :silent_since".freeze

  # Each active host's answer. named, stale and unreadable: the profiles that are; advisory_ids and names: the advisories
  # naming the CVE; UNCOMPARED: see uncompared_backports. Materialized: with a condition on the answer pushed into it, the planner
  # expects next to no host and joins the fleet a row at a time (2.4 s instead of 0.05 for 10,000 hosts).
  ANSWERS_SQL = <<~SQL.squish.freeze
    WITH counts AS (
      SELECT host_id, count(*) FILTER (WHERE state <> 'resolved') AS open, count(*) FILTER (WHERE state = 'resolved') AS resolved,
             max(resolved_at) FILTER (WHERE state = 'resolved' AND resolution = 'fixed') AS fixed_at
        FROM vulnerability_findings WHERE advisory_id = ANY (ARRAY[:advisory_ids]::bigint[]) GROUP BY host_id
    ), #{RUNS_SQL}, answers AS MATERIALIZED (
      SELECT s.host_id, s.name_key, COALESCE(c.open, 0) AS open, COALESCE(c.resolved, 0) AS resolved, c.fixed_at, e.ecosystem, e.package_set_id, s.vuln_evaluated AS evaluated, #{SILENT_SQL} AS silent,
             CASE WHEN c.open > 0 THEN NULL
                  #{NOT_EVALUATED_SQL}
                  WHEN e.ecosystem = ANY (ARRAY[:named]::varchar[]) IS NOT TRUE THEN 'cve_not_in_data'
                  WHEN e.ecosystem = ANY (ARRAY[:stale]::varchar[]) THEN 'advisory_data_stale'
                  WHEN e.ecosystem = ANY (ARRAY[:unreadable]::varchar[]) THEN 'advisory_data_unreadable'
                  #{HOST_REASONS_SQL}
                  WHEN EXISTS (SELECT 1 FROM jsonb_array_elements(e.not_evaluated) pair WHERE pair ->> 'advisory' = ANY (ARRAY[:names]::varchar[])) THEN 'packages_not_checked'
                  WHEN UNCOMPARED THEN 'backport_not_compared' END AS reason
        FROM #{HOSTS_SQL} LEFT JOIN counts c ON c.host_id = s.host_id
       WHERE s.enrollment_state = 'active'
    )
  SQL
  SUMMARY_SQL = <<~SQL.squish.freeze
    SELECT reason, open > 0, count(*), sum(open)::bigint, sum(resolved)::bigint FROM answers GROUP BY 1, 2
  SQL
  # What the config report of a not affected host (a) stored about its other software (BaselineEvaluation.stored), as h, never
  # the facts, which are large (#614). A report that is another machine's says nothing of this one, and one from before the
  # codes were stored, or none, leaves the host baseline_unknown; an old one still says what it saw, and that it is old.
  # (answers: the hosts' table or alias; condition: which of them.)
  def self.other_software_sql(answers, condition)
    "LEFT JOIN LATERAL (SELECT c.uncompared AS codes, #{BaselineEvaluation.dated_sql('c')} <= :facts_since AS old FROM host_configs c " \
      "WHERE #{condition} AND c.host_id = #{answers}.host_id AND #{BaselineEvaluation.current_sql('c')}) h ON true"
  end
  OTHER_SOFTWARE_SQL = other_software_sql("a", "a.open = 0 AND a.reason IS NULL").freeze
  # How many of them each of BESIDES holds for, and whether any does for one: then the host may have the CVE's software from
  # where nothing is compared.
  BESIDES_COUNTS_SQL = BESIDES.map { |code| "count(*) FILTER (WHERE a.open = 0 AND a.reason IS NULL AND ('#{code}' = ANY (h.codes)#{" OR h.codes IS NULL OR h.old" if code == 'baseline_unknown'}))" }.join(", ").freeze
  BESIDE_SQL = "COALESCE(h.old OR cardinality(h.codes) > 0, true)".freeze
  BESIDES_SQL = "SELECT #{BESIDES_COUNTS_SQL} FROM answers a #{OTHER_SOFTWARE_SQL}".freeze
  CONDITIONS = { "affected" => "open > 0", "not_affected" => "open = 0 AND reason IS NULL", "not_known" => "reason IS NOT NULL" }.freeze

  # "CVE-2026-1234" for any case of it, with spaces around it, or nil when it is no CVE id.
  def self.normalize(id)
    id = id.to_s.strip.upcase
    id if id.match?(AdvisoryCves::PATTERN)
  end

  # The advisories' row ids, for FleetFindings.
  def self.advisory_ids(cve) = naming(cve).pluck(:id)

  # The advisories naming the CVE, or one of a list, by the unique advisory_id index and the GIN index on aliases.
  def self.naming(cves)
    forms = Array(cves).flat_map { |cve| AdvisoryCves.forms(cve) }
    Advisory.where(advisory_id: forms).or(Advisory.where("advisories.aliases && ARRAY[?]::varchar[]", forms))
  end

  # What is known of the advisory data as a whole, in three queries: how fresh each distribution's is, and the records its
  # last full import could not read. The same for every CVE, so a list of them reads it once.
  class Imports
    def initialize(now: Time.current)
      @refused = Advisories::Freshness.refused_imports.values.reduce({}, :merge) # { ecosystem => [records, import id] }
      @problems = AdvisoryImport.where(id: @refused.values.map(&:last)).pluck(:id, :problems, Arel.sql("(counts ->> 'malformed')::integer"))
      @statuses = Advisories::Freshness.statuses(now:, refused: false)
    end

    # One Source for each distribution's standard profile.
    def sources(cve_id)
      doubtful = @problems.filter_map { |id, problems, malformed| id if may_name?(cve_id, problems, malformed) }
      @statuses.map do |status|
        read = Ecosystems.reads(status.ecosystem).reject { |_, role| role == "backports" }.keys
        refused = @refused.values_at(*read).compact
        Source.new(ecosystem: status.ecosystem, updated_at: status.updated_at, stale: status.stale, unreadable: refused.sum(&:first), doubtful: refused.any? { |_, id| doubtful.include?(id) })
      end
    end

    private

    # Whether one of the records an import could not read may name the CVE: each may, but one whose id was read and is another
    # CVE's own record (DEBIAN-CVE-…, UBUNTU-CVE-…). A DSA or USN can name any CVE, and so can a record with no id, or one
    # that is not listed because the import keeps only the first of them (Advisories::Import::PROBLEM_LIMIT).
    def may_name?(cve_id, problems, malformed)
      problems.size < malformed.to_i || problems.any? do |problem|
        other = AdvisoryCves.cve(problem["id"])
        other.nil? || other == cve_id || !AdvisoryCves.own_record?(problem["id"], other)
      end
    end
  end

  # Whether the release an ecosystem's backports are built from has a full import that is current.
  def self.backports_current?(ecosystem, now: Time.current)
    at = Backports.full_imports(Ecosystems.backports_from(ecosystem)).maximum(:finished_at)
    !at.nil? && at >= now - Advisories.config.max_age
  end

  # template with its binds, and each word of generated in it replaced by the SQL its block gives. Only the text between them is
  # bound: generated SQL holds quoted text with colons ("Ubuntu:26.04:LTS"), which would be read as a bind, and a bound value
  # is never searched for the words.
  def self.bound(template, binds, generated)
    template.split(/(#{Regexp.union(generated.keys)})/).map { |part| generated.key?(part) ? generated[part].call : ApplicationRecord.sanitize_sql_array([ part, binds ]) }.join
  end

  # The rows of a statement over the fleet. Without JIT: PostgreSQL would take about 0.1 s to compile what runs in half of that.
  def self.rows(sql)
    ApplicationRecord.transaction do
      ApplicationRecord.connection.execute("SET LOCAL jit = off")
      ApplicationRecord.connection.select_all(sql).cast_values
    end
  end

  attr_reader :cve_id

  # report_max_age: the badge setting, when the caller has read it already. read: what a list has read for all of its CVEs
  # (FleetCves): any of advisories, ecosystems, kev, epss and imports.
  def initialize(cve_id, now: Time.current, report_max_age: Setting.vulnerability_badges[:report_max_age], read: {})
    @cve_id = cve_id
    @now = now
    @report_max_age = report_max_age
    @read = read
  end

  # Those in force first, the CVE's own records before the DSAs and USNs, then by id.
  def advisories
    @advisories ||= read(:advisories) { self.class.naming(cve_id).to_a }.sort_by { |a| [ a.withdrawn? ? 1 : 0, AdvisoryCves.own_record?(a.advisory_id, cve_id) ? 0 : 1, a.advisory_id ] }
  end

  def in_force = advisories.reject(&:withdrawn?)

  # { advisory row id => [AdvisoryPackage] }: the source packages they name and the version that fixes each, PACKAGES_MAX
  # in all; packages_cut? when there are more.
  def packages
    @packages ||= begin
      rows = AdvisoryPackage.where(advisory_id: advisories.map(&:id), ecosystem: Ecosystems.imported).select(:id, :advisory_id, :ecosystem, :package, :fixed_version, :pocket)
                            .order(:advisory_id, :ecosystem, :package).limit(PACKAGES_MAX + 1).to_a
      @packages_cut = rows.size > PACKAGES_MAX
      rows.first(PACKAGES_MAX).group_by(&:advisory_id)
    end
  end

  def packages_cut? = packages && @packages_cut

  # The highest severity of the advisories in force; nil when none names the CVE.
  def severity = in_force.map(&:severity).min_by { |severity| Advisory::SEVERITIES.index(severity) }

  def kev = defined?(@kev) ? @kev : @kev = read(:kev) { KevEntry.find_by(cve_id:) }
  def epss = defined?(@epss) ? @epss : @epss = read(:epss) { EpssScore.find_by(cve_id:) }

  # The matching profiles an advisory in force names the CVE for. An entry read only for a release's backports says nothing
  # about the release's own packages, so it does not count.
  def named
    @named ||= begin
      ecosystems = read(:ecosystems) { AdvisoryPackage.where(advisory_id: in_force.map(&:id)).distinct.pluck(:ecosystem) }
      Ecosystems::PROFILES.keys.select { |profile| Ecosystems.reads(profile).any? { |ecosystem, role| role != "backports" && ecosystems.include?(ecosystem) } }
    end
  end

  # One Source for each distribution's standard profile.
  def data = @data ||= read(:imports) { Imports.new(now: @now) }.sources(cve_id)

  # The profiles whose hosts the data answers for: it names the CVE, is current, and left out no record that may name it.
  def answerable = named - stale_profiles - unreadable_profiles

  # { a BESIDES code => how many not affected hosts it holds for }, only the codes with any, in one statement. The answer
  # says nothing about that software.
  def besides = @besides ||= BESIDES.zip(select(BESIDES_SQL).first).to_h.select { |_, hosts| hosts.positive? }

  # The fleet's counts, in one statement.
  def summary
    @summary ||= begin
      rows = select(SUMMARY_SQL)
      by = rows.group_by { |reason, open, *| open ? "affected" : (reason ? "not_known" : "not_affected") }.transform_values { |list| list.sum { |row| row[2] } }
      unknown = rows.filter_map { |reason, _, hosts| [ reason, hosts ] if reason }.to_h
      Summary.new(hosts: rows.sum { |row| row[2] }, affected: by.fetch("affected", 0), not_affected: by.fetch("not_affected", 0), not_known: by.fetch("not_known", 0),
                  unknown: UNKNOWN.filter_map { |reason| [ reason, unknown[reason] ] if unknown[reason] }.to_h,
                  open_findings: rows.sum { |row| row[3] }, resolved_findings: rows.sum { |row| row[4] })
    end
  end

  # What HOSTS_SQL's conditions compare with.
  def host_binds = { runs_kept: @now - EvaluationRun::KEPT, report_since: @now - @report_max_age, silent_since: @now - SILENT_AFTER, facts_since: @now - ProEvidence::FRESH }

  # Rows of a statement over each active host's answer (ANSWERS_SQL's answers), for the CVE's page (FleetCveHosts). HOLDING in
  # it stands for holding_sql.
  def over_answers(sql, **binds) = select(sql, **binds)

  # The active hosts with this answer, by id, after a host id: at most limit HostAnswers.
  def hosts(answer:, limit:, after: 0)
    select("SELECT host_id, reason, open, resolved FROM answers WHERE host_id > :after AND #{CONDITIONS.fetch(answer)} ORDER BY host_id LIMIT :limit",
           after:, limit:).map { |host_id, reason, open, resolved| HostAnswer.new(host_id:, answer:, reason:, open_findings: open, resolved_findings: resolved) }
  end

  private

  def read(name) = @read.key?(name) ? @read[name] : yield

  # SQL for "the host's set (e) has a backport that no data compared": one the matcher has a keep_only verdict of an advisory
  # naming the CVE for, or, while the release backports are built from has no full import or a stale one, any backport of a
  # source the CVE is named for.
  def uncompared_backports
    @uncompared_backports ||= Ecosystems::BACKPORTS.keys.map do |ecosystem|
      chunks = [ ChunkMatch.where(ecosystem:, advisory_id: advisories.map(&:id), keep_only: true) ]
      unless self.class.backports_current?(ecosystem, now: @now)
        sources = AdvisoryPackage.where(advisory_id: in_force.map(&:id), ecosystem:).distinct.pluck(:package)
        chunks << VulnerabilityMatcher::Chunks.entries_of(sources, ecosystem, true)
      end
      sets = chunks.map { |rows| "e.package_set_id IN (#{PackageSet.holding_chunks(rows.select(:package_chunk_id)).to_sql})" }
      "(e.ecosystem = #{ApplicationRecord.connection.quote(ecosystem)} AND (#{sets.join(' OR ')}))"
    end.join(" OR ")
  end

  # SQL for "the host's packages (answers a) hold one that the CVE is about", whatever its version: of a source package that an
  # advisory in force names for the host's distribution, signed images included.
  def holding_sql
    rows = AdvisoryPackage.where(advisory_id: in_force.map(&:id)).distinct.pluck(:ecosystem, :package)
    parts = Ecosystems.supported.filter_map do |standard|
      read = Ecosystems.reads(standard).reject { |_, role| role == "backports" }.keys
      sources = rows.filter_map { |ecosystem, package| package if read.include?(ecosystem) }.uniq
      next if sources.empty?

      profiles = Ecosystems::PROFILES.keys.select { |profile| Ecosystems.primary(profile) == Ecosystems.primary(standard) }.map { |profile| ApplicationRecord.connection.quote(profile) }
      sets = PackageSet.holding_chunks(VulnerabilityMatcher::Chunks.entries_of(sources, standard, false).select(:package_chunk_id))
      "(a.ecosystem IN (#{profiles.join(', ')}) AND a.package_set_id IN (#{sets.to_sql}))"
    end
    parts.any? ? "COALESCE(#{parts.join(' OR ')}, false)" : "false"
  end

  def stale_profiles = profiles_with { |each| each.nil? || each.stale }
  def unreadable_profiles = profiles_with { |each| each&.doubtful }

  # The profiles (each with its Ubuntu Pro ones) whose data is as the block says; one with no data at all is stale.
  def profiles_with(&) = Ecosystems::PROFILES.keys.select { |profile| yield(data.find { |each| each.ecosystem == Ecosystems.primary(profile) }) }

  # sql after ANSWERS_SQL.
  def select(sql, **binds)
    binds = { advisory_ids: advisories.map(&:id), names: advisories.map(&:advisory_id), named:, stale: stale_profiles, unreadable: unreadable_profiles, **host_binds, **binds }
    sql = self.class.bound("#{ANSWERS_SQL} #{sql}", binds, "UNCOMPARED" => -> { uncompared_backports }, "HOLDING" => -> { @holding_sql ||= holding_sql })
    self.class.rows(sql)
  end
end
