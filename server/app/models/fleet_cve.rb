# Whether the fleet is affected by one CVE (API-FINDINGS #553, ADR 0041, FR-6.4): the query object behind the operator API's
# /cves/:id, and later the CVE page and exports. Three answers, never two, for each active host and for the fleet:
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
  BESIDES = %w[snaps_installed apt_sources_outside_baseline vendor_packages_untracked baseline_unknown].freeze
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

  # Each active host's answer. named, stale and unreadable: the profiles that are; advisory_ids and names: the advisories
  # naming the CVE; UNCOMPARED: see uncompared_backports. An import that kept data or changed some starts a run right after
  # it commits, so one newer than the newest run has not yet (within the time finished runs are kept).
  ANSWERS_SQL = <<~SQL.squish.freeze
    WITH counts AS (
      SELECT host_id, count(*) FILTER (WHERE state <> 'resolved') AS open, count(*) FILTER (WHERE state = 'resolved') AS resolved
        FROM vulnerability_findings WHERE advisory_id = ANY (ARRAY[:advisory_ids]::bigint[]) GROUP BY host_id
    ), runs AS (
      SELECT EXISTS (SELECT 1 FROM evaluation_runs WHERE kind = 'advisories' AND state = 'failed') AS failed,
             EXISTS (SELECT 1 FROM evaluation_runs WHERE kind = 'advisories' AND state IN ('queued', 'running'))
               OR EXISTS (SELECT 1 FROM advisory_imports i WHERE i.state = 'succeeded' AND NOT jsonb_exists(i.counts, 'not_modified') AND i.finished_at > :runs_kept
                             AND (cardinality(i.ecosystems) > 0 OR COALESCE(i.changed_packages, '{}') <> '{}')
                             AND i.finished_at > COALESCE((SELECT max(created_at) FROM evaluation_runs WHERE kind = 'advisories'), '-infinity')) AS pending
    ), answers AS (
      SELECT s.host_id, COALESCE(c.open, 0) AS open, COALESCE(c.resolved, 0) AS resolved, e.ecosystem,
             CASE WHEN c.open > 0 THEN NULL
                  WHEN NOT s.vuln_evaluated OR e.host_id IS NULL THEN 'not_evaluated'
                  WHEN e.ecosystem = ANY (ARRAY[:named]::varchar[]) IS NOT TRUE THEN 'cve_not_in_data'
                  WHEN e.ecosystem = ANY (ARRAY[:stale]::varchar[]) THEN 'advisory_data_stale'
                  WHEN e.ecosystem = ANY (ARRAY[:unreadable]::varchar[]) THEN 'advisory_data_unreadable'
                  WHEN runs.failed OR (q.host_id IS NOT NULL AND q.check_at IS NULL) THEN 'matching_failed'
                  WHEN runs.pending OR q.host_id IS NOT NULL THEN 'matching_pending'
                  WHEN p.received_at IS NULL OR p.received_at < :report_since THEN 'package_report_old'
                  WHEN p.package_set_id IS DISTINCT FROM e.package_set_id THEN 'package_report_pending'
                  WHEN jsonb_array_length(p.skipped) > 0 OR p.warnings @> '[{"field": "packages"}]'
                    OR e.not_evaluated_count > jsonb_array_length(e.not_evaluated)
                    OR EXISTS (SELECT 1 FROM jsonb_array_elements(e.not_evaluated) pair WHERE pair ->> 'advisory' = ANY (ARRAY[:names]::varchar[]))
                    THEN 'packages_not_checked'
                  WHEN UNCOMPARED THEN 'backport_not_compared' END AS reason
        FROM host_compliance_summaries s CROSS JOIN runs
        LEFT JOIN host_vulnerability_evaluations e ON e.host_id = s.host_id
        LEFT JOIN host_package_sets p ON p.host_id = s.host_id
        LEFT JOIN host_job_requests q ON q.host_id = s.host_id AND q.kind = 'matching'
        LEFT JOIN counts c ON c.host_id = s.host_id
       WHERE s.enrollment_state = 'active'
    )
  SQL
  SUMMARY_SQL = <<~SQL.squish.freeze
    SELECT reason, open > 0, count(*), sum(open)::bigint, sum(resolved)::bigint FROM answers GROUP BY 1, 2
  SQL
  # The not affected hosts by their apt sources and whether they have vendor packages and snaps, from the facts of their last
  # config report, each host's unpacked once (they are large): few rows, since a fleet's hosts share their sources. read: it is the current machine's, fresh, and has
  # both facts about sources.
  BESIDES_SQL = <<~SQL.squish.freeze
    SELECT a.ecosystem, h.sources, h.vendor, h.snaps, h.read, count(*) FROM answers a LEFT JOIN LATERAL (
      SELECT f.sources, CASE WHEN f.vendor ->> 'state' = 'ok' THEN jsonb_array_length(f.vendor -> 'value') > 0 END AS vendor,
             f.snaps ->> 'state' = 'ok' AND f.snaps ->> 'value' <> '0' AS snaps,
             f.sources ->> 'state' = 'ok' AND f.vendor ->> 'state' = 'ok' AND LEAST(c.collected_at, c.received_at) > :facts_since
               AND NOT EXISTS (SELECT 1 FROM agent_credentials k WHERE k.host_id = c.host_id AND k.created_at > c.received_at) AS read
        FROM host_configs c, jsonb_to_record(c.facts) AS r("apt.sources" jsonb, "apt.vendor_packages" jsonb, "snaps.count" jsonb),
             LATERAL (SELECT r."apt.sources" AS sources, r."apt.vendor_packages" AS vendor, r."snaps.count" AS snaps) f
       WHERE c.host_id = a.host_id) h ON true
     WHERE a.open = 0 AND a.reason IS NULL GROUP BY 1, 2, 3, 4, 5
  SQL
  CONDITIONS = { "affected" => "open > 0", "not_affected" => "open = 0 AND reason IS NULL", "not_known" => "reason IS NOT NULL" }.freeze

  # "CVE-2026-1234" for any case of it, with spaces around it, or nil when it is no CVE id.
  def self.normalize(id)
    id = id.to_s.strip.upcase
    id if id.match?(AdvisoryCves::PATTERN)
  end

  # The advisories' row ids, for FleetFindings.
  def self.advisory_ids(cve) = naming(cve).pluck(:id)

  # The advisories naming the CVE, by the unique advisory_id index and the GIN index on aliases.
  def self.naming(cve)
    forms = AdvisoryCves.forms(cve)
    Advisory.where(advisory_id: forms).or(Advisory.where("advisories.aliases && ARRAY[?]::varchar[]", forms))
  end

  attr_reader :cve_id

  # report_max_age: the badge setting, when the caller has read it already.
  def initialize(cve_id, now: Time.current, report_max_age: Setting.vulnerability_badges[:report_max_age])
    @cve_id = cve_id
    @now = now
    @report_max_age = report_max_age
  end

  # Those in force first, the CVE's own records before the DSAs and USNs, then by id.
  def advisories
    @advisories ||= self.class.naming(cve_id).to_a.sort_by { |a| [ a.withdrawn? ? 1 : 0, AdvisoryCves.own_record?(a.advisory_id, cve_id) ? 0 : 1, a.advisory_id ] }
  end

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
  def severity = advisories.reject(&:withdrawn?).map(&:severity).min_by { |severity| Advisory::SEVERITIES.index(severity) }

  def kev = defined?(@kev) ? @kev : @kev = KevEntry.find_by(cve_id:)
  def epss = defined?(@epss) ? @epss : @epss = EpssScore.find_by(cve_id:)

  # The matching profiles an advisory in force names the CVE for. An entry read only for a release's backports says nothing
  # about the release's own packages, so it does not count.
  def named
    @named ||= begin
      ecosystems = AdvisoryPackage.where(advisory_id: advisories.reject(&:withdrawn?).map(&:id)).distinct.pluck(:ecosystem)
      Ecosystems::PROFILES.keys.select { |profile| Ecosystems.reads(profile).any? { |ecosystem, role| role != "backports" && ecosystems.include?(ecosystem) } }
    end
  end

  # One Source for each distribution's standard profile, in three queries.
  def data
    @data ||= begin
      refused = Advisories::Freshness.refused_imports.values.reduce({}, :merge) # { ecosystem => [records, import id] }
      doubtful = AdvisoryImport.where(id: refused.values.map(&:last)).pluck(:id, :problems, Arel.sql("(counts ->> 'malformed')::integer"))
                               .filter_map { |id, problems, malformed| id if may_name?(problems, malformed) }
      Advisories::Freshness.statuses(now: @now, refused: false).map do |status|
        read = Ecosystems.reads(status.ecosystem).reject { |_, role| role == "backports" }.keys
        Source.new(ecosystem: status.ecosystem, updated_at: status.updated_at, stale: status.stale, unreadable: refused.values_at(*read).compact.sum(&:first),
                   doubtful: refused.values_at(*read).compact.any? { |_, id| doubtful.include?(id) })
      end
    end
  end

  # { a BESIDES code => how many not affected hosts it holds for }, only the codes with any, in one statement. The answer
  # says nothing about that software.
  def besides
    @besides ||= begin
      counts = Hash.new(0)
      select("#{answers_sql} #{BESIDES_SQL}").each do |ecosystem, sources, vendor, snaps, read, hosts|
        id, version = Ecosystems::TABLE.key(Ecosystems.primary(ecosystem))
        os = { "id" => id, "version_id" => version }
        outside = sources && BaselineEvaluation.new(os:, facts: { "apt.sources" => sources.is_a?(String) ? JSON.parse(sources) : sources }, dated_at: @now, now: @now).find("apt_sources_outside_baseline")
        { "snaps_installed" => snaps, "apt_sources_outside_baseline" => outside, "vendor_packages_untracked" => vendor, "baseline_unknown" => !read }.each { |code, holds| counts[code] += hosts if holds }
      end
      BESIDES.filter_map { |code| [ code, counts[code] ] if counts[code].positive? }.to_h
    end
  end

  # The fleet's counts, in one statement.
  def summary
    @summary ||= begin
      rows = select("#{answers_sql} #{SUMMARY_SQL}")
      by = rows.group_by { |reason, open, *| open ? "affected" : (reason ? "not_known" : "not_affected") }.transform_values { |list| list.sum { |row| row[2] } }
      unknown = rows.filter_map { |reason, _, hosts| [ reason, hosts ] if reason }.to_h
      Summary.new(hosts: rows.sum { |row| row[2] }, affected: by.fetch("affected", 0), not_affected: by.fetch("not_affected", 0), not_known: by.fetch("not_known", 0),
                  unknown: UNKNOWN.filter_map { |reason| [ reason, unknown[reason] ] if unknown[reason] }.to_h,
                  open_findings: rows.sum { |row| row[3] }, resolved_findings: rows.sum { |row| row[4] })
    end
  end

  # The active hosts with this answer, by id, after a host id: at most limit HostAnswers.
  def hosts(answer:, limit:, after: 0)
    select("#{answers_sql} SELECT host_id, reason, open, resolved FROM answers WHERE host_id > :after AND #{CONDITIONS.fetch(answer)} ORDER BY host_id LIMIT :limit",
           after:, limit:).map { |host_id, reason, open, resolved| HostAnswer.new(host_id:, answer:, reason:, open_findings: open, resolved_findings: resolved) }
  end

  private

  def answers_sql = ANSWERS_SQL.sub("UNCOMPARED") { uncompared_backports }

  # Whether one of the records an import could not read may name the CVE: each may, but one whose id was read and is another
  # CVE's own record (DEBIAN-CVE-…, UBUNTU-CVE-…). A DSA or USN can name any CVE, and so can a record with no id, or one
  # that is not listed because the import keeps only the first of them (Advisories::Import::PROBLEM_LIMIT).
  def may_name?(problems, malformed)
    problems.size < malformed.to_i || problems.any? do |problem|
      other = AdvisoryCves.cve(problem["id"])
      other.nil? || other == cve_id || !AdvisoryCves.own_record?(problem["id"], other)
    end
  end

  # SQL for "the host's set (e) has a backport that no data compared": one the matcher has a keep_only verdict of an advisory
  # naming the CVE for, or, while the release backports are built from has no full import or a stale one, any backport of a
  # source the CVE is named for.
  def uncompared_backports
    @uncompared_backports ||= Ecosystems::BACKPORTS.keys.map do |ecosystem|
      chunks = [ ChunkMatch.where(ecosystem:, advisory_id: advisories.map(&:id), keep_only: true) ]
      at = Backports.full_imports(Ecosystems.backports_from(ecosystem)).maximum(:finished_at)
      if at.nil? || at < @now - Advisories.config.max_age
        sources = AdvisoryPackage.where(advisory_id: advisories.reject(&:withdrawn?).map(&:id), ecosystem:).distinct.pluck(:package)
        chunks << VulnerabilityMatcher::Chunks.entries_of(sources, ecosystem, true)
      end
      sets = chunks.map { |rows| "e.package_set_id IN (#{PackageSet.holding_chunks(rows.select(:package_chunk_id)).to_sql})" }
      "(e.ecosystem = #{ApplicationRecord.connection.quote(ecosystem)} AND (#{sets.join(' OR ')}))"
    end.join(" OR ")
  end

  # The profiles (each with its Ubuntu Pro ones) whose data is as the block says; one with no data at all is stale.
  def profiles_with(&) = Ecosystems::PROFILES.keys.select { |profile| yield(data.find { |each| each.ecosystem == Ecosystems.primary(profile) }) }

  def select(sql, **binds)
    binds = { advisory_ids: advisories.map(&:id), names: advisories.map(&:advisory_id), named:, runs_kept: @now - EvaluationRun::KEPT, report_since: @now - @report_max_age,
              stale: profiles_with { |each| each.nil? || each.stale }, unreadable: profiles_with { |each| each&.doubtful }, facts_since: @now - ProEvidence::FRESH, **binds }
    ApplicationRecord.connection.select_all(ApplicationRecord.sanitize_sql_array([ sql, binds ])).cast_values
  end
end
