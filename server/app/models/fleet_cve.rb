# Whether the fleet is affected by one CVE (API-FINDINGS #553, ADR 0041, FR-6.4): the query object behind the operator API's
# /cves/:id, and later the CVE page and exports. Three answers, never two, for each active host and for the fleet:
#
# - affected: the host has an open or reopened finding of an advisory naming the CVE. A finding kept from an earlier
#   evaluation counts: it was true when last looked at, and nothing has said otherwise.
# - not_known: it has none, and that proves nothing, for the first of these reasons (UNKNOWN):
#   not_evaluated            the host is not evaluated now;
#   cve_not_in_data          no advisory in force names the CVE for the host's distribution;
#   matching_failed          a re-matching run failed, so the hosts may not have been matched with the newest advisories;
#   matching_pending         such a run is queued or running, or the newest import has not started one yet;
#   package_report_pending   the host's newest package list has not been matched;
#   packages_not_checked     the last matching run could not compare a package with an advisory naming the CVE, or its list
#                            of such pairs was cut, so this CVE may be on it.
# - not_affected: none of these. The host's packages were compared with an advisory that names the CVE for its distribution.
#
# The fleet is affected when a host is, else not_known when a host is (or no host is active), else not_affected. It is about
# the packages of the distribution: snaps, vendor repositories and software installed without apt are never compared.
#
# The CVE is found through AdvisoryCves, so a CVE record, a DSA and a USN all count. Read order: the advisories, then
# everything about hosts and runs in one statement, so an import that commits in between shows as matching_pending.
class FleetCve
  ANSWERS = %w[affected not_affected not_known].freeze
  UNKNOWN = %w[not_evaluated cve_not_in_data matching_failed matching_pending package_report_pending packages_not_checked].freeze
  # The most advisory entries (one per advisory, ecosystem and source package) an answer lists.
  PACKAGES_MAX = 1_000

  Summary = Data.define(:hosts, :affected, :not_affected, :not_known, :unknown, :open_findings, :resolved_findings) do
    def answer
      return "affected" if affected.positive?

      not_known.positive? || hosts.zero? ? "not_known" : "not_affected"
    end
  end
  HostAnswer = Data.define(:host_id, :answer, :reason, :open_findings, :resolved_findings)

  # Each active host's answer. named: the profiles the CVE is named for; advisory_ids and names: the advisories naming it.
  # newest import: a stamping one starts a run right after it commits, so one newer than the newest run has not yet (within
  # the time finished runs are kept).
  ANSWERS_SQL = <<~SQL.squish.freeze
    WITH counts AS (
      SELECT host_id, count(*) FILTER (WHERE state <> 'resolved') AS open, count(*) FILTER (WHERE state = 'resolved') AS resolved
        FROM vulnerability_findings WHERE advisory_id = ANY (ARRAY[:advisory_ids]::bigint[]) GROUP BY host_id
    ), runs AS (
      SELECT EXISTS (SELECT 1 FROM evaluation_runs WHERE kind = 'advisories' AND state = 'failed') AS failed,
             EXISTS (SELECT 1 FROM evaluation_runs WHERE kind = 'advisories' AND state IN ('queued', 'running'))
               OR EXISTS (SELECT 1 FROM advisory_imports i WHERE i.state = 'succeeded' AND NOT jsonb_exists(i.counts, 'not_modified') AND i.finished_at > :runs_kept
                             AND i.finished_at > COALESCE((SELECT max(created_at) FROM evaluation_runs WHERE kind = 'advisories'), '-infinity')) AS pending
    ), answers AS (
      SELECT s.host_id, COALESCE(c.open, 0) AS open, COALESCE(c.resolved, 0) AS resolved,
             CASE WHEN c.open > 0 THEN NULL
                  WHEN NOT s.vuln_evaluated OR e.host_id IS NULL THEN 'not_evaluated'
                  WHEN e.ecosystem = ANY (ARRAY[:named]::varchar[]) IS NOT TRUE THEN 'cve_not_in_data'
                  WHEN runs.failed THEN 'matching_failed'
                  WHEN runs.pending THEN 'matching_pending'
                  WHEN p.package_set_id IS DISTINCT FROM e.package_set_id THEN 'package_report_pending'
                  WHEN e.not_evaluated_count > jsonb_array_length(e.not_evaluated)
                    OR EXISTS (SELECT 1 FROM jsonb_array_elements(e.not_evaluated) pair WHERE pair ->> 'advisory' = ANY (ARRAY[:names]::varchar[]))
                    THEN 'packages_not_checked' END AS reason
        FROM host_compliance_summaries s CROSS JOIN runs
        LEFT JOIN host_vulnerability_evaluations e ON e.host_id = s.host_id
        LEFT JOIN host_package_sets p ON p.host_id = s.host_id
        LEFT JOIN counts c ON c.host_id = s.host_id
       WHERE s.enrollment_state = 'active'
    )
  SQL
  SUMMARY_SQL = <<~SQL.squish.freeze
    SELECT reason, open > 0, count(*), sum(open)::bigint, sum(resolved)::bigint FROM answers GROUP BY 1, 2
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

  def initialize(cve_id, now: Time.current)
    @cve_id = cve_id
    @now = now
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

  # The fleet's counts, in one statement.
  def summary
    @summary ||= begin
      rows = select("#{ANSWERS_SQL} #{SUMMARY_SQL}")
      by = rows.group_by { |reason, open, *| open ? "affected" : (reason ? "not_known" : "not_affected") }.transform_values { |list| list.sum { |row| row[2] } }
      unknown = rows.filter_map { |reason, _, hosts| [ reason, hosts ] if reason }.to_h
      Summary.new(hosts: rows.sum { |row| row[2] }, affected: by.fetch("affected", 0), not_affected: by.fetch("not_affected", 0), not_known: by.fetch("not_known", 0),
                  unknown: UNKNOWN.filter_map { |reason| [ reason, unknown[reason] ] if unknown[reason] }.to_h,
                  open_findings: rows.sum { |row| row[3] }, resolved_findings: rows.sum { |row| row[4] })
    end
  end

  # The active hosts with this answer, by id, after a host id: at most limit HostAnswers.
  def hosts(answer:, limit:, after: 0)
    select("#{ANSWERS_SQL} SELECT host_id, reason, open, resolved FROM answers WHERE host_id > :after AND #{CONDITIONS.fetch(answer)} ORDER BY host_id LIMIT :limit",
           after:, limit:).map { |host_id, reason, open, resolved| HostAnswer.new(host_id:, answer:, reason:, open_findings: open, resolved_findings: resolved) }
  end

  private

  def select(sql, **binds)
    binds = { advisory_ids: advisories.map(&:id), names: advisories.map(&:advisory_id), named:, runs_kept: @now - EvaluationRun::KEPT, **binds }
    ApplicationRecord.connection.select_all(ApplicationRecord.sanitize_sql_array([ sql, binds ])).cast_values
  end
end
