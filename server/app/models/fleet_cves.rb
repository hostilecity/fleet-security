# The answers for up to MAX CVEs at once (CVE-SEARCH #554, FR-6.4), for the CVE search: each as FleetCve would give it alone
# (a spec compares them), in a fixed number of statements whatever the number of CVEs and hosts.
#
# One statement counts them all. A host's own reasons for not being known (FleetCve::HOST_REASONS_SQL) hold for every CVE,
# so each distribution's hosts are counted once: all of them, and those with no such reason (clean). What is left is each
# CVE's own hosts, found by its advisories: those with an open finding, with a pair that could not be compared, or with a
# backport that was not. Of a distribution whose data answers for the CVE (FleetCve#answerable), the clean hosts that are
# none of these are not affected. Every other host is affected or not known.
class FleetCves
  MAX = 50

  # last_known: how many of the not affected hosts have been silent for over a day (FleetCve::SILENT_AFTER).
  Counts = Data.define(:hosts, :affected, :not_affected, :last_known) do
    def not_known = hosts - affected - not_affected

    def answer
      return "affected" if affected.positive?

      not_known.positive? || hosts.zero? ? "not_known" : "not_affected"
    end
  end

  # naming: each CVE's advisories by its place in the list (n), an advisory once for each CVE it names. The findings' condition
  # says the ids again, since the planner knows how many findings those have, and nothing of naming: it reads them by their
  # index on the advisory, not the whole table.
  COUNTS_SQL = <<~SQL.squish.freeze
    WITH #{FleetCve::RUNS_SQL}, base AS MATERIALIZED (
      SELECT s.host_id, e.ecosystem, e.package_set_id, #{FleetCve::SILENT_SQL} AS silent,
             CASE #{FleetCve::NOT_EVALUATED_SQL} #{FleetCve::HOST_REASONS_SQL} END IS NULL AS clean
        FROM #{FleetCve::HOSTS_SQL} WHERE s.enrollment_state = 'active'
    ), naming AS MATERIALIZED (
      SELECT * FROM unnest(ARRAY[:places]::int[], ARRAY[:advisory_ids]::bigint[], ARRAY[:names]::varchar[]) AS t(n, advisory_id, name)
    ), own AS (
      SELECT n.n, f.host_id, true AS open FROM naming n JOIN vulnerability_findings f ON f.advisory_id = n.advisory_id
       WHERE f.advisory_id = ANY (ARRAY[:advisory_ids]::bigint[]) AND f.state <> 'resolved'
      UNION ALL
      SELECT n.n, e.host_id, false FROM host_vulnerability_evaluations e CROSS JOIN LATERAL jsonb_array_elements(e.not_evaluated) pair
        JOIN naming n ON n.name = pair ->> 'advisory' WHERE e.not_evaluated_count > 0
      UNCOMPARED
    )
    SELECT NULL::int, ecosystem, count(*), count(*) FILTER (WHERE clean), count(*) FILTER (WHERE clean AND silent), count(*) FILTER (WHERE clean AND #{FleetCve::BESIDE_SQL})
      FROM base b #{FleetCve.other_software_sql('b', 'b.clean')} GROUP BY ecosystem
    UNION ALL
    SELECT o.n, b.ecosystem, count(*) FILTER (WHERE o.open), count(*) FILTER (WHERE b.clean), count(*) FILTER (WHERE b.clean AND b.silent), 0
      FROM (SELECT n, host_id, bool_or(open) AS open FROM own GROUP BY n, host_id) o JOIN base b ON b.host_id = o.host_id GROUP BY o.n, b.ecosystem
  SQL
  # The hosts with a backport of an ecosystem that the matcher has no evidence for (FleetCve#uncompared_backports), and, while
  # the release its backports are built from has no current data, those with any backport of the CVE's sources.
  KEEP_ONLY_SQL = <<~SQL.squish.freeze
    UNION ALL SELECT n.n, b.host_id, false FROM naming n JOIN chunk_matches m ON m.advisory_id = n.advisory_id AND m.ecosystem = :backports_of AND m.keep_only
      JOIN package_sets p ON p.chunk_ids @> ARRAY[m.package_chunk_id] JOIN base b ON b.package_set_id = p.id AND b.ecosystem = :backports_of
  SQL
  BACKPORTS_SQL = <<~SQL.squish.freeze
    UNION ALL SELECT s.n, b.host_id, false FROM unnest(ARRAY[:source_places]::int[], ARRAY[:sources]::varchar[]) AS s(n, source)
      JOIN package_chunk_entries c ON COALESCE(c.source, c.name) = s.source AND LIKE_BACKPORT
      JOIN package_sets p ON p.chunk_ids @> ARRAY[c.package_chunk_id] JOIN base b ON b.package_set_id = p.id AND b.ecosystem = :backports_of
  SQL

  attr_reader :ids

  # ids: CVE ids as FleetCve.normalize gives them.
  def initialize(ids, now: Time.current)
    @ids = ids.uniq.first(MAX)
    @now = now
  end

  # The FleetCve of each id, in the order asked for, with what they read of the advisories already read.
  def cves
    @cves ||= begin
      advisories = Hash.new { |all, id| all[id] = [] }
      (@ids.any? ? FleetCve.naming(@ids).to_a : []).each { |advisory| (AdvisoryCves.of(advisory.advisory_id, advisory.aliases) & @ids).each { |id| advisories[id] << advisory } }
      @packages = AdvisoryPackage.where(advisory_id: advisories.values.flatten.map(&:id).uniq).distinct.pluck(:advisory_id, :ecosystem, :package).group_by(&:first)
      kev = KevEntry.where(cve_id: @ids).index_by(&:cve_id)
      epss = EpssScore.where(cve_id: @ids).index_by(&:cve_id)
      imports = FleetCve::Imports.new(now: @now)
      report_max_age = Setting.vulnerability_badges[:report_max_age]
      @ids.map do |id|
        ecosystems = packages_of(advisories[id].reject(&:withdrawn?)).map(&:first).uniq
        FleetCve.new(id, now: @now, report_max_age:, read: { advisories: advisories[id], ecosystems:, kev: kev[id], epss: epss[id], imports: })
      end
    end
  end

  # The source packages a CVE is about in the fleet's distributions, by name: not those named only for a later release's backports.
  # Of a CVE whose advisories are all withdrawn, those they named: its findings stay open until the hosts are matched again.
  def sources(cve) = packages_of(cve.in_force.presence || cve.advisories).filter_map { |ecosystem, package| package unless Ecosystems.backports_ecosystems.include?(ecosystem) }.uniq.sort

  # { CVE id => Counts }
  def counts
    @counts ||= begin
      totals, own = (cves.any? ? rows : []).partition { |n, *| n.nil? }
      @beside = totals.sum(&:last)
      fleet = totals.to_h { |_, ecosystem, *figures| [ ecosystem, figures ] }
      own = own.group_by(&:first).transform_values { |list| list.to_h { |_, ecosystem, *figures| [ ecosystem, figures ] } }
      cves.each_with_index.to_h do |cve, n|
        mine = own.fetch(n, {})
        # Of each distribution the data answers for: its clean hosts, less the CVE's own.
        clean, silent = [ 1, 2 ].map { |figure| cve.answerable.sum { |profile| fleet.fetch(profile, [ 0, 0, 0 ])[figure] - mine.fetch(profile, [ 0, 0, 0 ])[figure] } }
        [ cve.cve_id, Counts.new(hosts: fleet.values.sum(&:first), affected: mine.values.sum(&:first), not_affected: clean, last_known: silent) ]
      end
    end
  end

  # How many of the hosts that could be checked have, or may have, software that is never compared (FleetCve::BESIDES), whatever
  # the CVE: an answer that a host is not affected says nothing of it.
  def beside = counts && @beside

  private

  def packages_of(advisories) = advisories.flat_map { |advisory| @packages.fetch(advisory.id, []) }.map { |_, ecosystem, package| [ ecosystem, package ] }.uniq

  def rows
    naming = cves.each_with_index.flat_map { |cve, n| cve.advisories.map { |advisory| [ n, advisory.id, advisory.advisory_id ] } }
    places, advisory_ids, names = naming.any? ? naming.transpose : [ [], [], [] ]
    sql = FleetCve.bound(COUNTS_SQL, { places:, advisory_ids:, names:, **cves.first.host_binds }, "UNCOMPARED" => -> { uncompared })
    FleetCve.rows(sql)
  end

  def uncompared
    Ecosystems::BACKPORTS.keys.map do |ecosystem|
      sql = KEEP_ONLY_SQL
      sources = []
      unless FleetCve.backports_current?(ecosystem, now: @now)
        sql += " #{BACKPORTS_SQL.sub('LIKE_BACKPORT') { Ecosystems.backport_like_sql(ecosystem) }}"
        sources = cves.each_with_index.flat_map do |cve, n|
          SignedSources.reported(packages_of(cve.in_force).filter_map { |of, package| package if of == ecosystem }, ecosystem).map { |source| [ n, source ] }
        end
      end
      ApplicationRecord.sanitize_sql_array([ sql, { backports_of: ecosystem, source_places: sources.map(&:first), sources: sources.map(&:last) } ])
    end.join(" ")
  end
end
