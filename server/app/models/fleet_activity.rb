# "Since yesterday" on the overview (UX-OVERVIEW #541, FR-6.2): what the last WINDOW changed, newest first, at most MAX entries. Each is
# read from what was recorded when it happened, by its time, and says who or what caused it:
#
# - joined: hosts that enrolled for the first time (the audit log), and whether they have reported packages yet;
# - listed: CVEs CISA added to its list, that hosts here have;
# - updated, rebooted: findings that updates and reboots cleared, as the hosts' own reports showed it (VulnerabilityWorkEvent);
# - advisories: findings opened by advisories that were new. More than FINDINGS_MAX are said as "more than", and an import of more
#   than ADVISORIES_MAX new ones, a first one, says only that;
# - fixed, failing: CIS-aligned checks that failed and now pass, and the reverse, on hosts, not through a change of the rule.
#
# Six statements, each bounded by the window's rows and by the limits above.
class FleetActivity
  WINDOW = 1.day
  MAX = 6
  NAMES = 2
  HOSTS_MAX = 1_000
  FINDINGS_MAX = 10_000
  ADVISORIES_MAX = 2_000
  CHECKS_MAX = 10_000
  LISTED_MAX = 20

  # count: hosts for joined, findings for updated, rebooted and advisories, checks for fixed and failing. more: count is a limit reached.
  # waiting: hosts that joined and have not reported their packages.
  Entry = Data.define(:kind, :at, :count, :hosts, :names, :waiting, :cves, :more) do
    def initialize(kind:, at:, count: 0, hosts: 0, names: [], waiting: 0, cves: [], more: false) = super
  end

  JOINED = <<~SQL.squish.freeze
    SELECT max(j.occurred_at), count(*), count(*) FILTER (WHERE NOT EXISTS (SELECT 1 FROM host_package_sets p WHERE p.host_id = j.id)),
           array_to_json((array_agg(j.name ORDER BY j.occurred_at DESC, j.id))[1:#{NAMES}])
      FROM (SELECT h.id, h.name, min(e.occurred_at) AS occurred_at FROM audit_entries e
              JOIN hosts h ON h.id = e.target_id AND h.enrollment_state = 'active'
             WHERE e.action = 'host.enrolled' AND e.occurred_at >= :since AND e.target_type = 'Host'
               AND NOT EXISTS (SELECT 1 FROM audit_entries o WHERE o.target_type = 'Host' AND o.target_id = e.target_id AND o.action = 'host.enrolled' AND o.occurred_at < :since)
             GROUP BY h.id, h.name LIMIT #{HOSTS_MAX + 1}) j
  SQL
  WORK = <<~SQL.squish.freeze
    SELECT w.kind, max(w.occurred_at), sum(w.findings_cleared)::bigint, count(DISTINCT w.host_id) FROM vulnerability_work_events w
     WHERE w.occurred_at >= :since AND w.kind IN ('upgrade', 'reboot') GROUP BY w.kind
  SQL
  ADVISORIES = <<~SQL.squish.freeze
    WITH added AS MATERIALIZED (SELECT id, created_at FROM advisories WHERE created_at >= :since LIMIT #{ADVISORIES_MAX + 1}),
         size AS (SELECT count(*) AS n, max(created_at) AS at FROM added)
    SELECT (SELECT n FROM size), COALESCE(max(o.first_seen_at), (SELECT at FROM size)), count(*), count(DISTINCT o.host_id)
      FROM (SELECT f.host_id, f.first_seen_at FROM added JOIN vulnerability_findings f ON f.advisory_id = added.id AND f.first_seen_at >= :since
             WHERE (SELECT n FROM size) <= #{ADVISORIES_MAX} LIMIT #{FINDINGS_MAX + 1}) o
  SQL
  # The newest import that added entries, and the CVEs dated yesterday or later that active hosts have an open finding of, but not an ignorable one: a row for
  # each, and one with no CVE for the hosts that have any of them.
  LISTED = <<~SQL.squish.freeze
    SELECT i.finished_at, l.cve_id, l.hosts
      FROM (SELECT max(finished_at) AS finished_at FROM signal_imports
             WHERE signal = 'kev' AND state = 'succeeded' AND finished_at >= :since AND COALESCE((counts ->> 'added')::integer, 0) > 0) i
      CROSS JOIN LATERAL (
        SELECT k.cve_id, count(DISTINCT s.host_id) AS hosts
          FROM (SELECT cve_id FROM kev_entries WHERE date_added >= :listed_since AND i.finished_at IS NOT NULL ORDER BY date_added DESC, cve_id LIMIT #{LISTED_MAX}) k
          CROSS JOIN LATERAL unnest(ARRAY[''] || ARRAY[:prefixes]::text[]) AS prefix
          JOIN advisories a ON a.advisory_id = prefix || k.cve_id OR a.aliases @> ARRAY[(prefix || k.cve_id)::varchar]
          JOIN vulnerability_findings f ON f.advisory_id = a.id AND f.state <> 'resolved' AND f.bucket IS DISTINCT FROM #{VulnerabilityTriage::BUCKETS.fetch('ignorable')}
          JOIN host_compliance_summaries s ON s.host_id = f.host_id AND s.enrollment_state = 'active'
         GROUP BY GROUPING SETS ((k.cve_id), ()) HAVING count(*) > 0) l
     ORDER BY l.cve_id NULLS LAST
  SQL
  # The checks whose result went from one to the other in the window and is still that, by rule versions older than the window.
  CHECKS = <<~SQL.squish.freeze
    SELECT c.to_result, max(c.at), count(*), count(DISTINCT c.host_id), min(h.name)
      FROM (SELECT DISTINCT ON (c.host_id, c.cis_rule_id) c.host_id, c.to_result, c.occurred_at AS at FROM cis_result_changes c
              JOIN cis_rule_versions v ON v.id = c.cis_rule_version_id AND v.created_at < :since
              JOIN cis_results r ON r.host_id = c.host_id AND r.cis_rule_id = c.cis_rule_id AND r.result = c.to_result
             WHERE c.occurred_at >= :since AND NOT c.after_reenrollment
               AND ((c.from_result = 'fail' AND c.to_result = 'pass') OR (c.from_result = 'pass' AND c.to_result = 'fail'))
             ORDER BY c.host_id, c.cis_rule_id, c.occurred_at DESC LIMIT #{CHECKS_MAX + 1}) c
      JOIN hosts h ON h.id = c.host_id AND h.enrollment_state = 'active'
     GROUP BY c.to_result
  SQL

  def initialize(now: Time.current)
    @now = now
    @since = now - WINDOW
  end

  def entries = @entries ||= [ joined, *listed, *work, advisories, *checks ].compact.sort_by { |entry| -entry.at.to_f }.first(MAX)

  # When CISA's newest additions arrived, when that was in the window and hosts here have one.
  def listed_at = listed.first&.at
  def listed_since = @since.utc.to_date

  private

  def rows(sql, **binds)
    result = ApplicationRecord.connection.select_all(ApplicationRecord.sanitize_sql_array([ sql, { since: @since, **binds } ]))
    result.cast_values.map { |row| Array(row) }
  end

  def joined
    at, count, waiting, names = rows(JOINED).first
    Entry.new(kind: :joined, at: time(at), count: [ count, HOSTS_MAX ].min, waiting:, names:, more: count > HOSTS_MAX) if count.positive?
  end

  def listed
    @listed ||= rows(LISTED, listed_since:, prefixes: Ecosystems::ADVISORY_PREFIXES).group_by(&:first).map do |at, found|
      Entry.new(kind: :listed, at: time(at), cves: found.filter_map(&:second), hosts: found.last.last)
    end
  end

  def work
    rows(WORK).map { |kind, at, findings, hosts| Entry.new(kind: kind == "reboot" ? :rebooted : :updated, at: time(at), count: findings, hosts:) }
  end

  def advisories
    added, at, count, hosts = rows(ADVISORIES).first
    return Entry.new(kind: :many_advisories, at: time(at), count: ADVISORIES_MAX, more: true) if added > ADVISORIES_MAX

    Entry.new(kind: :advisories, at: time(at), count: [ count, FINDINGS_MAX ].min, hosts:, more: count > FINDINGS_MAX) if count.positive?
  end

  def checks
    rows(CHECKS).map { |result, at, count, hosts, name| Entry.new(kind: result == "pass" ? :fixed : :failing, at: time(at), count: [ count, CHECKS_MAX ].min, hosts:, names: [ name ], more: count > CHECKS_MAX) }
  end

  def time(value) = value.in_time_zone
end
