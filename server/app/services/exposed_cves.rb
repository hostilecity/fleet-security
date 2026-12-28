# Counts the CVEs with the most affected hosts, for the list on the CVE search page (CVE-SEARCH #554, FR-6.4): every known
# exploited one, up to KEPT, and the KEPT others with the most hosts. Counting them reads every open finding of the fleet, so
# ExposedCvesJob does it hourly and after each run over the findings, and the page says when; a CVE's own page counts its hosts as it is opened.
#
# A host at a time, through the findings' own index, so the memory used does not grow with the fleet. A CVE is counted once a
# host, whichever of its advisories (its own record, a DSA, a USN) and packages the findings are of.
module ExposedCves
  KEPT = 100
  EVERY = 1.hour
  BUILT = "exposed_cves_built".freeze # TriageCheckpoint's name

  SQL = <<~SQL.squish.freeze
    WITH named AS MATERIALIZED (
      SELECT a.id, c.cve_id FROM advisories a CROSS JOIN LATERAL unnest(#{AdvisoryCves::A_SQL}) AS c(cve_id)
       WHERE a.withdrawn_at IS NULL AND EXISTS (SELECT 1 FROM vulnerability_findings f WHERE f.advisory_id = a.id)
    ), counted AS (
      SELECT h.cve_id, count(*) AS hosts, count(*) FILTER (WHERE h.fix) AS fix, count(*) FILTER (WHERE h.reboot AND NOT h.fix) AS reboot,
             count(*) FILTER (WHERE h.kernel AND NOT h.reboot AND NOT h.fix) AS kernel, count(*) FILTER (WHERE h.ignorable) AS ignorable
        FROM host_compliance_summaries s CROSS JOIN LATERAL (
          SELECT n.cve_id, bool_or(#{FleetCveHosts::FIX_SQL}) AS fix, #{FleetCveHosts::REBOOT_SQL} AS reboot, #{FleetCveHosts::KERNEL_SQL} AS kernel, #{FleetCveHosts::IGNORABLE_SQL} AS ignorable
            FROM vulnerability_findings f JOIN named n ON n.id = f.advisory_id WHERE f.host_id = s.host_id AND f.state <> 'resolved' GROUP BY n.cve_id) h
       WHERE s.enrollment_state = 'active' GROUP BY h.cve_id
    ), ranked AS (
      SELECT c.*, k.cve_id IS NOT NULL AS exploited, row_number() OVER (PARTITION BY k.cve_id IS NOT NULL ORDER BY c.hosts DESC, c.cve_id DESC) AS place
        FROM counted c LEFT JOIN kev_entries k ON k.cve_id = c.cve_id
    )
    SELECT cve_id, exploited, hosts, fix, reboot, kernel, ignorable FROM ranked WHERE place <= :kept
  SQL

  module_function

  def built_at = TriageCheckpoint.at(BUILT)

  # A minute early, so a run that starts a little sooner than the last one did is not put off to the next.
  def due?(now: Time.current) = built_at.then { |at| at.nil? || at <= now - EVERY + 1.minute }

  # Counts them again and returns how many it kept. Open pages are refreshed only when something changed.
  def build!(now: Time.current)
    columns = %i[cve_id known_exploited hosts fix_hosts reboot_hosts kernel_hosts ignorable_hosts]
    rows = ApplicationRecord.transaction do
      ApplicationRecord.connection.execute("SET LOCAL jit = off")
      ApplicationRecord.connection.select_all(ApplicationRecord.sanitize_sql_array([ SQL, { kept: KEPT, **FleetCveHosts::WORK_RULES } ])).cast_values
    end
    changed = ExposedCve.transaction do
      next false if ExposedCve.pluck(*columns).sort == rows.sort_by(&:first)

      ExposedCve.delete_all
      ExposedCve.insert_all!(rows.map { |row| columns.zip(row).to_h }) if rows.any?
      true
    end
    TriageCheckpoint.move!(BUILT, now)
    FleetBroadcast.refresh if changed
    rows.size
  end
end
