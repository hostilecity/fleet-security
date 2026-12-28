# One CVE in CISA's Known Exploited Vulnerabilities catalog (VT-S02, ADR 0032), as the last stored KEV import left it.
# Rule N1 uses it whatever its age (B1): staleness is shown at read time and never rewrites anything. Only the fields
# the triage and the screens use are kept; vendor and product are capped, cleaned text.
#
# due_date is the date CISA sets for US federal agencies, never the operator's deadline; nil when the catalog gives none.
# known_ransomware is true when the catalog says "Known". Its other word is "Unknown", so false means not known, never no:
# read ransomware instead (KEV-DETAILS #557).
class KevEntry < ApplicationRecord
  # true, or nil when it is not known.
  def ransomware = known_ransomware || nil

  # The row ids of the advisories naming a CVE whose due date is before the day, for FleetFindings. By the unique
  # advisory_id index and the GIN index on aliases, from the catalog's few thousand rows.
  DUE_BEFORE_SQL = <<~SQL.squish.freeze
    WITH k AS (SELECT cve_id FROM kev_entries WHERE due_date < :day)
    SELECT a.id FROM k JOIN advisories a ON a.advisory_id = ANY (#{AdvisoryCves.forms_sql('k.cve_id')})
    UNION
    SELECT a.id FROM k JOIN advisories a ON a.aliases && #{AdvisoryCves.forms_sql('k.cve_id')}
  SQL

  def self.advisory_ids_due_before(day) = connection.select_values(sanitize_sql_array([ DUE_BEFORE_SQL, { day: } ]))
end
