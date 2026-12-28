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

  # SQL for every id or alias that names a CVE whose due date is before :day (AdvisoryCves.forms), for FleetFindings.
  NAMES_DUE_BEFORE_SQL = "SELECT unnest(#{AdvisoryCves.forms_sql('k.cve_id')}) FROM kev_entries k WHERE k.due_date < :day".freeze
end
