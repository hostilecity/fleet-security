# One CVE in CISA's Known Exploited Vulnerabilities catalog (VT-S02, ADR 0032), as the last stored KEV import left it.
# Rule N1 uses it whatever its age (B1): staleness is shown at read time and never rewrites anything. Only the fields
# the triage and the screens use are kept; vendor and product are capped, cleaned text.
#
# known_ransomware is true when the catalog says "Known". Its other word is "Unknown", so false means not known, never no:
# read ransomware instead (KEV-DETAILS #557).
class KevEntry < ApplicationRecord
  # true, or nil when it is not known.
  def ransomware = known_ransomware || nil
end
