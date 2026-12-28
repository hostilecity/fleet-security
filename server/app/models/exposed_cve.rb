# One of the CVEs with the most affected hosts, for the list on the CVE search page (CVE-SEARCH #554), rebuilt whole by
# ExposedCves: how many active hosts have an open finding of it, and on how many of those an update is waiting (fix_hosts), only
# a reboot is left (reboot_hosts), or a new kernel package has to be installed
# (kernel_hosts), or its findings are all ignorable (ignorable_hosts), each host counted once.
class ExposedCve < ApplicationRecord
  self.primary_key = :cve_id

  # Known exploited first, then most hosts.
  scope :ranked, -> { order(known_exploited: :desc, hosts: :desc, cve_id: :desc) }

  def readonly? = persisted?
end
