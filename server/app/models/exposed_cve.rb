# One of the CVEs with the most affected hosts, for the list on the CVE search page (CVE-SEARCH #554), rebuilt whole by
# ExposedCves: how many active hosts have an open finding of it, and what is left to do on how many of them, each host once
# (FleetCveHosts::WORK): an update is waiting (fix_hosts), only a reboot is left (reboot_hosts), a new kernel package has to be
# installed (kernel_hosts), part of it has a fix (part_hosts), the fix is in Ubuntu Pro (pro_hosts), or its findings are all
# ignorable (ignorable_hosts). The rest have no fix yet.
class ExposedCve < ApplicationRecord
  self.primary_key = :cve_id

  # Known exploited first, then most hosts.
  scope :ranked, -> { order(known_exploited: :desc, hosts: :desc, cve_id: :desc) }

  def readonly? = persisted?

  # { one of FleetCveHosts::WORK => hosts }, those with any.
  def work = ExposedCves::WORK.index_with { |work| self[:"#{work}_hosts"] }.select { |_, count| count.positive? }
end
