# The deadline of each affected host on a CVE's page (SLA-POLICY #551, ADR 0051; approved mockup docs/mockups/enterprise/cve-deadlines.html):
# of its findings of the CVE, the most pressing, as on the host's own tab. CISA's date is a fact of the CVE and takes no part. Nothing
# without a policy.
class CveDeadlines
  attr_reader :now

  # cve: its FleetCve. rows: the affected hosts of a page (FleetCveHosts::Row).
  def initialize(cve, rows, now: Time.current)
    @cve = cve
    @rows = rows
    @now = now
    @policy = DeadlinePolicy.current
  end

  def on? = !@policy.nil?

  # What a host's findings say (HostFindingDeadlines::Row).
  def [](row) = HostFindingDeadlines.worst(row.findings.map { |finding| state[finding] })

  # How many active hosts have an overdue finding of the CVE, on whatever page.
  def overdue
    @overdue ||= VulnerabilityFinding.active.where(advisory_id: @cve.advisories.map(&:id)).where(FleetFindings::OVERDUE_SQL, now:)
                                     .where(host_id: HostComplianceSummary.where(enrollment_state: "active").select(:host_id)).distinct.count(:host_id)
  end

  def reported_at(row) = (@reported_at ||= HostPackageSet.where(host_id: host_ids).pluck(:host_id, :received_at).to_h)[row.host.id]

  private

  def host_ids = @rows.map { |row| row.host.id }

  def state = @state ||= Deadlines::State.new(@rows.flat_map(&:findings), caveats: HostFindingDeadlines.caveats(host_ids, now:), now:)
end
