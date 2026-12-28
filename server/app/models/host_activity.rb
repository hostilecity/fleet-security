# "Recent changes" on a host's page (UX-HOST #543, FR-6.2; approved mockups enterprise/host.html and host-silent.html): the newest MAX of
# what was recorded about the host when it happened, each by its own time. Its histories are whole in the page's disclosures and the audit log.
#
# - listed: a CVE of a known exploited flaw it still has came onto CISA's list (that day; the list gives no time);
# - updated, kernel_installed, rebooted: what its own reports show it did, with the findings that cleared (VulnerabilityWorkEvent);
# - accepted, control: a decision on one of its findings, and until when while it has not ended;
# - offline, online: it went silent, and came back;
# - heartbeat: the last one, while it is silent.
#
# Three statements, each at most MAX rows but the updates, which are counted by the report that showed them.
class HostActivity
  MAX = 6
  WORK = { "upgrade" => :updated, "kernel_installed" => :kernel_installed, "reboot" => :rebooted }.freeze

  # at: a time, or a date for listed. names: packages, kernels or CVEs.
  Entry = Data.define(:kind, :at, :names, :findings, :until) do
    def initialize(kind:, at:, names: [], findings: 0, until: nil) = super
  end

  def initialize(host, summary:)
    @host = host
    @summary = summary
  end

  def entries
    @entries ||= [ *listed, *work, *decisions, *statuses, *heartbeat ].sort_by { |entry| [ entry.at.is_a?(Date) ? entry.at.in_time_zone("UTC") : entry.at, entry.kind == :heartbeat ? 0 : 1 ] }.last(MAX).reverse
  end

  private

  def listed
    @summary.known_exploited.select { |row| row.cve_id && row.listed_on }.uniq(&:cve_id).group_by(&:listed_on)
            .map { |day, rows| Entry.new(kind: :listed, at: day, names: rows.map(&:cve_id)) }
  end

  def work
    VulnerabilityWorkEvent.where(host_id: @host.id, occurred_at: (@summary.now - HostVulnerabilityWork::WINDOW)..).group(:kind, :occurred_at).order(occurred_at: :desc).limit(MAX)
                          .pluck(:kind, :occurred_at, Arel.sql("array_agg(DISTINCT subject ORDER BY subject)"), Arel.sql("sum(findings_cleared)::bigint"))
                          .map { |kind, at, names, findings| Entry.new(kind: WORK.fetch(kind), at:, names:, findings:) }
  end

  def decisions
    FindingDecision.where(host_id: @host.id).joins(:advisory).order(created_at: :desc, id: :desc).limit(MAX).pluck(:kind, :created_at, :expires_on, :ended_at, "advisories.advisory_id")
                   .map { |kind, at, expires_on, ended_at, id| Entry.new(kind: kind == "control" ? :control : :accepted, at:, names: [ id ], until: (expires_on unless ended_at)) }
  end

  def statuses
    @host.status_events.where(to_status: %w[offline online]).where.not(from_status: nil).order(occurred_at: :desc, id: :desc).limit(MAX)
         .pluck(:from_status, :to_status, :occurred_at)
         .filter_map { |from, to, at| Entry.new(kind: to.to_sym, at:) if to == "offline" || from == "offline" }
  end

  def heartbeat = @summary.silent? ? [ Entry.new(kind: :heartbeat, at: @host.last_seen_at) ] : []
end
