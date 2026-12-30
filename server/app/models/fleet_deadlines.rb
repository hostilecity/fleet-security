# What the dashboard says of the fleet's deadlines (SLA-POLICY #551, ADR 0051; approved mockups docs/mockups/enterprise/deadlines*.html
# and overview-deadlines.html): on Settings: Deadlines and the overview, in the same words. Nothing without a policy, and no count while
# the hosts are worked out by a new one: a count of some of them would read as the fleet's.
class FleetDeadlines
  # The host with the most overdue findings, and how many.
  Worst = Data.define(:name, :overdue)
  # What the reasons of Deadlines::State say of some findings, in the order they are shown. data: those whose host has no recent data.
  REASONS = { start: %w[start_not_known], data: %w[host_not_evaluated package_report_old], advisories: %w[advisory_data_stale], listed: %w[known_exploited_data_stale],
              waiting: %w[not_worked_out] }.freeze

  attr_reader :policy, :now

  def initialize(now: Time.current)
    @now = now
    @policy = DeadlinePolicy.current
  end

  def on? = !policy.nil?

  # [hosts worked out by this policy, all of them], and whether one that was there when it was set is not yet. A host that came
  # since is only one that is not worked out yet (reasons).
  def progress
    @progress ||= begin
      row = HostComplianceSummary.from("host_compliance_summaries summaries").where(FleetList::ACTIVE).joins("JOIN hosts ON hosts.id = summaries.host_id")
                                 .joins(HostDeadlines.sanitize_sql([ "LEFT JOIN host_deadlines d ON d.host_id = summaries.host_id AND d.policy_id = ?", policy.id ]))
                                 .pick(Arel.sql("count(d.host_id)"), Arel.sql("count(*)"), Arel.sql(HostDeadlines.sanitize_sql([ "count(*) FILTER (WHERE d.host_id IS NULL AND hosts.created_at <= ?)", policy.created_at ])))
      { done: row[0], hosts: row[1], left: row[2] }
    end
  end

  def working? = on? && progress[:left].positive?
  def counted? = on? && !working?

  # Whether some host is not worked out yet, one that came since included.
  def unfinished? = on? && hosts_to_come.positive?

  def totals = @totals ||= Deadlines::Totals.load(policy, now:)
  # Hosts that came since the policy was set and have no deadlines yet: their findings are in no count.
  def hosts_to_come = progress[:hosts] - progress[:done]

  # { reason => findings } of the deadlines that are not known, none left out.
  def reasons = @reasons ||= REASONS.transform_values { |codes| codes.sum { |code| totals.because.fetch(code) } }.select { |_, count| count.positive? }

  # Whether most of what can be said is that a fix was there before its time was recorded: a policy's first days.
  def first_days? = reasons.fetch(:start, 0) > totals.overdue + totals.due

  def worst
    return @worst if defined?(@worst)

    @worst = HostDeadlines.joins("JOIN hosts ON hosts.id = host_deadlines.host_id").where(policy_id: policy.id, hosts: { enrollment_state: "active" }).where("overdue > 0")
                          .order(Arel.sql("overdue DESC, hosts.name, hosts.id")).pick("hosts.name", "overdue")&.then { |name, overdue| Worst.new(name:, overdue:) }
  end
end
