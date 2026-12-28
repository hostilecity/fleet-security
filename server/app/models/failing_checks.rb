# The CIS-aligned checks that fail somewhere in the fleet, worst first (CIS-EXCEPTIONS #550; approved mockup compliance.html):
# by severity, then by how many hosts fail. From the per-rule fleet counts (CisPlatformCounts, ADR 0037), so nothing here
# reads the fleet's results. Hosts in the fleet, as the rules list counts them. Four statements, whatever the fleet's size.
class FailingChecks
  # checked: the hosts the check passed, failed or could not be read on, the only ones it can fail on.
  Row = Data.define(:rule, :version, :failing, :not_readable, :checked, :excepted) do
    # Whether an exception could still cover a failure.
    def open? = failing > excepted
  end

  def initialize(limit:)
    @limit = limit
  end

  def rows = all.first(@limit)
  def count = all.size

  private

  def all
    @all ||= begin
      rules = CisRule.enabled.includes(:current_version).where.not(current_version_id: nil).to_a
      counts = CisPlatformCounts.by_rule(rules)
      excepted = CisExceptionHost.counts_by_rule
      rules.filter_map { |rule| row(rule, counts.fetch(rule.id), excepted.fetch(rule.id, 0)) }
           .sort_by { |row| [ -CisException.rank(row.version.severity), -row.failing, row.version.title, row.rule.id ] }
    end
  end

  def row(rule, counts, excepted)
    failing, passing, not_readable = counts.values_at("fail", "pass", "not_readable").map(&:to_i)
    return if failing.zero?

    # The excepted hosts can be counted a moment apart from the failing ones; never more than fail.
    Row.new(rule:, version: rule.current_version, failing:, not_readable:, checked: failing + passing + not_readable, excepted: [ excepted, failing ].min)
  end
end
