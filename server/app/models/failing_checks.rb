# The CIS-aligned checks that fail somewhere in the fleet, worst first (CIS-EXCEPTIONS #550; approved mockup compliance.html):
# by severity, then by how many hosts fail. From the per-rule fleet counts (CisPlatformCounts, ADR 0037), so nothing here
# reads the fleet's results. Those count every host in the fleet, and the page's totals active hosts, so what the others
# (pending and revoked) add is counted from their results and taken off. Five statements, whatever the fleet's size.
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

  # The checks that fail on a host in the fleet, active or not: what the rules list, where the page's link leads, shows.
  def count
    all
    @in_fleet
  end

  private

  # [rule id, result or excepted, hosts] of the hosts in the fleet that are not active. OFFSET 0: by each host's index, and
  # never by reading the fleet's results.
  NOT_ACTIVE = <<~SQL.squish.freeze
    SELECT r.cis_rule_id, r.result, count(*)
      FROM hosts h
      CROSS JOIN LATERAL (SELECT c.cis_rule_id, c.result FROM cis_results c
                           WHERE c.host_id = h.id AND c.result IN ('fail', 'pass', 'not_readable') OFFSET 0) r
     WHERE h.enrollment_state IN (:states) GROUP BY r.cis_rule_id, r.result
    UNION ALL
    SELECT x.cis_rule_id, 'excepted', count(DISTINCT x.host_id)
      FROM hosts h JOIN cis_exception_hosts x ON x.host_id = h.id
     WHERE h.enrollment_state IN (:states) GROUP BY x.cis_rule_id
  SQL
  private_constant :NOT_ACTIVE

  # { rule id => { result => hosts, "excepted" => hosts } }
  def not_active
    states = Host::ENROLLMENT_STATES - %w[active retired]
    CisResult.connection.select_rows(CisResult.sanitize_sql_array([ NOT_ACTIVE, { states: } ])).each_with_object({}) do |(rule_id, result, hosts), out|
      (out[rule_id] ||= {})[result] = hosts
    end
  end

  def all
    @all ||= begin
      rules = CisRule.enabled.includes(:current_version).where.not(current_version_id: nil).to_a
      counts = CisPlatformCounts.by_rule(rules)
      excepted = CisExceptionHost.counts_by_rule
      others = not_active
      @in_fleet = counts.count { |_, results| results.fetch("fail", 0).positive? }
      rules.filter_map { |rule| row(rule, counts.fetch(rule.id), excepted.fetch(rule.id, 0), others.fetch(rule.id, {})) }
           .sort_by { |row| [ -CisException.rank(row.version.severity), -row.failing, row.version.title, row.rule.id ] }
    end
  end

  # The counts are read a moment apart, so none goes below zero, and never more are excepted than fail.
  def row(rule, counts, excepted, others)
    failing, passing, not_readable = %w[fail pass not_readable].map { |result| [ counts[result].to_i - others[result].to_i, 0 ].max }
    return if failing.zero?

    excepted = [ excepted - others["excepted"].to_i, 0 ].max
    Row.new(rule:, version: rule.current_version, failing:, not_readable:, checked: failing + passing + not_readable, excepted: [ excepted, failing ].min)
  end
end
