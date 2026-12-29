# The Low risk and Ignorable sections' rows on a host's Vulnerabilities tab (VT-HOST-TAB #260, VT-D04; approved mockup
# host-vulns.html): one row per rule with its count of findings and its largest package, read in one query whatever
# the host's finding count, with how many of its findings are known exploited (a control may cover a KEV finding, which
# must stay visible: VT-OVERRIDES #261). A closed section shows its count and loads its rows when it is opened (#651), so
# the tab then reads the counts alone (packages: false), in one query too. Each row links to that rule's package rows (HostFindingGroups on the same findings).
class HostTriageRules
  Row = Data.define(:rule, :bucket, :count, :package, :package_count, :kev)

  attr_reader :rows

  # scope: the findings shown, a relation of findings joined to advisories (as HostFindingGroups'); counted on the
  # plain table unless a filter reads a detail (#302). packages: false leaves out each rule's largest package.
  # by_rule: those counts, read already for every open finding (HostOpenFindings#by_rule), for a scope no filter narrows.
  def initialize(scope, packages: true, by_rule: nil)
    @rows = (packages ? with_packages(scope) : counts(scope, by_rule)).sort_by { |row| [ -row.count, VulnerabilityTriage::RULE_IDS.fetch(row.rule) ] }
  end

  # The rows of one bucket ("low_risk" or "ignorable"), most findings first.
  def for(bucket) = rows.select { |row| row.bucket == bucket }

  private

  def counts(scope, by_rule)
    rows = by_rule&.filter_map { |id, counts| [ id, *counts ] if HostTriageSections::RULE_BUCKETS.include?(VulnerabilityTriage::RULES.fetch(VulnerabilityTriage.rule_for(id))) }
    rows ||= scope.except(:order, :preload, :includes).group("vulnerability_findings.bucket_rule")
                .pluck(Arel.sql("vulnerability_findings.bucket_rule"), Arel.sql("count(*)"), Arel.sql("count(*) FILTER (WHERE vulnerability_findings.kev)"))
    rows.map { |id, count, kev| row(id, count:, kev:, package: nil, package_count: nil) }
  end

  def row(id, **)
    rule = VulnerabilityTriage.rule_for(id)
    Row.new(rule:, bucket: VulnerabilityTriage::RULES.fetch(rule), **)
  end

  def with_packages(scope)
    per_package = scope.except(:order, :preload, :includes).reselect(
      Arel.sql("vulnerability_findings.bucket_rule AS rule_id"), Arel.sql("vulnerability_findings.package AS package_name"),
      Arel.sql("vulnerability_findings.architecture AS package_architecture"), Arel.sql("count(*) AS n"),
      Arel.sql("sum(count(*)) OVER (PARTITION BY vulnerability_findings.bucket_rule) AS total"),
      Arel.sql("sum(count(*) FILTER (WHERE vulnerability_findings.kev)) OVER (PARTITION BY vulnerability_findings.bucket_rule) AS kev_total")
    ).group("vulnerability_findings.bucket_rule", "vulnerability_findings.package", "vulnerability_findings.architecture")
    query = VulnerabilityFinding.unscoped.with(r: per_package).from("r").select(Arel.sql("DISTINCT ON (r.rule_id) r.*"))
                                .order(Arel.sql("r.rule_id"), Arel.sql("r.n DESC"), Arel.sql('r.package_name COLLATE "C"'), Arel.sql('r.package_architecture COLLATE "C"'))
    VulnerabilityFinding.connection.select_all(query.arel, "HostTriageRules").map do |found|
      row(found["rule_id"], count: found["total"].to_i, kev: found["kev_total"].to_i,
                            package: "#{found['package_name']}:#{found['package_architecture']}", package_count: found["n"].to_i)
    end
  end
end
