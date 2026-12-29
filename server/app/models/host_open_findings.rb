# Everything the Vulnerabilities tab counts over a host's open and reopened findings, whatever the filters: by severity and
# bucket (the header, the bucket strip and the state chips), by rule (Low risk and Ignorable), the work left
# (HostVulnerabilityWork), the exposure's rows (HostExposure), the advisories in the high EPSS band (HostExploitRank), and
# the findings its distribution's triage chip counts (FindingTriage). Each had a statement of its own that read every
# finding again, which on a host with 20,000 took most of the page's time.
#
# One statement reads the findings once and groups them by what the counts depend on. A host's findings repeat few
# advisories (each kernel package has the kernel's), so the triage entries and the scores are looked up once for each
# advisory and source, and what comes back is some hundred rows whatever the number of findings.
#
# The source is the finding's stored one (last_source), which the matcher writes whenever its verdict's differs
# (VulnerabilityMatcher::Run). The installed version is needed only for what it is marked as: a Debian backport, which the
# release's triage is not about, or an ESM build, which decides between two pockets' entries (marks). So it is read from the
# host's package set, for the few packages with such a version.
class HostOpenFindings
  # A row of Fix available's work: a rule, a source, and what it holds.
  Fix = Data.define(:rule, :source, :findings, :advisories, :packages)
  # Advisories alike in what gives an exposure its points: severity, worst bucket, KEV flag, kernel step, widest listener.
  Exposed = Data.define(:severity, :worst, :kev, :kernel, :listener, :advisories)

  # The condition of a chip over vulnerability_findings and advisories, and the SQL pattern of the versions marks looks for.
  # NONE: a host whose triage counts nothing (no release, no current data).
  Chip = Data.define(:sql, :binds, :marked)
  NONE = Chip.new(sql: "false", binds: {}, marked: nil)

  # chip_ids: the findings the chip counts, for the list it filters (nil unless asked for), so that its condition is looked
  # up once for a page and the count and the list agree.
  # to_act_on: the findings in Fix available and Needs attention, a few of a host's many, for the sections that list them
  # (nil without acting).
  attr_reader :fixes, :attention_ids, :exposed, :high_ids, :chip_count, :chip_ids, :to_act_on

  # chip: FindingTriage.chip for the host, or NONE. chip_ids: whether to read them. high: whether to read the EPSS
  # band; without it high_ids is nil, not empty, so that HostExploitRank reads it when something asks after all.
  # acting: whether to read to_act_on, which only a page that lists the findings needs.
  def initialize(host_id, chip: NONE, chip_ids: false, high: true, acting: true)
    @severities = {}
    @rules = {}
    @fixes = []
    @attention_ids = []
    @exposed = []
    @high = high
    @high_ids = [] if high
    @to_act_on = [] if acting
    read(host_id, chip, chip_ids, high, acting).each { |part, row| store(part, row) }
  end

  # { [severity, bucket id or nil] => findings }
  def by_severity_and_bucket = @severities

  # { bucket id or nil (not triaged yet) => findings }
  def by_bucket = @severities.each_with_object(Hash.new(0)) { |((_, bucket), count), sums| sums[bucket] += count }

  # { rule id => [findings, known exploited ones] } of the triaged findings.
  def by_rule = @rules

  private

  def store(part, row)
    case part
    when "severity" then @severities[row.first(2)] = row.last
    when "rule" then @rules[row.first] = row.drop(1)
    when "fix" then @fixes << Fix.new(*row.first(4), row.last.flatten.uniq.sort)
    when "attention" then @attention_ids = row
    when "exposure" then @exposed << Exposed.new(*row)
    when "high" then @high_ids = row if @high
    when "to_act_on" then @to_act_on = row
    when "chip_ids" then @chip_ids = row
    else @chip_count = row.first
    end
  end

  def read(host_id, chip, chip_ids, high, acting)
    ids = if chip_ids then "array_agg(f.id)"
    elsif acting then "array_agg(f.id) FILTER (WHERE f.bucket IN (1, 2))"
    else "NULL::bigint[]"
    end
    parts = { "<chip>" => chip.sql, "<marks>" => chip.marked ? MARKS : NO_MARKS, "<high>" => high ? HIGH : "false",
              "<ids>" => ids, "<to_act_on>" => acting ? TO_ACT_ON : "", "<chip_ids>" => chip_ids ? CHIP_IDS : "" }
    sql = VulnerabilityFinding.sanitize_sql([ SQL.gsub(/<\w+>/, parts), { host_id:, marked: chip.marked, **chip.binds } ])
    # Without JIT: the planner's estimate for the lookups passes jit_above_cost, and compiling them took a second for a
    # statement of 40 ms. Set for the transaction, and by a SELECT: a SET sent with execute empties the request's query cache,
    # and the page would send again what it has read (kept out of that cache itself, or a second read would run with JIT).
    VulnerabilityFinding.transaction do
      VulnerabilityFinding.uncached(dirties: false) { VulnerabilityFinding.connection.select_value("SELECT set_config('jit', 'off', true)") }
      VulnerabilityFinding.connection.select_rows(sql, "HostOpenFindings").map { |part, row| [ part, JSON.parse(row) ] }
    end
  end

  # The host's packages with a marked version, as "name:architecture" in one array: NULL when there is none.
  MARKS = <<~SQL.squish.freeze
    (SELECT array_agg(e.name || ':' || e.architecture) FROM package_chunk_entries e
     WHERE e.package_chunk_id = ANY ((SELECT s.chunk_ids FROM host_package_sets h JOIN package_sets s ON s.id = h.package_set_id WHERE h.host_id = :host_id)::bigint[])
       AND e.version LIKE ANY (ARRAY[:marked]))
  SQL
  NO_MARKS = "(SELECT NULL::text[])".freeze

  HIGH = "EXISTS (SELECT 1 FROM unnest(array_prepend(advisories.advisory_id, advisories.aliases)) AS u(id) " \
         "JOIN epss_scores e ON e.cve_id = #{AdvisoryCves::STRIPPED_U_SQL} AND e.band = 'high')".freeze
  TO_ACT_ON = <<~SQL.squish.freeze
    UNION ALL
    SELECT 'to_act_on', COALESCE(jsonb_agg(i.id), '[]') FROM grouped g CROSS JOIN LATERAL unnest(g.ids) AS i(id) WHERE g.bucket IN (1, 2)
  SQL
  CHIP_IDS = <<~SQL.squish.freeze
    UNION ALL
    SELECT 'chip_ids', COALESCE(jsonb_agg(i.id), '[]') FROM counted c
    JOIN grouped g ON g.advisory_id = c.advisory_id AND g.source = c.source AND g.marked = c.marked CROSS JOIN LATERAL unnest(g.ids) AS i(id)
  SQL

  # pairs stands for the findings in the chip's condition, so that the count and the filter have one rule: its
  # installed_version says only whether it is marked, in a form both distributions' conditions read.
  SQL = <<~SQL.squish.freeze
    WITH grouped AS MATERIALIZED (
      SELECT f.advisory_id, f.last_source AS source, f.bucket, f.bucket_rule, f.listener, f.kev,
             CASE WHEN <marks> IS NULL THEN false ELSE f.package || ':' || f.architecture = ANY (<marks>::text[]) END AS marked,
             count(*) AS findings, array_agg(f.package) FILTER (WHERE f.bucket = 1) AS packages, <ids> AS ids
      FROM vulnerability_findings f WHERE f.host_id = :host_id AND f.state IN ('open', 'reopened') GROUP BY 1, 2, 3, 4, 5, 6, 7
    ), named AS MATERIALIZED (
      SELECT advisories.id, advisories.advisory_id, advisories.aliases, advisories.severity, <high> AS high
      FROM advisories WHERE advisories.id IN (SELECT g.advisory_id FROM grouped g)
    ), pairs AS (
      SELECT g.advisory_id, g.source, g.marked, sum(g.findings) AS findings FROM grouped g GROUP BY 1, 2, 3
    ), counted AS MATERIALIZED (
      SELECT vulnerability_findings.advisory_id, vulnerability_findings.source, vulnerability_findings.marked, vulnerability_findings.findings FROM (
        SELECT p.advisory_id, p.source, p.findings, p.marked, CASE WHEN p.marked THEN '~esm' ELSE '' END AS installed_version FROM pairs p
      ) vulnerability_findings JOIN named advisories ON advisories.id = vulnerability_findings.advisory_id WHERE <chip>
    )
    SELECT 'severity', jsonb_build_array(n.severity, g.bucket, sum(g.findings)) FROM grouped g JOIN named n ON n.id = g.advisory_id GROUP BY n.severity, g.bucket
    UNION ALL
    SELECT 'rule', jsonb_build_array(g.bucket_rule, sum(g.findings), COALESCE(sum(g.findings) FILTER (WHERE g.kev), 0)) FROM grouped g WHERE g.bucket_rule IS NOT NULL GROUP BY g.bucket_rule
    UNION ALL
    SELECT 'fix', jsonb_build_array(g.bucket_rule, g.source, sum(g.findings), count(DISTINCT g.advisory_id), jsonb_agg(g.packages))
    FROM grouped g WHERE g.bucket = 1 GROUP BY g.bucket_rule, g.source
    UNION ALL
    SELECT 'attention', COALESCE(jsonb_agg(DISTINCT g.advisory_id), '[]') FROM grouped g WHERE g.bucket = 2
    UNION ALL
    SELECT 'exposure', jsonb_build_array(x.severity, x.worst, x.kev, x.kernel, x.listener, count(*)) FROM (
      SELECT n.severity, max(CASE WHEN g.bucket = 2 THEN 5 WHEN g.bucket = 1 THEN 4 WHEN g.bucket_rule = 9 THEN 3 WHEN g.bucket = 3 THEN 2 ELSE 1 END) AS worst,
             bool_or(g.kev) AS kev, bool_or(g.bucket = 1 AND g.bucket_rule IN (3, 4)) AS kernel, max(g.listener) FILTER (WHERE g.bucket <> 4) AS listener
      FROM grouped g JOIN named n ON n.id = g.advisory_id WHERE g.bucket IS NOT NULL GROUP BY g.advisory_id, n.severity
    ) x GROUP BY x.severity, x.worst, x.kev, x.kernel, x.listener
    <to_act_on>
    UNION ALL
    SELECT 'high', COALESCE(jsonb_agg(n.id), '[]') FROM named n WHERE n.high
    UNION ALL
    SELECT 'chip', jsonb_build_array(COALESCE(sum(c.findings), 0)) FROM counted c
    <chip_ids>
  SQL
  private_constant :SQL, :MARKS, :NO_MARKS, :HIGH, :TO_ACT_ON, :CHIP_IDS
end
