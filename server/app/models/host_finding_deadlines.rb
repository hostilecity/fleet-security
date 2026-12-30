# The deadlines on a host's Vulnerabilities tab (SLA-POLICY #551, ADR 0051; approved mockups docs/mockups/enterprise/host-vulns-deadlines*.html):
# of each row, the filter, and what the Fix available heading says. Nothing without a policy. What can be said of a finding is
# Deadlines::State's to decide; a row of many asks it about one finding of each kind (KINDS), so it costs the same whatever a package has.
class HostFindingDeadlines
  FILTERS = { "overdue" => "Overdue", "unknown" => "Not known" }.freeze
  FIX = VulnerabilityTriage::BUCKETS.fetch("fix")
  KERNEL_SQL = "vulnerability_findings.bucket_rule IN (#{HostTriageSections::KERNEL_RULES.map { |rule| VulnerabilityTriage::RULE_IDS.fetch(rule) }.join(', ')})".freeze
  OPEN_SQL = "LEFT JOIN finding_deadlines open_deadlines ON open_deadlines.finding_id = vulnerability_findings.id AND open_deadlines.ended_at IS NULL".freeze

  # What a row says. state and reason: Deadlines::State's, the most pressing of its findings'. due_at: when the first is or was due, or,
  # when only since when it counts is not known, the last day it can be due.
  Row = Data.define(:state, :reason, :due_at)

  # What Deadlines::State asks of the evidence, { host id => caveats' codes }.
  def self.caveats(host_ids, now: Time.current)
    HostComplianceRead.for_hosts(host_ids, fleet: HostComplianceRead::Fleet.load(now:), now:).transform_values { |read| read.vulnerability_state["caveats"].map { |caveat| caveat["code"] } }
  end

  # The most pressing of some answers: overdue, then not known, then due. Not known is said before a day that is to come, since the
  # finding behind it may be late already.
  def self.worst(answers)
    answers = answers.compact
    state = %w[overdue unknown due none].find { |name| answers.any? { |answer| answer.state == name } } or return
    own = answers.select { |answer| answer.state == state }
    reason = (Deadlines::State::UNKNOWN + Deadlines::State::NONE).find { |code| own.any? { |answer| answer.reason == code } }
    dated = reason == "start_not_known" ? answers : own
    Row.new(state:, reason:, due_at: (dated.filter_map { |answer| answer.deadline&.due_at }.min if reason.nil? || reason == "start_not_known"))
  end

  attr_reader :now

  def initialize(host, now: Time.current)
    @host = host
    @now = now
  end

  # Read when it is asked for: a host's page for one package only needs it with the filter.
  def policy
    return @policy if defined?(@policy)

    @policy = DeadlinePolicy.current
  end

  def on? = !policy.nil?

  # How many of the host's findings are overdue, and how many had their fix before its time was recorded; 0 before it is worked out.
  def overdue = counts.fetch(:overdue)
  def start_unknown = counts.fetch(:start_unknown)

  # The package report's time, for a deadline that is not known because it is old.
  def reported_at = @reported_at ||= HostPackageSet.where(host_id: @host.id).pick(:received_at)

  # Reads what the rows of the tab say. scope: the open findings the filters keep, joined to advisories. fix: { group => whether it is
  # one of the kernel's } of the rows in Fix available; attention: those of Needs attention, whose findings are loaded.
  def load(scope, fix:, attention:)
    kinds = fix.empty? ? [] : kinds(scope, fix.keys.flat_map { |group| packages(group) }.uniq)
    state = Deadlines::State.new(kinds + attention.flat_map(&:findings), caveats:, now:)
    by_package = kinds.group_by { |finding| [ finding["kernel"], finding.package, finding.architecture ] }
    @rows = attention.to_h { |group| [ group, self.class.worst(group.findings.map { |finding| state[finding] }) ] }
    fix.each { |group, kernel| @rows[group] = self.class.worst(packages(group).flat_map { |package| by_package.fetch([ kernel, package, group.architecture ], []) }.map { |finding| state[finding] }) }
  end

  def [](group) = @rows&.fetch(group, nil)

  # Narrows open findings joined to advisories to one of FILTERS.
  def filter(scope, value) = value == "overdue" ? scope.where(FleetFindings::OVERDUE_SQL, now:) : scope.where(unknown_sql, now:)

  private

  def counts
    @counts ||= begin
      row = HostDeadlines.find_by(host_id: @host.id, policy_id: policy.id)
      if row.nil? then { overdue: 0, start_unknown: 0 }
      elsif row.next_due_at && row.next_due_at < now # a day has passed since they were counted
        open = FindingDeadline.open.where(host_id: @host.id)
        { overdue: open.where(due_at: ...now).count, start_unknown: open.where(due_at: now.., start_exact: false).count }
      else { overdue: row.overdue, start_unknown: row.start_unknown }
      end
    end
  end

  def packages(group) = group.merged? ? group.packages : [ group.package ]

  # One finding of each kind in the packages, the first that is due: what Deadlines::State looks at is the same for all of a kind.
  def kinds(scope, packages)
    listed = "(NOT COALESCE(vulnerability_findings.kev, false) AND #{Deadlines::LISTED_SQL})" if policy.exploited_days?
    parts = [ KERNEL_SQL, "vulnerability_findings.package", "vulnerability_findings.architecture", "advisories.severity", "vulnerability_findings.kev", listed,
              "open_deadlines.start_exact", VulnerabilityFinding.sanitize_sql([ "(open_deadlines.due_at < ?)", now ]) ].compact
    scope.except(:order, :preload, :includes).joins(OPEN_SQL).where(bucket: FIX, package: packages)
         .select(Arel.sql("DISTINCT ON (#{parts.join(', ')}) vulnerability_findings.id, vulnerability_findings.host_id, vulnerability_findings.state, vulnerability_findings.bucket, vulnerability_findings.kev"),
                 "vulnerability_findings.package", "vulnerability_findings.architecture", "advisories.severity", Arel.sql("#{KERNEL_SQL} AS kernel"))
         .order(Arel.sql([ *parts, "open_deadlines.due_at" ].join(", "))).to_a
  end

  def caveats = @caveats ||= self.class.caveats([ @host.id ], now:)

  # Deadlines::State's unknown, in SQL (a spec compares the two), over the findings the tab shows a deadline for: not those of Low risk
  # and Ignorable, which on old data are no more known than the rest.
  def unknown_sql
    return "false" if @host.retired?

    reasons = caveats.fetch(@host.id, []).filter_map { |code| Deadlines::State::CAVEATS[code] }
    moving = reasons.any? || DeadlineQueueEntry.waiting.exists?(host_id: @host.id) || !HostDeadlines.exists?(host_id: @host.id, policy_id: policy.id)
    [ "vulnerability_findings.bucket IS NULL", ("vulnerability_findings.bucket = #{VulnerabilityTriage::BUCKETS.fetch('attention')}" if (reasons & Deadlines::State::DATA).any?),
      "(vulnerability_findings.bucket = #{FIX} AND NOT (#{FleetFindings::OVERDUE_SQL}) AND (#{fix_unknown_sql(moving)}))" ].compact.join(" OR ")
  end

  def fix_unknown_sql(moving)
    terms = policy.terms_for(@host.tags).transform_values(&:days)
    exploited = terms["known_exploited"] || "NULL::integer"
    own = "LEAST(CASE advisories.severity #{DeadlinePolicy::SEVERITY_TERMS.map { |severity, term| "WHEN '#{severity}' THEN #{terms[term] || 'NULL::integer'}" }.join(' ')} END, CASE WHEN vulnerability_findings.kev THEN #{exploited} END)"
    known = "EXISTS (SELECT 1 FROM finding_deadlines o WHERE o.finding_id = vulnerability_findings.id AND o.ended_at IS NULL AND o.start_exact)"
    parts = [ "#{own} IS NOT NULL#{" AND NOT #{known}" unless moving}" ]
    parts << "NOT COALESCE(vulnerability_findings.kev, false) AND #{exploited} < COALESCE(#{own}, #{DeadlinePolicy::RANGE.max + 1})#{" AND #{Deadlines::LISTED_SQL}" unless Deadlines.exploited_stale?(now:)}" if terms["known_exploited"]
    parts.map { |part| "(#{part})" }.join(" OR ")
  end
end
