# A host's CIS-aligned summary and vulnerability bucket counts, as the operator API reads them (OP-COMPLIANCE #348,
# ADR 0033, FR-S.6, FR-2.2, FR-2.6; docs/api/operator/README.md, "Compliance"). Any host, retired included. Never the
# machine identifier, rule text (ADR 0010's wording stays inside the app), or anything about a credential.
#
# Each field names its source (docs/backlog/specs/op-compliance.md):
# - distribution: the host's inventory os (HostDistribution, UB-API #405), read in the statement of the host's rows. When
#   it is null or not in the fleet profile, both parts carry the host caveat distribution_not_in_profile (ADR 0036
#   once-over default 1, decided by the owner 2026-12-07; served here for UB-DEVIATIONS #388, review of #427): an
#   off-profile host's CIS part otherwise reads as evaluated with every rule not applicable and no failures.
# - cis: the rows of the host's Configuration tab (CisCompliance.tab_rows), so the counts are the tab's own, with the
#   pass rate's formula (CisCompliance::Summary#pass_rate: not applicable and not evaluated left out, nil when nothing
#   counts) and the keys of the failing rules. Bounded by the number of rules: no paging. The failures an exception covers
#   are counted beside, never taken out: failed and score are the same with and without exceptions (#550, ADR 0044).
# - vulnerabilities: the host's summary row only (ADR 0026, as the fleet list and the Risk page read it): never a scan
#   of its findings.
#
# - A re-enrolled host is not evaluated on both parts until its new machine's own reports are evaluated (HostEvidence, #430).
#
# The numbers never make a host look safer than the evidence (the dashboard's honesty rules, VT-M5):
# - A part never evaluated is evaluated: false with no counts (null), never zeros.
# - Open findings with no bucket yet are counted apart (not_triaged), from the same row, so the four buckets are never
#   read as every finding.
# - caveats lists, as fixed codes each with its scope (CIS_CAVEATS, VULNERABILITY_CAVEATS: "host" when it is about this
#   host, "fleet" when it is a fleet-wide state that may or may not reach it), each listed state in which the counts may
#   be behind the evidence or read lower than it would make them. Nothing is withheld: the counts match their source,
#   with the reasons beside them, as the dashboard's tiles keep the count and qualify it. Some states are not detected
#   and so never listed (the README's "Not covered"): gaps in backport data, and the CIS re-evaluation queued after an
#   operating system change, which nothing records (#355; the owner decided on 2026-12-06 that it gets no marker). A
#   host's re-triage after a kernel or listener evidence change is retriage_queued (#364).
#
# Every fleet-wide reason (the signals, runs, recount tables, data freshness and settings) is read before the host's rows
# (as HostVulnerabilitiesController reads the signals before the summary), so a run or import that commits between the
# statements can only leave a newer count beside an older reason, never an older count beside "nothing pending".
#
# The reads of findings, packages and CIS results (API-FINDINGS #553, ADR 0041) carry the same evaluation time and caveats, so
# they take them from here: for_hosts reads many hosts' in the statements of one, and cis_rows gives the rows cis counts.
class HostComplianceRead
  RESULT_FIELDS = { "pass" => "passed", "fail" => "failed", "not_readable" => "not_readable", "not_applicable" => "not_applicable",
                    "not_evaluated" => "not_evaluated" }.freeze
  BUCKETS = %w[fix attention low_risk ignorable].freeze

  # Each caveat and its scope, in the order they are listed. The contract's enums are these keys (a spec checks it), and
  # docs/api/operator/README.md describes each.
  CIS_CAVEATS = { "not_evaluated" => "host", "distribution_not_in_profile" => "host", "config_report_overdue" => "host", "config_report_pending" => "host",
                  "rule_evaluation_pending" => "fleet", "rule_evaluation_failed" => "fleet" }.freeze
  # BaselineEvaluation::CODES are about the packages and the host the counts are of, so they are listed in this part,
  # evaluated or not (UB-DEVIATIONS #388).
  VULNERABILITY_CAVEATS = { "not_evaluated" => "host", "distribution_not_in_profile" => "host", **BaselineEvaluation::CODES.index_with("host"), "not_triaged" => "host", "packages_not_checked" => "host", "control_lapsed" => "host",
                            "listener_evidence_unknown" => "host", "package_report_old" => "host", "package_report_pending" => "host",
                            "retriage_queued" => "host", "summary_recount_pending" => "host", "upgrade_recount_pending" => "host",
                            "advisory_data_stale" => "fleet", "tracker_data_stale" => "fleet", "kev_data_stale" => "fleet", "epss_data_stale" => "fleet",
                            "retriage_pending" => "fleet", "retriage_failed" => "fleet" }.freeze

  # Those about what is installed and where it comes from, which the packages read and the SBOM give, with their meaning here.
  PACKAGE_CAVEATS = %w[distribution_not_in_profile snaps_installed apt_sources_outside_baseline vendor_packages_untracked baseline_unknown package_report_old].freeze

  # The upgrade recounts (ComplianceFixRecount progress tables) whose recount changes a summary column this read returns
  # (vuln_evaluated, the four buckets, vuln_open). None today: compliance_fix_recounts recounted VT-FIXABLE's fix counts
  # (dropped since), compliance_score_recounts the exposure, compliance_kernel_recounts vuln_kernel_not_running (review
  # of #360, N5). An upgrade whose recount changes one of those columns adds its table here.
  RECOUNTS = [].freeze

  # The fleet-wide reasons, in one statement: each EXISTS an index probe (the partial indexes on triage_signal_changes and
  # evaluation_runs), and which of RECOUNTS' progress tables exist (each only until its recount has finished).
  # EPSS changes are not in Signals::Freshness's KEV re-triage, since no KEV finding depends on them, but they move
  # findings between buckets (rules N2 and I5), so here they count as a re-triage waiting (owner, 2026-12-05).
  FLEET_SQL = <<~SQL.squish.freeze
    SELECT EXISTS (SELECT 1 FROM triage_signal_changes t WHERE t.kind = 'epss' AND t.cve_id IS NOT NULL),
           EXISTS (SELECT 1 FROM evaluation_runs r WHERE r.kind = 'cis_rules' AND r.state IN ('queued', 'running')),
           EXISTS (SELECT 1 FROM evaluation_runs r WHERE r.kind = 'cis_rules' AND r.state = 'failed'),
           ARRAY(SELECT to_regclass(t)::text FROM unnest(ARRAY[:tables]::text[]) t)
  SQL

  # The fleet-wide reasons a read lists, loaded before any host's rows (load): one set for every host of an answer.
  Fleet = Data.define(:signals, :epss_pending, :rules_pending, :rules_failed, :recount_tables, :advisories, :trackers, :report_max_age, :config_interval) do
    def self.load(now: Time.current)
      signals = Signals::Freshness.statuses(now:).index_by(&:signal)
      sql = ApplicationRecord.sanitize_sql_array([ FLEET_SQL, { tables: RECOUNTS } ])
      epss_pending, rules_pending, rules_failed, recount_tables = ApplicationRecord.connection.select_all(sql).cast_values.first
      new(signals:, epss_pending:, rules_pending:, rules_failed:, recount_tables: recount_tables.compact,
          advisories: Advisories::Freshness.statuses(now:, refused: false), # rule 9's qualifier is the dashboard tier's, not a caveat
          trackers: DebianTriage::Freshness.statuses(now:), report_max_age: Setting.vulnerability_badges[:report_max_age],
          config_interval: ReportSchedule.intervals.fetch("config"))
    end

    # The codes about the data a host evaluated on ecosystem was matched and triaged with, and the runs that may move it.
    def codes(ecosystem)
      kev, epss = signals.values_at(Signals::KEV, Signals::EPSS)
      {
        "advisory_data_stale" => Advisories::Freshness.stale_for?(advisories, ecosystem),
        "tracker_data_stale" => tracker_stale?(ecosystem),
        "kev_data_stale" => kev.stale,
        "epss_data_stale" => epss.stale,
        "retriage_pending" => kev.retriage == "pending" || epss_pending,
        "retriage_failed" => kev.retriage == "failed"
      }
    end

    # The same as an answer about many hosts lists them: a code that holds for one of the ecosystems.
    def caveats(ecosystems)
      by_ecosystem = ecosystems.map { |ecosystem| codes(ecosystem) }
      codes(nil).keys.filter_map { |code| { "code" => code, "scope" => "fleet" } if by_ecosystem.any? { |codes| codes[code] } }
    end

    # The triage data of the host's own tracker and release, for the profile it was evaluated on, as
    # HostSummary#tracker_status reads it (UB-TRACKERS): stale, never imported, or not available. A profile with no tracker
    # release to read is no caveat.
    def tracker_stale?(ecosystem) = DebianTriage::Freshness.for_profile(trackers, ecosystem)&.stale || false
  end

  # The host's rows the vulnerability part reads, in one statement of primary-key and unique-index probes: its summary
  # (the counts), its last matching run (with the package and advisory pairs it could not check, and its re-check marker,
  # #364), its package report, its config report, its os (UB-CIS-SKIP: the rules that cannot apply to it have no stored row,
  # so the CIS part derives them), whether it waits in the recount queue, and whether a control on it is past its last day (one probe of
  # index_finding_decisions_active: its findings stay in Low risk by rule O1 until FindingDecisionExpiryJob ends it), and
  # its distribution from its inventory (HostDistribution, UB-API #405: a probe of its unique host_id index), so the os
  # and the distribution are read in the statement that reads the counts.
  # Whether a config report waits is read there too (pending_config_snapshot_id, #529: the test the pages' notices use), before
  # the results, and which failing rules an exception covers now (#550, the function the summaries count with). The kernel check and the baseline's facts are read there too (BaselineEvaluation, UB-DEVIATIONS).
  # last_evaluated_at (#447) is for the reads of findings: when the ones a host not evaluated now keeps are from.
  HOST_TEMPLATE = <<~SQL.squish.freeze
    SELECT h.id, h.enrollment_state, h.hostname, #{HostVulnerabilityEvaluation.kept_from_sql("e").fetch(:at)}, s.host_id IS NOT NULL, s.vuln_evaluated, s.vuln_fix, s.vuln_attention, s.vuln_low_risk, s.vuln_ignorable, s.vuln_open,
           e.evaluated_at, e.ecosystem, e.package_set_id, COALESCE(e.not_evaluated_count, 0), e.retriage_requested_at IS NOT NULL, p.package_set_id,
           p.received_at, c.received_at, #{HostEvidence.superseded_sql(host_id: "h.id", state: "h.enrollment_state", times: %w[i.received_at c.received_at])}, i.stable -> 'os',
           #{BaselineEvaluation.kernel_sql("i")}, #{BaselineEvaluation.columns("c").join(", ")},
           EXISTS (SELECT 1 FROM host_compliance_recounts q WHERE q.host_id = h.id),
           EXISTS (SELECT 1 FROM finding_decisions d WHERE d.host_id = h.id AND d.ended_at IS NULL AND d.kind = 'control' AND d.expires_on < :today),
           CONFIG_PENDING,
           EXCEPTED,
           #{HostDistribution::COMPLIANCE_SQL}
      FROM hosts h
      LEFT JOIN host_compliance_summaries s ON s.host_id = h.id
      LEFT JOIN host_vulnerability_evaluations e ON e.host_id = h.id
      LEFT JOIN host_package_sets p ON p.host_id = h.id
      LEFT JOIN host_configs c ON c.host_id = h.id
      LEFT JOIN host_inventories i ON i.host_id = h.id
     WHERE h.id IN (:ids)
  SQL
  HOST_SQL = HOST_TEMPLATE.sub("CONFIG_PENDING", "pending_config_snapshot_id(h.id) IS NOT NULL")
    .sub("EXCEPTED", "ARRAY(SELECT DISTINCT r.key FROM cis_excepted_failures(ARRAY[h.id]) x JOIN cis_rules r ON r.id = x.cis_rule_id)").freeze
  # For many hosts' vulnerability parts: without the config report that waits and the exceptions, which only the CIS part reads.
  VULNERABILITIES_SQL = HOST_TEMPLATE.sub("CONFIG_PENDING", "NULL").sub("EXCEPTED", "NULL").freeze

  # { host id => read } of the hosts, for vulnerability_state: the host statement and the listener evidence read once for
  # all of them. fleet: the fleet-wide reasons, loaded before the findings or packages the answer is about.
  def self.for_hosts(host_ids, fleet:, now: Time.current)
    return {} if host_ids.empty?

    sql = ApplicationRecord.sanitize_sql_array([ VULNERABILITIES_SQL, { ids: host_ids, today: now.in_time_zone.to_date } ])
    listeners = VulnerabilityTriage::HostFacts.listener_coverages(host_ids, now:)
    ApplicationRecord.connection.select_all(sql).cast_values.to_h do |row|
      [ row.first, new(nil, fleet:, now:).tap { |read| read.use(row, listeners.fetch(row.first)) } ]
    end
  end

  attr_reader :hostname, :enrollment_state, :last_evaluated_at

  # host: a Host with its id and first_seen_at (the config report's schedule), nil from for_hosts.
  def initialize(host, now: Time.current, fleet: nil)
    @host = host
    @now = now
    @fleet = fleet
  end

  def as_json(*)
    load
    { "host_id" => @host.id, "distribution" => @distribution, "cis" => cis, "vulnerabilities" => vulnerabilities }
  end

  # The CIS part, and the rows it counts: [CisRule, CisResult, Derived or nil], as CisCompliance.tab_rows gives them.
  def cis_part
    load
    [ @distribution, cis, @rows ]
  end

  # What an answer about the host's findings or packages says of its evaluation, as the compliance read says it.
  def vulnerability_state = vulnerabilities.slice("evaluated", "evaluated_at", "package_report_received_at", "caveats")

  # Takes a row of the host statement.
  def use(row, listeners)
    @id, @enrollment_state, @hostname, @last_evaluated_at, @summary, @vuln_evaluated, fix, attention, low_risk, ignorable, @open, @evaluated_at, @ecosystem, @evaluated_set, @not_checked, @retriage_queued,
      @package_set, @packages_received_at, @config_received_at, @superseded, os, kernel_not_matched, facts, current, dated_at, @queued, @control_lapsed, @config_pending, @excepted, *distribution = row
    @distribution = HostDistribution.build(*distribution, enrollment_state:)
    @outside_profile = HostDistribution.outside_profile?(@distribution)
    @os = os.is_a?(String) ? JSON.parse(os) : os
    facts = JSON.parse(facts) if facts.is_a?(String)
    baseline = BaselineEvaluation.new(os: @os, facts: (facts || {} if current && @config_received_at), dated_at:, kernel_not_matched:, now: @now)
    @baseline = @outside_profile ? {} : baseline.codes.index_with(true)
    @buckets = [ fix, attention, low_risk, ignorable ]
    @listeners = listeners
  end

  private

  # Every fleet-wide reason, before any of the host's rows.
  def load
    @fleet ||= Fleet.load(now: @now)
    sql = ApplicationRecord.sanitize_sql_array([ HOST_SQL, { ids: [ @host.id ], today: @now.in_time_zone.to_date } ])
    row = ApplicationRecord.connection.select_all(sql).cast_values.first
    # As the Vulnerabilities tab reads it (HostFacts.listener_coverage): one primary-key read of host_applicability.
    use(row, VulnerabilityTriage::HostFacts.listener_coverage(@host.id, now: @now))
    @rows = CisCompliance.tab_rows(@host.id, platform: [ @os, !@config_received_at.nil? && !@superseded ])
  end

  # The caveats that apply, as the contract gives them: { code, scope }, in the constant's order.
  def listed(table, applies)
    table.filter_map { |code, scope| { "code" => code, "scope" => scope } if applies[code] }
  end

  # The CIS-aligned part, from the Configuration tab's rows.
  def cis
    results = @rows.map { |_, result| result }
    counts = RESULT_FIELDS.values.index_with(0)
    results.each { |result| counts[RESULT_FIELDS.fetch(result&.result || "not_evaluated")] += 1 }
    # Evaluated only from the stored rows (review of #412): a derived result (a rule that cannot apply to the host's
    # os, UB-CIS-SKIP) says nothing about whether the evaluator has run. So a host that reported but was never evaluated
    # stays evaluated: false with null counts, as before. Only where every rule that can apply is disabled (or there is
    # none, as on an Ubuntu 26.10 host) and some rule is derived not applicable is there nothing left to evaluate: the host
    # reads as evaluated, as the stored not_applicable rows made it before, with its config report's time as evaluated_at.
    # A stored not_evaluated row of an enabled rule does not count: it was written before the host's first config report,
    # and the evaluation that replaces it has not run (re-review of #412).
    stored = results.grep(CisResult).reject { |result| result.result == "not_evaluated" }
    nothing_applies = @rows.all? { |rule, result| result.is_a?(CisCompliance::Derived) || !rule.enabled } &&
                      results.any? { |result| result.is_a?(CisCompliance::Derived) && result.result == "not_applicable" }
    base = { "config_report_received_at" => iso(@config_received_at) }
    if stored.empty? && !nothing_applies
      return { "evaluated" => false, **counts.transform_values { nil }, "score" => nil, "failing_rules" => nil, "excepted" => nil, "excepted_rules" => nil, "score_with_exceptions" => nil, "evaluated_at" => nil, **base,
               "caveats" => listed(CIS_CAVEATS, "not_evaluated" => true, "distribution_not_in_profile" => @outside_profile) }
    end

    counted = counts.values_at("passed", "failed", "not_readable").sum
    failing = @rows.filter_map { |rule, result| rule.key if result&.result == "fail" }.sort
    excepted = failing & @excepted # a failure in the rows just counted, whatever was evaluated since
    { "evaluated" => true, **counts, "score" => counted.zero? ? nil : counts["passed"].fdiv(counted), "failing_rules" => failing,
      "excepted" => excepted.size, "excepted_rules" => excepted, "score_with_exceptions" => counted.zero? ? nil : (counts["passed"] + excepted.size).fdiv(counted),
      "evaluated_at" => iso(stored.map(&:evaluated_at).max || @config_received_at), **base, "caveats" => listed(CIS_CAVEATS, cis_caveats) }
  end

  def cis_caveats
    {
      "distribution_not_in_profile" => @outside_profile,
      "config_report_overdue" => ReportSchedule.state(received_at: @config_received_at, interval: @fleet.config_interval, first_seen_at: @host.first_seen_at,
                                                      now: @now) == :overdue,
      "config_report_pending" => @config_pending,
      "rule_evaluation_pending" => @fleet.rules_pending,
      "rule_evaluation_failed" => @fleet.rules_failed
    }
  end

  # The vulnerability part, from the summary row.
  def vulnerabilities
    base = { "package_report_received_at" => iso(@packages_received_at) }
    unless @summary && @vuln_evaluated
      return { "evaluated" => false, **BUCKETS.index_with { nil }, "not_triaged" => nil, "evaluated_at" => nil, **base,
               "caveats" => listed(VULNERABILITY_CAVEATS, "not_evaluated" => true, "distribution_not_in_profile" => @outside_profile, **@baseline) }
    end

    not_triaged = @open - @buckets.sum
    { "evaluated" => true, **BUCKETS.zip(@buckets).to_h, "not_triaged" => not_triaged, "evaluated_at" => iso(@evaluated_at), **base,
      "caveats" => listed(VULNERABILITY_CAVEATS, vulnerability_caveats(not_triaged)) }
  end

  def vulnerability_caveats(not_triaged)
    {
      "distribution_not_in_profile" => @outside_profile,
      **@baseline,
      "not_triaged" => not_triaged.positive?,
      # The tab's "N package and advisory pairs could not be checked": findings can be missing.
      "packages_not_checked" => @not_checked.positive?,
      "control_lapsed" => @control_lapsed,
      # Rule N5 cannot move a finding into Needs attention without current listener evidence (the tab's listeners note).
      "listener_evidence_unknown" => @listeners != :known,
      "package_report_old" => @packages_received_at.nil? || @packages_received_at < @now - @fleet.report_max_age,
      # As HostSummary#report_pending?: the latest package set is not the one the last matching run evaluated.
      "package_report_pending" => @package_set != @evaluated_set,
      # The host's re-triage after a report changed its running kernel or listener evidence has not run (#364, owner
      # decision 2026-12-06: the evaluation row's marker, cleared only by the host's transitions).
      "retriage_queued" => @retriage_queued,
      "summary_recount_pending" => @queued,
      "upgrade_recount_pending" => upgrade_recount_pending?,
      **@fleet.codes(@ecosystem)
    }
  end

  # Whether one of RECOUNTS has not reached this host yet: its progress table holds the last host id recounted.
  def upgrade_recount_pending?
    @fleet.recount_tables.any? { |table| @id > ComplianceFixRecount.new(table:).last_host_id }
  end

  def iso(time) = time&.utc&.iso8601
end
