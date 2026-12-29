# The bucket sections of a host's Vulnerabilities tab (VT-HOST-TAB #260, VT-D04; approved mockup host-vulns.html),
# each one page, loaded in a fixed number of statements whatever the host's finding count:
#
# - Fix available: the kernel's rows (K1, K2) first, since their action differs, then the package rows (F1, F2), each
#   HostFindingGroups (#253's rows and order) with its own cursor. Where the host's family has kernel companions
#   (Ubuntu's modules packages), a kernel release's packages are one row (HostKernelGroups, #464).
# - Needs attention: one row per advisory (HostAdvisoryGroups).
# - Low risk and Ignorable: their counts, and, when one is open (bucket: or rule:), one row per rule (HostTriageRules); rule:
#   one rule of theirs whose package rows are shown. A closed one loads its rows when it is opened (#651; .rules).
# - Not triaged yet: the open findings with no bucket (a host the upgrade's background re-triage has not reached,
#   VT-BUCKETS' migration; #277 item 15), as #253's package rows, only when there are any.
#
# Likeliest to be exploited first in each (HostExploitRank, #651), 10 rows a page. A package row's advisories are not loaded
# with the page but when it is opened (.row), unless a text search opened it (expanded:): the owner's request of 2026-12-28.
#
# Then the triage inputs of every finding on the page (VulnerabilityTriage::Explain, for the reasons) and the KEV dates
# and EPSS scores of their CVEs, for the reasons and the signals. scope: the open and reopened findings the filters
# keep, a relation of host_id's findings joined to advisories: the plain table, or with details when a filter reads one
# (VulnerabilityFinding.with_host_details; the sections add the details to the rows they load, #302). bucket: the one section to show (?bucket=),
# or nil for all. cursors: { section => [after, before] } as parameters. untriaged: how many open findings have no
# bucket. ecosystem: the profile its findings were matched on, or nil. decisions: the host's HostDecisions (VT-OVERRIDES #261), for the decision column and O1's reasons.
class HostTriageSections
  BUCKETS = %w[fix attention low_risk ignorable untriaged].freeze
  KERNEL_RULES = %w[K1 K2].freeze
  PACKAGE_RULES = %w[F1 F2].freeze
  RULE_BUCKETS = %w[low_risk ignorable].freeze
  CURSORS = %w[kernel fix attention rule untriaged].freeze
  # Findings shown under one opened package row; the rest are on its package page, so a package with thousands of findings
  # (a running kernel's L2) neither renders nor explains them all (review of #281, N3). Likeliest to be exploited, then
  # worst severity first. 200 until #651 (owner decision 2026-12-28, amending epic decision 36).
  NESTED_MAX = 25
  # Findings shown under one row of the resolved list (#319; the owner's decision of 2026-12-02, amending epic decision
  # 36 for that list only). Resolved findings are history, not work, and each removed kernel image is a row of about
  # 1,650 of them, so a resolved row draws 20, and its "N more" link opens the package page on the rest.
  RESOLVED_NESTED_MAX = 20

  attr_reader :decisions, :bucket, :rule, :kernel, :packages, :attention, :rules, :rule_groups, :untriaged, :inputs, :kev_entries, :epss_scores

  # The rule of a ?rule= parameter when it is one of Low risk's or Ignorable's, else nil.
  def self.rule_param(value) = VulnerabilityTriage::RULES.key?(value) && RULE_BUCKETS.include?(VulnerabilityTriage::RULES[value]) ? value : nil

  # exploits: the host's HostExploitRank. expanded: whether the package rows are open, so their advisories come with the page.
  # by_rule: HostOpenFindings#by_rule, when no filter narrows scope. to_act_on: its finding ids of Fix available and Needs
  # attention, so that those sections look up their own findings instead of reading all of the host's in each statement.
  def initialize(scope, host_id:, exploits:, expanded: false, by_rule: nil, to_act_on: nil, bucket: nil, rule: nil, cursors: {}, untriaged: 0, decisions: nil, ecosystem: nil, now: Time.current)
    @host_id = host_id
    @decisions = decisions
    @bucket = bucket
    @rule = rule && shown?(VulnerabilityTriage::RULES.fetch(rule)) ? rule : nil
    @cursors = cursors
    @exploits = exploits
    @expanded = expanded
    acting = to_act_on ? scope.where("vulnerability_findings.id = ANY (?::bigint[])", PG::TextEncoder::Array.new.encode(to_act_on)) : scope
    if shown?("fix")
      @kernel = groups(acting.where(bucket_rule: ids(KERNEL_RULES)), "kernel", companions: self.class.companions(ecosystem))
      @packages = groups(acting.where(bucket_rule: ids(PACKAGE_RULES)), "fix")
    end
    @attention = advisory_groups(acting.where(bucket: VulnerabilityTriage::BUCKETS.fetch("attention"))) if shown?("attention")
    @rules = self.class.rules(scope, packages: @rule || RULE_BUCKETS.include?(bucket), by_rule:) if RULE_BUCKETS.any? { |name| shown?(name) }
    @rule_groups = groups(scope.where(bucket_rule: VulnerabilityTriage::RULE_IDS.fetch(@rule)), "rule") if @rule
    @untriaged = groups(scope.where(bucket: nil), "untriaged") if untriaged.positive? && shown?("untriaged")
    load_details(now)
  end

  # The rows of Low risk and Ignorable, over the open findings the filters keep; packages: with each rule's largest package.
  def self.rules(scope, packages: true, by_rule: nil) = HostTriageRules.new(scope.where(bucket: VulnerabilityTriage::BUCKETS.values_at(*RULE_BUCKETS)), packages:, by_rule:)

  # The applicability table whose kernel releases are the kernel's rows, for a family with companions, else nil.
  def self.companions(ecosystem) = (ecosystem && VulnerabilityTriage::Applicability.for(ecosystem))&.then { |table| table if table.companions.any? }

  # One opened package row of a section (PACKAGE_SECTIONS) with its advisories, or nil when the filters keep none of its
  # findings now: the row the section has, found by its key (row_key), from the same findings and in the same order (#651).
  def self.row(scope, section, key, host_id:, exploits:, rule: nil, ecosystem: nil)
    list = { host_id:, exploits:, row: key, drawn_max: NESTED_MAX }
    scope = section_scope(scope, section, rule)
    table = companions(ecosystem) if section == "kernel"
    (table ? HostKernelGroups.new(scope, table:, **list) : HostFindingGroups.new(scope, **list)).groups.first
  end

  def shown?(name) = bucket.nil? || bucket == name

  WITNESSES = { "kernel" => :steps, "fix" => :fixes }.freeze # of the sections whose rows have an action (HostFindingGroups)

  # The package page's sections (#283): the tab sections with package rows, whose "N more" link carries its section
  # so the package page lists exactly the findings the row counts. A section's findings, as the tab selects them
  # below: Fix available's kernel rows (K1, K2) or package rows (F1, F2), one Low risk or Ignorable rule's rows, or
  # the open findings not triaged yet. scope: open and reopened findings; rule: a rule_param, for "rule".
  PACKAGE_SECTIONS = %w[kernel fix rule untriaged].freeze

  def self.section_scope(scope, section, rule = nil)
    case section
    when "kernel" then scope.where(bucket_rule: KERNEL_RULES.map { |name| VulnerabilityTriage::RULE_IDS.fetch(name) })
    when "fix" then scope.where(bucket_rule: PACKAGE_RULES.map { |name| VulnerabilityTriage::RULE_IDS.fetch(name) })
    when "rule" then scope.where(bucket_rule: VulnerabilityTriage::RULE_IDS.fetch(rule))
    else scope.where(bucket: nil)
    end
  end

  # Every finding on the page, and every finding a Fix available row loads, drawn or not, since its action speaks for
  # all its findings: a package row's "Upgrade to" is their highest fix, which F2's needs their inputs for (re-check of
  # #281, N3), and a kernel row's steps are all they need (#508). So a row loads its witnesses too, closed or not
  # (HostFindingGroups, #318; HostKernelGroups).
  def findings = ([ packages, kernel ].compact.flat_map { |list| list.groups.flat_map(&:loaded) } + drawn).uniq

  # Whether any section but Low risk and Ignorable's rules has a row on the page.
  def rows? = [ packages, kernel, attention, rule_groups, untriaged ].compact.any? { |list| list.groups.any? }

  # The findings drawn on the page: what Debian's triage lines are read for (FindingTriage, review of #321, N3).
  def drawn
    [ packages, kernel, rule_groups, untriaged ].compact.flat_map { |list| list.groups.flat_map(&:shown) } +
      Array(attention&.groups).flat_map(&:findings)
  end

  # { cve => date added } of those, for the reasons.
  def kev_dates = @kev_dates ||= kev_entries.transform_values(&:date_added)

  private

  def ids(rules) = rules.map { |rule| VulnerabilityTriage::RULE_IDS.fetch(rule) }

  def cursor(section) = @cursors.fetch(section, [])

  # companions: the applicability table whose kernel releases are the rows, or nil for a row per package.
  def groups(scope, section, companions: nil)
    after, before = cursor(section).map { |value| HostFindingGroups.cursor(value, :offenders) }
    list = { host_id: @host_id, exploits: @exploits, after:, before:, drawn_max: @expanded ? NESTED_MAX : 0 }
    companions ? HostKernelGroups.new(scope, table: companions, **list) : HostFindingGroups.new(scope, witnesses: WITNESSES[section], **list)
  end

  def advisory_groups(scope)
    after, before = cursor("attention")
    HostAdvisoryGroups.new(scope, host_id: @host_id, exploits: @exploits, after: HostAdvisoryGroups.cursor(after), before: HostAdvisoryGroups.cursor(before))
  end

  def load_details(now)
    details = Details.load(findings, now:)
    @inputs, @kev_entries, @epss_scores = details.inputs, details.kev_entries, details.epss_scores
  end

  # What the reasons of a list of findings read (triage_reason): their triage inputs, and their CVEs' entries in the KEV
  # catalog and EPSS scores; and, for an opened row, the host's decisions and the rule shown.
  Details = Data.define(:inputs, :kev_entries, :epss_scores, :decisions, :rule) do
    def self.load(findings, decisions: nil, rule: nil, now: Time.current)
      inputs = VulnerabilityTriage::Explain.load(findings, now:)
      cves = findings.flat_map { |f| AdvisoryCves.of(f.advisory.advisory_id, f.advisory.aliases) }.uniq # those with no inputs too: a host not evaluated now
      new(inputs:, decisions:, rule:, kev_entries: KevEntry.where(cve_id: cves).index_by(&:cve_id), epss_scores: EpssScore.where(cve_id: cves).pluck(:cve_id, :score).to_h)
    end

    # { cve => date added } of those, for the reasons.
    def kev_dates = kev_entries.transform_values(&:date_added)
  end
end
