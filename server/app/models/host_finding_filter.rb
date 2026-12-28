# The filters of a host's findings: the Vulnerabilities tab's, its package page's (HostVulnerabilitiesController) and those of an
# export of the tab (Exports::HostFindings, #556), so the three keep the same findings.
module HostFindingFilter
  STATES = %w[open resolved all].freeze
  # The signal filter (VT-HOST-TAB #260): known exploited (the finding's stored KEV flag), EPSS in the high band (any
  # CVE of the advisory), network with no login and no user action (the advisory's CVSS vector), and listening on the
  # network (#280: the finding's package is one a process holding a socket on the network loads, by the host's current
  # library scan, the evidence rule N5 and the "Listening: network" signal read; listening).
  SIGNALS = %w[kev epss network listening].freeze
  # The advisory's CVE ids, as VulnerabilityTriage::Base reads them (AdvisoryCves, UB-CVE-IDS).
  EPSS_HIGH_SQL = <<~SQL.squish.freeze
    EXISTS (SELECT 1 FROM epss_scores e WHERE e.band = 'high'
            AND e.cve_id = ANY (#{AdvisoryCves::ADVISORIES_SQL}))
  SQL
  QUERY_MAX = 100
  UBUNTU_CHIP = "deferred_or_ignored".freeze
  PRO_FIX = "only".freeze
  # The findings the Pro-only fix line counts (host_compliance_counts' pro_fix_count): flagged and in Needs attention, so
  # the filter lists exactly them whatever other bucket a host rule moved a flagged finding to (review of #467).
  PRO_FIX_WHERE = { pro_fix: true, bucket: VulnerabilityTriage::BUCKETS.fetch("attention") }.freeze

  module_function

  # The host's findings (#302): the plain table, so that counts, groups, and sorts look up no detail and the loaders add
  # the details to the rows they show; with the host's details (VulnerabilityFinding.with_host_details) only when a
  # filter reads one: the text search (the source), Debian's no-DSA chip (the source, ecosystem, and installed version),
  # or Ubuntu's chip (the source and installed version).
  def findings(host_id, details:) = (details ? VulnerabilityFinding.with_host_details(host_id) : VulnerabilityFinding).where(host_id:)

  # query: matched on the package, the source package (so findings has its details) and the advisory's id.
  def matching(findings, state:, severity:, query:)
    scope = findings.joins(:advisory)
    scope = scope.where(state: state == "open" ? %w[open reopened] : "resolved") unless state == "all"
    scope = scope.where(advisories: { severity: }) if severity
    if query.present?
      pattern = "%#{VulnerabilityFinding.sanitize_sql_like(query)}%"
      scope = scope.where("vulnerability_findings.package ILIKE :p OR vulnerability_findings.source ILIKE :p OR advisories.advisory_id ILIKE :p", p: pattern)
    end
    scope
  end

  # evidence: the host's listener evidence (VulnerabilityTriage::HostFacts.listener_evidence), for "listening".
  def with_signal(scope, signal, evidence = nil)
    case signal
    when "kev" then scope.where(kev: true)
    when "epss" then scope.where(EPSS_HIGH_SQL)
    when "listening" then listening(scope, evidence)
    else scope.where(advisories: { cvss_av: "N", cvss_pr: "N", cvss_ui: "N" })
    end
  end

  # The findings whose package a process holding a socket on the network loads, as one array parameter whatever the
  # number of packages (the row's own list: at most 50,000 names, which AgentApi::PackageReport enforces as the agent
  # does; inlined into the statement's text when prepared statements are off, the pooler's mode). No read of other
  # findings. When the host's evidence is not known (no in-use report, the scan off, failed, or more than 24 hours
  # old, a kernel before 5.14), no finding is listed, whatever packages a source names with it, and the page says why
  # (listening_unknown), never "none match": the filter never makes a host look as if nothing on it listens.
  def listening(scope, evidence)
    return scope.none unless evidence.coverage == :known

    scope.where("vulnerability_findings.package = ANY (?::varchar[])", PG::TextEncoder::Array.new.encode(evidence.network_packages))
  end
end
