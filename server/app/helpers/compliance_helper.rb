# Display helpers for the fleet compliance view (CIS-aligned checks only since #335) and the fleet list's compliance panel and columns (P2-D05, approved mockups
# compliance.html and fleet.html). Three things look different on purpose: a grey 0 is a severity with nothing open on a
# host that has something open, "None open" is an evaluated host with nothing open, and "Not evaluated" with its reason is
# a host the server could not judge. The product says "CIS-aligned" and "passes N of M checks", never "compliant" (ADR 0010).
module ComplianceHelper
  # Why a host's vulnerabilities are not evaluated, in a short line (the host's Vulnerabilities tab says it in full).
  VULN_REASONS = {
    "reenrolled" => "Re-enrolled, and its new machine has not reported yet",
    "no_inventory" => "No inventory yet, so the distribution is not known",
    "unmapped_distribution" => "Its distribution is not in the fleet profile",
    "no_package_report" => "No package report yet",
    "unsupported_package_manager" => "Its package manager is not supported",
    "unreadable_packages" => "Its package database could not be read",
    "no_advisory_data" => "No advisory data imported for %s"
  }.freeze

  def vuln_reason_line(row)
    return "Not matched against advisories yet" unless (line = VULN_REASONS[row.vuln_reason])

    format(line, Ecosystems.primary(row.vuln_ecosystem) || row.vuln_ecosystem) # never a +pro key (UB-PRO)
  end

  # long: the Compliance page's cell, which says in full why a host outside the fleet profile has no result (UB-DASH;
  # approved mockup ubuntu/compliance.html).
  def cis_reason_line(row, rules_defined, long: false)
    return "No rules are defined" unless rules_defined
    return VULN_REASONS.fetch(HostEvidence::REASON) if row.reenrolled
    return "No config report yet" unless row.config_report?
    return "No rule applies to #{host_release(row.host)}#{': it is not in the fleet profile. This is not zero failures.' if long}" if off_profile?(row.host)

    "No check has a pass or fail result yet"
  end

  # "Not evaluated" and its reason, in one cell spanning the columns it stands for.
  def not_evaluated_cell(reason, colspan)
    tag.td(safe_join([ tag.span("Not evaluated", class: "not-eval"), tag.span(reason, class: "reason-line") ]), colspan:)
  end

  # pending: the latest config report is not evaluated yet, so what is open now is not known (#529).
  def none_open_cell(colspan, pending: false) = tag.td(pending ? tag.span("None open when last evaluated", class: "state-note") : tag.span("None open", class: "none-open"), colspan:)

  # One severity's count: grey when zero, bold when critical or high and not zero.
  def sevcount_cell(count, severity)
    tag.td(count, class: [ "sevcount", ("zero" if count.zero?), ("hot" if count.positive? && severity.in?(%w[critical high])) ])
  end

  # Beside results that are from an earlier config report than the host's latest (#529; the operator API's
  # config_report_pending). The host's tab says it in full.
  CONFIG_REPORT_PENDING = "Latest config report not evaluated yet".freeze
  def config_report_pending_line = tag.span(CONFIG_REPORT_PENDING, class: "reason-line")

  # "2 hosts' latest config reports are not evaluated yet, so their earlier results are counted.", or nil with none. From
  # FleetCompliance's totals. When more hosts may wait than were looked at (FleetCompliance::PENDING_LIMIT): "At least 2",
  # or "Some hosts' ... may not be" when none of those looked at does, never silence.
  def cis_pending_words(totals)
    count = totals.cis_pending
    return (totals.cis_pending_more ? "Some hosts' latest config reports may not be evaluated yet, so their earlier results are counted." : nil) if count.zero?

    words = count == 1 ? "1 host's latest config report is not evaluated yet, so its earlier results are counted." : "#{number_with_delimiter(count)} hosts' latest config reports are not evaluated yet, so their earlier results are counted."
    totals.cis_pending_more ? "At least #{words}" : words
  end

  # The pass rate with its meter, and "passes 33 of 35 checks", or "passed" and why while its latest config report waits.
  def pass_rate_cell(row)
    tag.td(safe_join([ tag.span(safe_join([ pass_percent(row.pass_rate), share_meter(row.cis_passed, row.cis_counted, "Pass rate") ]), class: "rate"),
                       tag.span("#{row.config_report_pending? ? 'passed' : 'passes'} #{row.cis_passed} of #{row.cis_counted} checks", class: "rate-detail"),
                       (config_report_pending_line if row.config_report_pending?) ].compact))
  end

  # "Config 5 hours ago" and "No package report yet" on two lines, worded as on the host reports tile, or "Never" when
  # neither has arrived.
  def last_reports(row)
    return "Never" unless row.config_received_at || row.packages_received_at

    safe_join([ report_age("config", row.config_received_at), report_age("packages", row.packages_received_at) ], tag.br)
  end
end
