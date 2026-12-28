# The line under a host's name and the four figures under it, the same on every tab (UX-HOST #543, FR-6.2; approved mockups
# enterprise/host.html and host-silent.html), with the honesty rules of the epic's VT-M5:
#
# - A host that is not evaluated, was re-enrolled, or is not triaged yet says that and why, never a tier, a percentage or "Nothing to install".
# - What is old says the day it is from: "Exposure on 4 December", for a host silent over a day or whose package report is older than the
#   badge setting. A count of 0 from such a report is "Not known".
# - What the tier and the work could not be checked against is said beside them, as on the host list.
# - Checks that could not be read are named beside the ones that fail, and an exception never makes a failure less than one (ADR 0044).
module HostReadoutHelper
  REPORT_WORDS = { "packages" => "packages", "config" => "configuration", "inventory" => "inventory" }.freeze

  # Why a host has its tier (VulnerabilityExposure::TIER_RULES), as a sentence about this one.
  TIER_WHY = {
    4 => "CISA lists a flaw open on this host as exploited, which puts it in the highest tier whatever its points.",
    3 => "A critical or high advisory needs attention, and there is no fix for it that this host can install.",
    2 => "A critical or high advisory has a fix waiting.",
    1 => "It has points, but no critical or high advisory with a fix or in need of attention.",
    0 => "No open advisory gives it points."
  }.freeze

  # "Online, 9 seconds ago", "Offline, 23 days", "Pending enrollment".
  def host_liveness(host)
    key = FleetList.status_of(host)
    words = FleetList::STATUSES.fetch(key, key.humanize)
    if host.enrollment_state == "active" && host.last_seen_at
      words = "#{words}, #{key == 'offline' ? time_ago_in_words(host.last_seen_at) : seen_ago(host.last_seen_at)}"
    end
    tag.span(words, class: [ "lamp", ApplicationHelper::LAMP_CLASSES[key] ], title: ("Last seen #{utc(host.last_seen_at)}" if host.last_seen_at))
  end

  # The distribution, and "not in the fleet profile" for a release outside it. nil until an inventory names one.
  def host_distribution_words(summary)
    return if (name = summary.distribution_name).nil?

    summary.off_profile? ? tag.span("#{name}, not in the fleet profile", class: "dist-off") : tag.span(name)
  end

  # "Deviates from the baseline" or "Baseline not known", linked to why. nil when it matches, or for a release that has none.
  def host_baseline_words(host, baseline)
    words = baseline_words_of(host, baseline)
    link_to(words, host_path(host, anchor: "baseline"), class: "baseline-word") if words
  end

  # ---- About this host: what each closed part holds, in a few words. Unknown is said, never left blank. ----

  def system_brief(summary, stable)
    [ summary.distribution_name || "Distribution not reported", (pluralize(stable["cpu_cores"], "core") if stable["cpu_cores"]), human_bytes(stable["memory_total_bytes"]) ].compact.join(", ")
  end

  # The filesystem with the least room, which is the one to know of.
  def disks_brief(stable, volatile)
    disks = stable["disks"]
    return "Not available" if disks.nil?
    return "None reported" if disks.empty?

    shares = disks.filter_map { |disk| [ volatile.dig("disk_free_bytes", disk["mount"]).fdiv(disk["size_bytes"]), disk["mount"] ] if volatile.dig("disk_free_bytes", disk["mount"]) && disk["size_bytes"].to_i.positive? }
    least = shares.min_by(&:first)
    free = "#{(least.first * 100).floor}% free#{" on #{least.last}" if disks.many?}" if least
    [ pluralize(disks.size, "filesystem"), free ].compact.join(", ")
  end

  def network_brief(stable)
    nics = stable["network_interfaces"]
    return "Not available" if nics.nil?
    return "None reported" if nics.empty?

    primary = Array((nics.find { |nic| nic["primary"] } || nics.first)["addresses"]).first
    [ primary&.split("/")&.first, pluralize(nics.size, "interface") ].compact.join(", ")
  end

  # Its recovery mode too when that is not known to be set up: an agent that keeps failing then stops for good (ADR 0030).
  def agent_brief(host, now)
    recovery = { not_set_up: "recovery mode not set up", unchecked: "recovery mode not known", not_reported: "recovery mode not known" }[host.recovery_mode_coverage]
    [ host.agent_version || "Version not known", (host.first_seen_at ? "first seen #{day_words(host.first_seen_at.utc.to_date, now)}" : "never seen"), recovery ].compact.join(", ")
  end

  def baseline_words_of(host, baseline)
    return if host.enrollment_state != "active" || baseline.nil? || !baseline.in_profile? || baseline.matches?
    return baseline.full? ? "Deviates from the baseline" : "Package sources outside the baseline" if baseline.state == :deviates

    "#{baseline.full? ? 'Baseline' : 'Package sources'} not known"
  end

  # Whether the figures from a report of this time are from a day to name.
  def dated?(summary, at) = at && (summary.silent? || at < summary.now - summary.badges[:report_max_age])
  def readout_label(name, summary, at) = dated?(summary, at) ? "#{name} on #{day_words(at.utc.to_date, summary.now)}" : name

  # One figure: a link to where it is explained.
  def readout(id, label, big, detail, href)
    link_to(safe_join([ tag.span(label, class: "label"), tag.span(big, class: "big"), tag.span(detail, class: "detail") ]), href, id:)
  end

  def exposure_readout(host, summary)
    scores = summary.scores
    at = summary.received["packages"]
    label = readout_label("Exposure", summary, at)
    to = vulnerabilities_host_path(host)
    return readout("glance_exposure", "Exposure", tag.span("Not evaluated", class: "not-eval"), not_evaluated_words(summary), to) unless summary.vulnerabilities_evaluated?
    return readout("glance_exposure", "Exposure", tag.span("Not triaged yet", class: "not-eval"), "Its findings wait for their first triage", to) unless scores&.scored?
    return readout("glance_exposure", "Exposure", tag.span("Not known", class: "not-eval"), "Last package report #{seen_ago(at)}", to) if points_unknown?(summary)

    readout("glance_exposure", label, tier_label(scores.exposure_tier), [ exposure_words(summary), *summary.qualifiers ].join(", "), host_path(host, anchor: "score"))
  end

  # "CVE-2026-90412 in samba, listening on the network", or "225 points, 8 need attention".
  def exposure_words(summary)
    scores = summary.scores
    if (first = summary.known_exploited.first)
      more = summary.known_exploited.map(&:advisory_id).uniq.size - 1
      what = [ first.cve_id || "A known exploited flaw", " in #{first.source}", (", listening on the network" if first.network), (", and #{more} more" if more.positive?) ]
      return what.join
    end

    "#{pluralize(number_with_delimiter(scores.exposure_points), 'point')}, #{scores.vuln_attention.zero? ? 'none need attention' : "#{number_with_delimiter(scores.vuln_attention)} #{scores.vuln_attention == 1 ? 'needs' : 'need'} attention"}"
  end

  # Whether its 0 points say nothing: they are from a package report that is too old (VT-M5 rule 2).
  def points_unknown?(summary) = summary.scores.exposure_points.zero? && scores_stale?(summary.scores, summary.badges, now: summary.now)

  def not_evaluated_words(summary) = summary.not_evaluated_reason || "Packages have not been matched against advisories yet"

  # Work items, and what they are. Not how much they clear: a fix can be held back, or not be on the host's mirror yet.
  def work_readout(host, summary)
    scores = summary.scores
    at = summary.received["packages"]
    to = vulnerabilities_host_path(host, anchor: "work")
    return readout("glance_work", "Work", tag.span("Not known", class: "not-eval"), not_evaluated_words(summary), vulnerabilities_host_path(host)) unless summary.vulnerabilities_evaluated?
    return readout("glance_work", "Work", tag.span("Not counted yet", class: "not-eval"), "Counted once its findings are triaged", vulnerabilities_host_path(host)) unless scores&.scored?

    items = scores.work_items
    stale = scores_stale?(scores, summary.badges, now: summary.now)
    return readout("glance_work", "Work", tag.span("Not known", class: "not-eval"), "Last package report #{seen_ago(at)}", to) if stale && items.zero?

    qualifiers = VulnerabilityExposure.qualifiers(signals: [], tracker: summary.tracker_status)
    reboot = "reboot not known" if summary.reboot_unknown_reason
    if items.zero?
      attention = attention_unfixed_words(scores)&.sub("no fix yet", summary.pro_fix_count.positive? ? "no fix this host can install" : "no fix yet")
      big = reboot ? tag.span("Not known", class: "not-eval") : "0 items"
      detail = [ (reboot ? reboot.upcase_first : "Nothing to install"), attention, *qualifiers ].compact.join(", ")
    else
      big = pluralize(number_with_delimiter(items), "item")
      detail = [ work_words(scores).gsub("upgrade", "update").upcase_first, reboot, *qualifiers ].compact.join(", ")
    end
    readout("glance_work", readout_label("Work", summary, at), big, detail, to)
  end

  def cis_readout(host, summary)
    cis = summary.cis
    to = config_host_path(host, anchor: "results")
    unless cis.pass_rate
      why = if cis.total.zero? then "No rules are defined"
      elsif summary.reenrolled? then CisEvaluation::REENROLLED
      else "No check has a pass or fail result yet"
      end
      return readout("glance_cis", "CIS checks", tag.span("Not evaluated", class: "not-eval"), why, to)
    end

    pending = summary.config_report_pending?
    counts = [ "#{number_with_delimiter(cis.failed)} of #{number_with_delimiter(cis.counted)} #{pending ? 'failed' : 'failing'}",
               ("#{number_with_delimiter(cis.not_readable)} not readable" if cis.not_readable.positive?),
               ("#{number_with_delimiter(summary.cis_excepted)} excepted" if summary.cis_excepted.positive?) ].compact.join(", ")
    readout("glance_cis", readout_label("CIS checks", summary, summary.received["config"]), checks_percent(cis.pass_rate),
            pending ? "#{counts}. #{ComplianceHelper::CONFIG_REPORT_PENDING}" : counts, to)
  end

  # How old the reports are: the oldest of the three leads, and each is named with its own age unless they are the same. One that never
  # arrived in time, or is older than about twice its interval, leads instead (owner decision on #255).
  def reports_readout(host, summary)
    to = host_path(host, anchor: "report_requests")
    return readout("glance_reports", "Last reports", "None yet", "The agent has sent no report", to) if !summary.any_received? && summary.report_types(:missing).empty?

    readout("glance_reports", "Last reports", reports_headline(summary), reports_detail(summary), to)
  end

  def reports_headline(summary)
    missing, overdue, awaited = %i[missing overdue awaited].map { |state| report_words(summary.report_types(state)) }
    if missing.empty? && overdue.size == REPORT_WORDS.size
      tag.span(seen_ago(summary.received.values.compact.min).upcase_first, class: "overdue")
    elsif missing.any? || overdue.any?
      tag.span([ ("missing #{missing.to_sentence}" if missing.any?), ("#{overdue.to_sentence} overdue" if overdue.any?) ].compact.join(", ").upcase_first, class: "overdue")
    elsif awaited.any?
      tag.span("Waiting for #{awaited.to_sentence}", class: "not-eval")
    else
      seen_ago(summary.received.values.compact.min).upcase_first
    end
  end

  def reports_detail(summary)
    received = REPORT_WORDS.keys.index_with { |type| summary.received[type] }
    states = received.keys.map { |type| summary.report_state(type) }.uniq
    all = REPORT_WORDS.values.join(", ")
    if states.one? && states.first != :missing && received.values.all? && received.values.map { |at| seen_ago(at) }.uniq.one?
      return states.first == :overdue ? "Overdue: #{all}" : all.upcase_first
    end

    late = summary.report_types(:overdue)
    if late.any? && received.values.all? && received.values.map { |at| seen_ago(at) }.uniq.one?
      limits = late.map { |type| "#{REPORT_WORDS.fetch(type)} over #{human_duration(ReportSchedule::OVERDUE_INTERVALS * summary.intervals.fetch(type))}" }
      return "All #{seen_ago(received.values.first)} (#{limits.join(', ')})"
    end

    received.map do |type, at|
      next "no #{REPORT_WORDS.fetch(type)} yet" unless at

      over = " (over #{human_duration(ReportSchedule::OVERDUE_INTERVALS * summary.intervals.fetch(type))})" if summary.report_state(type) == :overdue
      "#{REPORT_WORDS.fetch(type)} #{seen_ago(at)}#{over}"
    end.join(", ").upcase_first
  end

  def report_words(types) = REPORT_WORDS.values_at(*(REPORT_WORDS.keys & types))
end
