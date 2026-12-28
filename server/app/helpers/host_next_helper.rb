# The words of "Do next" and "Recent changes" on a host's page (HostNextActions, HostActivity; UX-HOST #543), as the overview says the
# same things of many hosts (OverviewHelper).
module HostNextHelper
  BLOCKED = {
    "silent" => "It is silent, so an update would wait for it.", "recovering" => "Its agent is in recovery mode and runs no tasks.",
    "machine_id_mismatch" => "Its credential is in use on another machine, so it gets no tasks.", "no_capability_report" => "Its agent does not run updates.",
    "not_supported" => "Its agent does not run updates.", "not_enabled" => "Updates are not enabled on this VM.", "not_active" => "Only active hosts get tasks."
  }.freeze

  def host_action_title(action)
    case action.kind
    when :update then "Update all packages"
    when :reboot then action.kernel && (release = kernel_target(action.kernel)) ? safe_join([ "Reboot into kernel ", tag.span(release, class: "mono") ]) : "Reboot"
    when :new_kernel then "Install the new kernel, then reboot"
    when :decide then "Decide on #{pluralize(number_with_delimiter(action.count), 'advisory', plural: 'advisories')}"
    when :silent then "Check this host, silent for over a day"
    when :verify then "Find out whether this VM still exists"
    when :retire then "Retire it if it is gone"
    end
  end

  # What it brings, in sentences.
  def host_action_reasons(action, actions)
    work = actions.work
    case action.kind
    when :update then [ update_reason(action), ("Some belong to one kernel, and only a new kernel replaces those." if action.partly), update_blocked(action) ]
    when :reboot
      if work.reboot then [ "A newer kernel is installed, not running.", has_fixes(action.findings) ]
      else [ "The host reports that it needs one#{reboot_packages(work)}. Until then, programs may still use old libraries." ]
      end
    when :new_kernel then [ (has_fixes(action.findings) if action.findings.positive?), "Done on the host: no task installs new packages." ]
    when :decide then [ (exploited_names(action.known_exploited) if action.known_exploited?), decide_reason(work), accepted_reason(actions) ]
    when :silent then [ "Start it or check its network. What is shown is what was last known." ]
    when :verify then [ "Start it or check its network. The mark clears with its next heartbeat." ]
    when :retire then [ "Its credential stops working. This cannot be undone." ]
    end.compact
  end

  # "4 of them have fixes for 26 findings, CVE-2026-90412 among them."
  def update_reason(action)
    one = action.count == 1
    listed = action.known_exploited.filter_map(&:cve_id).uniq
    among = if listed.one? then safe_join([ ", ", cve_reference(listed.first), " among them" ])
    elsif action.known_exploited? then ", #{pluralize([ action.known_exploited.map(&:advisory_id).uniq.size, 1 ].max, 'known exploited flaw')} among them"
    end
    safe_join([ "#{one ? 'One' : number_with_delimiter(action.count)} of them #{one ? 'has' : 'have'} #{action.findings == 1 ? 'the fix for' : 'fixes for'} ",
                pluralize(number_with_delimiter(action.findings), "finding"), among, "." ].compact)
  end

  def update_blocked(action)
    return safe_join([ link_to("An update", task_path(action.task)), " is already waiting or running." ]) if action.task

    return BLOCKED.fetch(action.blocked) if action.blocked

    "It is #{action.away} now, so the update waits for it." if action.away
  end

  def has_fixes(findings) = findings == 1 ? "It has the fix for 1 finding." : "It has fixes for #{number_with_delimiter(findings)} findings."

  def reboot_packages(work)
    names = Array(work.reboot_packages)
    names.any? ? ", for #{source_packages(names)}" : ""
  end

  def exploited_names(rows)
    cves = rows.filter_map(&:cve_id).uniq
    cves.one? ? safe_join([ cve_reference(cves.first), " is one of them." ]) : "#{pluralize([ cves.size, 1 ].max, 'known exploited flaw')} among them."
  end

  def decide_reason(work)
    open = (work.due_ids & work.attention_ids).size
    ended = work.decisions_due - open
    return "They have no fix yet." if ended.zero? && open > 1
    return "It has no fix yet." if ended.zero?

    open.zero? ? "#{ended == 1 ? 'A decision' : 'Decisions'} ended or is about to." : "#{pluralize(open, 'advisory', plural: 'advisories')} with no fix, and #{pluralize(ended, 'decision')} that ended or will soon."
  end

  def accepted_reason(actions)
    count = actions.work.accepted
    return if count.zero?

    last = actions.accepted_until
    "#{number_with_delimiter(count)} more #{count == 1 ? 'has' : 'have'} an accepted risk#{", the first until #{day_words(last, Time.current)}" if last && count > 1}#{" until #{day_words(last, Time.current)}" if last && count == 1}."
  end

  # Why the list can read short, each a sentence.
  def host_next_caveats(summary, actions, signals)
    return [] if !actions.known? || actions.to_a.first&.kind == :verify # nothing of its findings is in that list

    received = summary.received["packages"]
    waiting = score_note(signals, report_pending: summary.report_pending?, retriage_requested_at: summary.retriage_requested_at, now: summary.now)
    unchecked = summary.vulnerability_evaluation.not_evaluated_count
    [
      ("From the package report of #{utc(received)}." if dated?(summary, received)),
      ("#{pluralize(number_with_delimiter(actions.untriaged), 'finding')} #{actions.untriaged == 1 ? 'waits' : 'wait'} for a first triage and #{actions.untriaged == 1 ? 'is' : 'are'} not counted." if actions.untriaged.positive?),
      (safe_join([ "Its findings: ", safe_join([ waiting, *summary.qualifiers ].compact, ", "), "." ]) if waiting || summary.qualifiers.any?),
      advisory_age_words(summary),
      ("#{pluralize(number_with_delimiter(unchecked), 'package and advisory pair')} could not be checked." if unchecked.positive?),
      ("Whether it needs a reboot is not known: #{summary.reboot_unknown_reason.to_s.chomp('.')}." if summary.reboot_unknown_reason)
    ].compact
  end

  # That the advisories its findings come from are out of date, or that this is not known; from the copy the navigation shows.
  def advisory_age_words(summary)
    ecosystem = Ecosystems.primary(summary.vulnerability_evaluation.ecosystem)
    source = DataFreshness.cached&.of(:advisories)&.find { |advisories| advisories.key == ecosystem }
    return "How old its advisory data is, is not known." if source.nil?

    "#{source_name(source)} #{source.never? ? 'were never imported in full' : "are #{source_age(source, summary.now)} old"}, so findings can be missing." unless source.current?
  end

  # With no action: what is open or not known, each a link to it. Empty only when nothing the page knows of is.
  def host_still_open(host, summary, actions)
    cis = summary.cis
    count = ->(number, noun, words, plural = nil) { "#{pluralize(number_with_delimiter(number), noun, plural:)} #{words}" }
    findings = summary.open_by_bucket
    act = findings.values_at("fix", "attention").sum(&:to_i)
    rest = findings.values_at("low_risk", "ignorable").sum(&:to_i)
    late = summary.report_types(:missing) + summary.report_types(:overdue) + summary.report_types(:awaited)
    parts = []
    parts << link_to("its vulnerabilities, not evaluated", vulnerabilities_host_path(host)) unless summary.vulnerabilities_evaluated?
    parts << link_to(count.(actions.untriaged, "finding", "not triaged yet"), vulnerabilities_host_path(host)) if actions.untriaged.positive?
    parts << link_to(count.(act, "finding", "to act on"), vulnerabilities_host_path(host)) if act.positive?
    parts << link_to(count.(rest, "finding", "of low risk or ignorable"), vulnerabilities_host_path(host)) if parts.empty? && rest.positive?
    parts << link_to(count.(cis.failed, "failing CIS check", ""), config_host_path(host, anchor: "results")) if cis.failed.positive?
    parts << link_to(count.(cis.not_readable, "CIS check", "not readable"), config_host_path(host, anchor: "results")) if cis.not_readable.positive?
    parts << link_to("its CIS checks, not evaluated", config_host_path(host, anchor: "results")) if cis.pass_rate.nil?
    parts << link_to("a configuration report not evaluated yet", config_host_path(host, anchor: "results")) if summary.config_report_pending?
    parts << link_to("reports not received on time", host_path(host, anchor: "report_requests")) if late.any?
    parts << link_to(summary.baseline.full? ? "its baseline" : "its package sources", host_path(host, anchor: "baseline")) if summary.baseline && !summary.baseline.matches?
    parts
  end

  # ---- Recent changes ----

  def host_activity_words(entry)
    cleared = "#{pluralize(number_with_delimiter(entry.findings), 'finding')} cleared"
    case entry.kind
    when :listed then safe_join([ (entry.names.size > OverviewHelper::SOURCES_NAMED ? pluralize(entry.names.size, "CVE") : safe_join(entry.names.map { |cve| cve_reference(cve) }, ", ")), " listed as exploited." ])
    when :updated then safe_join([ entry.names.size > 2 ? pluralize(entry.names.size, "package") : safe_join(entry.names.map { |name| tag.span(name, class: "mono") }, " and "), " updated, #{cleared}." ])
    when :kernel_installed then safe_join([ "Kernel ", tag.span(entry.names.last, class: "mono"), " installed." ])
    when :rebooted then safe_join([ "Rebooted into kernel ", tag.span(entry.names.last, class: "mono"), ", #{cleared}." ])
    when :accepted then "Risk accepted on #{entry.names.first}#{decision_until(entry)}."
    when :control then "Control recorded for #{entry.names.first}#{decision_until(entry)}."
    when :offline then "Went offline."
    when :online then "Came back online."
    when :heartbeat then "Last heartbeat at #{clock_time(entry.at)}."
    end
  end

  def decision_until(entry) = entry.until ? " until #{day_words(entry.until, Time.current)}" : ", ended since"

  # "06:10" today, "24 Dec" before.
  def host_activity_time(at, now)
    return tag.time(at.strftime(at.year == now.utc.year ? "%-d %b" : "%-d %b %Y"), datetime: at.iso8601) if at.is_a?(Date)

    day = at.utc.to_date
    tag.time(day == now.utc.to_date ? at.utc.strftime("%H:%M") : day.strftime(day.year == now.utc.year ? "%-d %b" : "%-d %b %Y"), datetime: at.utc.iso8601, title: utc(at))
  end
end
