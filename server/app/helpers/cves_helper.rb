# Words and marks of the CVE pages (CVE-SEARCH #554, FR-6.4; approved mockups cves.html, cve.html, cve-not-affected.html,
# cve-not-known.html). Advisory text comes from an outside source and host names from agents: Rails escapes both.
#
# Every method is prefixed cve_, since Rails includes every helper in every view.
module CvesHelper
  # FleetCve::UNKNOWN in the Not known figure: "3 with an old package report".
  UNKNOWN_COUNTED = {
    "not_evaluated" => "not evaluated", "cve_not_in_data" => "on a distribution whose data does not name it", "advisory_data_stale" => "with out-of-date advisory data",
    "advisory_data_unreadable" => "with advisory data that was not fully read", "matching_failed" => "whose check failed", "matching_pending" => "being checked now",
    "package_report_old" => "with an old package report", "package_report_pending" => "with a package report not checked yet",
    "packages_not_checked" => "with a package that could not be compared", "backport_not_compared" => "with a backport that could not be compared"
  }.freeze
  # A host's own, in the list. NOT_EVALUATED: by its evaluation's reason (HostContext::REASONS).
  UNKNOWN_HOST = {
    "matching_failed" => "Its last check failed", "matching_pending" => "Being checked now", "package_report_pending" => "Its newest package report is not checked yet",
    "packages_not_checked" => "A package could not be compared", "backport_not_compared" => "Has a backport that could not be compared"
  }.freeze
  NOT_EVALUATED = {
    HostEvidence::REASON => "Re-enrolled, new machine has not reported", "no_inventory" => "Waiting for its first report", "no_package_report" => "No package report yet",
    "unsupported_package_manager" => "Its package manager is not supported", "unreadable_packages" => "Its package database could not be read",
    "no_advisory_data" => "No advisory data for its distribution yet"
  }.freeze
  # FleetCve::BESIDES, for one host and for more.
  BESIDES = { "snaps_installed" => [ "has snaps", "have snaps" ], "apt_sources_outside_baseline" => [ "uses other package sources", "use other package sources" ],
              "vendor_packages_untracked" => [ "has a vendor’s packages", "have a vendor’s packages" ], "baseline_unknown" => [ "may have other software", "may have other software" ] }.freeze

  # FleetCveHosts::WORK: what hosts have, and the step to take on one or for a CVE, where that is not just the update.
  WORK_WORDS = { "fix" => "a fix waiting", "reboot" => "a reboot waiting", "kernel" => "a new kernel to install", "part" => "a fix for part of it", "pro" => "a fix in Ubuntu Pro",
                 "none" => "no fix yet" }.freeze
  WORK_STEP = { "reboot" => "Reboot", "kernel" => "New kernel to install", "part" => "A fix for part of it", "pro" => "A fix in Ubuntu Pro" }.freeze

  VECTOR_FROM = { "N" => "Over the network", "A" => "From a neighbouring network", "L" => "On the host itself", "P" => "With physical access" }.freeze

  def cve_date(time) = time&.utc&.strftime("%-d %B %Y")
  def cve_number(count) = number_with_delimiter(count)

  # "Affected", "None of 141 affected" or "Not known", with its shape. None being affected is said of the hosts that were
  # checked: while others are not known it says how many, and has the mark of an unknown, not of a clear answer. The operator
  # API's answer for the fleet is then not known.
  def cve_answer(counts)
    words, mark = if counts.affected.positive? then [ "Affected", "is" ]
    elsif counts.not_affected.positive? then [ "None of #{cve_number(counts.not_affected)} affected", counts.not_known.zero? ? "clear" : "open" ]
    else [ "Not known", "unknown" ]
    end
    safe_join([ tag.span(words, class: [ "verdict", mark ]), (tag.span("#{cve_number(counts.not_known)} not known", class: "state-note") if mark == "open") ].compact)
  end

  # The last known part of an answer: "4 as last known", or nil.
  def cve_last_known(count) = ("#{cve_number(count)} as last known" if count.positive?)

  # "Known exploited since 21 December 2026" and "Exploit score 14%", the second only in EPSS's high band.
  def cve_signals(kev, epss, dated: false)
    since = kev.date_added == Time.current.utc.to_date ? "today" : cve_date(kev.date_added.to_time(:utc)) if kev && dated
    [ (tag.span([ "Known exploited", ("since #{since}" if since) ].compact.join(" "), class: "sig kev") if kev),
      (tag.span("Exploit score #{cve_percent(epss.score)}", class: "sig epss") if epss&.band == "high") ].compact
  end

  # What CISA's catalog says of a listed CVE (KEV-DETAILS #557). A date or a use that it does not give is not known, never none
  # or no. The date is CISA's for US federal agencies, never the operator's deadline, so nothing is said to be late.
  def kev_due(date) = date ? cve_date(date.to_time(:utc)) : "not known"
  def kev_ransomware(known) = known ? "known" : "not known"

  # The two as [name, value] rows of a list of facts; none for a CVE that is not listed.
  def kev_facts(kev)
    return [] unless kev

    [ [ "CISA\u2019s due date", safe_join([ kev_due(kev.due_date).upcase_first, " ", tag.span("(for US federal agencies)", class: "muted") ]) ],
      [ "Use in ransomware", kev_ransomware(kev.ransomware).upcase_first ] ]
  end

  # 0.62 as "62%"; under 1% it is said to be so, never 0%.
  def cve_percent(score) = score < 0.01 ? "under 1%" : "#{(score * 100).round}%"

  # What a CVE is about: the source packages, the first few named.
  def cve_packages(sources, shown: 3)
    return if sources.empty?

    [ *sources.first(shown), ("#{sources.size - shown} more" if sources.size > shown) ].compact.join(", ")
  end

  # What is left to do for one of the most exposed CVEs, on most of its hosts that have something to do, with how many when not on all.
  def cve_todo(exposed)
    work, hosts = exposed.work.without("ignorable").max_by(&:last)
    return exposed.ignorable_hosts == exposed.hosts ? "Ignorable" : "No fix yet" unless work

    words = WORK_STEP.fetch(work, "Fix available")
    hosts == exposed.hosts ? words : safe_join([ words, tag.span("on #{cve_number(hosts)} of #{cve_number(exposed.hosts)}", class: "state-note") ])
  end

  # Under the Affected figure: what the hosts wait for.
  def cve_work_words(work, affected)
    ignored = work.hosts.fetch("ignorable", 0)
    return "#{affected == 1 ? 'It is' : 'All are'} ignorable" if ignored == affected

    parts = WORK_WORDS.filter_map { |name, words| [ words, work.hosts[name] ] if work.hosts[name] }.to_h
    if parts.size > 1 || ignored.positive?
      ignorable = "#{cve_number(ignored)} #{ignored == 1 ? 'is' : 'are'} ignorable" if ignored.positive?
      return [ *parts.map { |words, hosts| "#{cve_number(hosts)} #{hosts == 1 ? 'has' : 'have'} #{words}" }, ignorable ].compact.join(", ")
    end

    who = { 1 => "It has", 2 => "Both have" }.fetch(affected) { "All have" }
    "#{who} #{parts.keys.first}"
  end

  # After them: ", 1 is overdue".
  def cve_overdue_words(deadlines, affected)
    return if !deadlines.on? || deadlines.overdue.zero?

    affected == 1 ? ", overdue" : ", #{cve_number(deadlines.overdue)} #{deadlines.overdue == 1 ? 'is' : 'are'} overdue"
  end

  # Under the Not affected figure. A host with the package may never have had an affected version, so it is not said to be fixed.
  # Of a host with other software (Figures' beside), only what the distribution's packages show is said: its nginx may be a
  # vendor's build, which nothing was compared with, and one without the package may have the software from elsewhere.
  def cve_not_affected_words(figures, sources)
    name = sources.first if sources.one?
    beside_without = figures.beside - figures.beside_holding
    [ [ figures.holding - figures.beside_holding, "runs", "run", "a version that is not affected" ],
      [ figures.not_affected - figures.holding - beside_without, "does not have", "do not have", name || "any of its packages" ],
      [ figures.beside_holding, "has", "have", "#{name || 'one of its packages'}, perhaps from another source" ],
      [ beside_without, "has", "have", "#{name ? "no #{name}" : 'none of its packages'} from the distribution" ] ]
      .filter_map { |hosts, one, more, words| "#{cve_number(hosts)} #{hosts == 1 ? one : more} #{words}" if hosts.positive? }.join(", ")
  end

  def cve_unknown_words(unknown) = unknown.map { |code, hosts| "#{cve_number(hosts)} #{UNKNOWN_COUNTED.fetch(code)}" }.join(", ")

  # "Of the hosts not affected, 3 have snaps and 1 uses…": software that no advisory is compared with.
  def cve_besides_words(besides)
    "Only the distribution’s packages are compared. Of the hosts not affected, #{besides.map { |code, hosts| "#{cve_number(hosts)} #{BESIDES.fetch(code)[hosts == 1 ? 0 : 1]}" }.to_sentence}."
  end

  # The same under a list of answers, in one line for all of them.
  def cve_beside_words(hosts) = "Only the distribution’s packages are compared. #{pluralize(cve_number(hosts), 'checked host')} #{hosts == 1 ? 'has or may have' : 'have or may have'} other software, such as snaps."

  # Why one host is not known, in a few words.
  def cve_unknown_reason(row)
    host = row.host
    data = "#{FleetDistributions.name_for(host.distribution)}’s advisory data"
    case row.reason
    when "not_evaluated"
      return "#{host_release(host)} is not in the fleet profile" if row.evaluation == "unmapped_distribution" || off_profile?(host)

      NOT_EVALUATED.fetch(row.evaluation, "Waiting to be checked")
    when "cve_not_in_data" then "#{data} does not name it"
    when "advisory_data_stale" then "#{data} is out of date"
    when "advisory_data_unreadable" then "#{data} was not fully read"
    when "package_report_old" then row.packages_received_at ? "Last package report #{seen_ago(row.packages_received_at)}" : "No package report yet"
    else UNKNOWN_HOST.fetch(row.reason)
    end
  end

  # As cve_not_affected_words, for one host.
  def cve_not_affected_reason(row, sources)
    name = sources.first if sources.one?
    if row.besides.any?
      return "Updated on #{cve_date(row.fixed_at)}" if row.fixed_at

      row.holding ? "Has #{name || 'one of its packages'}, perhaps from another source" : "#{name ? "No #{name}" : 'None of its packages'} from the distribution"
    elsif row.fixed_at then "Fixed on #{cve_date(row.fixed_at)}"
    elsif row.holding then "Runs a version that is not affected"
    else "Does not have #{name || 'any of its packages'}"
    end
  end

  # "Has snaps and uses other package sources": why no more is said of a host.
  def cve_beside_note(row) = row.besides.map { |code| BESIDES.fetch(code).first }.to_sentence.upcase_first

  # When a host's answer is from, for one that is shown as last known.
  def cve_as_of(row) = row.host.last_seen_at ? "As last known, #{seen_ago(row.host.last_seen_at)}" : "As last known"

  # What reaches an affected host's package. Nothing is only said to listen with it while that is known.
  def cve_reach(row)
    case row.listener
    when 2 then "Listening on the network"
    when 1 then "Listening on the host only"
    else row.listening ? "No listener" : tag.span("Not known", class: "muted")
    end
  end

  # The bucket of an affected host, with the step that is left when it is not just the update.
  def cve_bucket(row)
    safe_join([ row.bucket ? bucket_tag(row.bucket) : tag.span("Not sorted yet", class: "muted"), (tag.span(WORK_STEP[row.work], class: "state-note") if WORK_STEP.key?(row.work)) ].compact)
  end

  # Where a finding is fixed: its version, or that the fix is one the host's profile does not install.
  def cve_fixed_version(version, pro) = version || (pro ? "In Ubuntu Pro" : "No fix yet")

  # The decision about the CVE on a host, with its link: in force, past its last day, or suspended.
  def cve_decision(row)
    decision = row.decision or return
    name, css, note = if decision.in_force? then [ decision.kind_name, ("accepted" if decision.accepted?), "Until #{cve_date(decision.expires_on.to_time(:utc))}" ]
    elsif decision.active? then [ "Decision expired", "suspended", "On #{cve_date(decision.expires_on.to_time(:utc))}" ]
    else [ "Decision suspended", "suspended", "The evidence got worse" ]
    end
    safe_join([ link_to(name, vulnerability_decision_host_path(row.host, decision), class: [ "override-tag", css ].compact), tag.span(note, class: "state-note") ])
  end

  # The host's findings of the CVE: its Vulnerabilities tab, searched for the CVE when its own record names it there.
  def cve_host_path(row, cve_id)
    own = row.findings.any? && AdvisoryCves.forms(cve_id).intersect?(@cve.advisories.select { |advisory| row.findings.any? { |finding| finding.advisory_id == advisory.id } }.map(&:advisory_id))
    vulnerabilities_host_path(row.host, q: (cve_id if own))
  end

  # The highest severity's advisory: its score and vector are shown together.
  def cve_worst(cve) = cve.in_force.select { |advisory| advisory.severity == cve.severity }.max_by { |advisory| Advisories::Cvss3.base_score(advisory.severity_raw) || -1 }

  # "Over the network, no login, no user action", or nil without a vector.
  def cve_vector(advisory)
    return unless advisory&.cvss_av

    [ VECTOR_FROM.fetch(advisory.cvss_av), SignalsHelper::SIGNAL_VECTOR_WORDS[:pr][advisory.cvss_pr], SignalsHelper::SIGNAL_VECTOR_WORDS[:ui][advisory.cvss_ui] ].join(", ")
  end

  # A signal's fact: what it says of the CVE, never "not listed" from data that was never imported, and how old out-of-date data is.
  def cve_signal_fact(status, listed, otherwise)
    return tag.span("Not imported yet", class: "stale-word") if status.never?
    return listed if listed

    status.stale ? safe_join([ otherwise, " ", tag.span("(data #{signal_when(status)})", class: "stale-word") ]) : otherwise
  end

  # [[source package, [[version or nil, whether it is Ubuntu Pro's], …]], …] for each distribution of the fleet profile the CVE is
  # named for, by the distribution's standard profile; nil for one whose data does not name it. The CVE's own record comes first.
  def cve_fixes(cve)
    entries = cve.in_force.flat_map { |advisory| cve.packages.fetch(advisory.id, []) }
    Ecosystems.supported.to_h do |profile|
      read = Ecosystems.reads(profile)
      own = entries.select { |entry| read.key?(entry.ecosystem) && read[entry.ecosystem] != "backports" }
      fixes = own.group_by(&:package).sort.map { |package, list| [ package, list.map { |entry| [ entry.fixed_version, Ecosystems.pocketed?(entry.ecosystem) ] }.uniq.then { |all| all.many? ? all.select(&:first).presence || all.first(1) : all } ] }
      [ profile, fixes.presence ]
    end
  end

  # "Advisory data from 3 hours ago.", or each distribution's when they differ.
  def cve_data_line(sources)
    words = sources.map do |source|
      from = source.updated_at ? "from #{seen_ago(source.updated_at)}" : "never imported"
      [ Ecosystems.distribution_name(source.ecosystem), source.stale && source.updated_at ? "out of date, #{from}" : from, source.stale ]
    end
    said = words.map { |name, from, stale| [ (name if words.map { |word| word[1] }.uniq.many?), from, stale ] }.uniq
    safe_join([ "Advisory data ", safe_join(said.map { |name, from, stale| tag.span([ name, from ].compact.join(" "), class: ("stale-word" if stale)) }, ", ") ])
  end

  # When to look again for a CVE the data does not name.
  def cve_refresh_words
    at = AdvisoryDataSources.next_refresh or return "No refresh is scheduled on this server."

    "Advisory data is refreshed every #{human_duration(AdvisoryDataSources.schedule_interval)}. Next at #{at.strftime('%H:%M')} UTC."
  end

  # An advisory's id on the pages about decisions, leading to its CVE's page, or to the answers for each when it names several.
  def cve_advisory_id(advisory)
    ids = AdvisoryCves.of(advisory.advisory_id, advisory.aliases)
    return tag.span(advisory.advisory_id, class: "mono") if ids.empty?

    link_to(advisory.advisory_id, ids.one? ? cve_path(ids.first) : cves_path(ids: ids.first(FleetCves::MAX).join(" ")), class: "mono")
  end

  # "Across the fleet: CVE-2026-1234, …" for the CVEs an advisory names, the first few each and the rest as one search. nil for none.
  def cve_links(advisory, shown: 3)
    ids = AdvisoryCves.of(advisory.advisory_id, advisory.aliases)
    return if ids.empty?

    links = ids.first(shown).map { |id| link_to(id, cve_path(id)) }
    links << link_to("#{ids.size - shown} more", cves_path(ids: ids.first(FleetCves::MAX).join(" "))) if ids.size > shown
    tag.span(safe_join([ "Across the fleet: ", safe_join(links, ", ") ]), class: "state-note cve-links")
  end

  # The distributions' own pages for a CVE. The id is checked before it gets here (FleetCve.normalize).
  def cve_distribution_links(cve_id)
    { "Debian" => "https://security-tracker.debian.org/tracker/#{cve_id}", "Ubuntu" => "https://ubuntu.com/security/#{cve_id}" }
  end
end
