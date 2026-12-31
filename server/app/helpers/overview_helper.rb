# The overview's words and drawings (UX-OVERVIEW #541, OVERVIEW-STRIP; approved mockups docs/mockups/enterprise/overview.html and overview-strip*.html), with the
# honesty rules of the Findings page (VT-M5): a count says how many hosts it is over, a host not evaluated is never counted as low,
# data that is old or was never imported says so where it matters, and nothing here calls a host or the fleet safe.
module OverviewHelper
  # A group of hosts by exposure tier: the host list's filter.
  EXPOSURE_GROUPS = { 4 => "known_exploited", 3 => "exposed_no_fix", 2 => "fixes_waiting", 1 => "low_exposure", 0 => "minimal_exposure", nil => "no_exposure" }.freeze
  # A bucket: the mark's class in the stylesheet.
  BUCKET_MARKS = { "fix" => "fix", "attention" => "attn", "low_risk" => "low", "ignorable" => "ign" }.freeze
  SPARK = { width: 144, height: 32, top: 4.0, bottom: 26.0 }.freeze
  # A trend names its marked days while they are few, and else those with the largest changes.
  MARKED_DAYS = 4
  LARGEST = 3
  SOURCES_NAMED = 3
  WARNINGS_MAX = 2

  # The last group holds the hosts with no tier: not evaluated, or evaluated with findings that wait for their first triage.
  def exposure_group_name(tier, group)
    return VulnerabilityExposure.tier_name(tier) if tier
    return "Not evaluated" if group.evaluated.zero?

    group.evaluated == group.hosts ? "Not triaged yet" : "Not evaluated or triaged"
  end

  # "Fixes waiting, 1 silent": a group's name, and how many of its hosts are shown as last known.
  def exposure_group_words(tier, group) = [ exposure_group_name(tier, group), ("#{number_with_delimiter(group.silent)} silent" if group.silent.positive?) ].compact.join(", ")

  # The same beside one host's name.
  def named_host_words(host)
    group = if host.tier then VulnerabilityExposure.tier_name(host.tier) else host.evaluated ? "Not triaged yet" : "Not evaluated" end
    [ group, ("silent" if host.silent), ("not heard from yet" if host.unheard) ].compact.join(", ")
  end

  # What is known exploited, in a sentence over the hosts evaluated.
  def exposure_sentence(overview, freshness)
    evaluated, exploited = overview.scored, overview.known_exploited
    return "None of #{pluralize(number_with_delimiter(overview.hosts), 'host')} is #{overview.totals.evaluated.zero? ? 'evaluated' : 'triaged'} yet" if evaluated.zero?

    of = pluralize(number_with_delimiter(evaluated), "evaluated host")
    return "#{number_with_delimiter(exploited)} of #{of} #{exploited == 1 ? 'has' : 'have'} a known exploited flaw" if exploited.positive?
    return "#{of} not checked against CISA’s list of exploited flaws" if freshness.signal(Signals::KEV).never?

    "None of #{of} has a known exploited flaw to act on"
  end

  # With it: what makes the sentence read low, or that the known exploited hosts are new, when all of them are.
  def exposure_note(overview, freshness, actions, activity)
    if overview.scored.positive? && (retriage = retriage_note(freshness.signal(Signals::KEV)))
      return "CISA’s list: #{retriage}."
    end
    return unless activity.listed_at && actions.exploited_since?(activity.listed_since)

    who = { 1 => "Since", 2 => "Both since" }.fetch(overview.known_exploited) { "All #{number_with_delimiter(overview.known_exploited)} since" }
    "#{who} CISA’s list of #{clock_time(activity.listed_at)} #{activity.listed_at.utc.to_date == overview.today ? 'today' : 'yesterday'}."
  end

  # Under the sentence: what fixes it, and which hosts that leaves out. An update is named for what it does: every package of a host.
  def flaw_reasons(actions, overview)
    action, limit, beyond = actions.urgent, actions.limit, actions.beyond.to_i
    case action&.kind
    when nil then [ actions.controlled? ? "#{overview.known_exploited == 1 ? 'It is' : 'All are'} under a control." : "What fixes it is not known yet." ]
    when :update, :package
      [ update_fixes(action), (up_to(limit) if action.kind == :package && action.updatable?), left_out_reason(action),
        ("#{number_with_delimiter(beyond)} more #{beyond == 1 ? 'is' : 'are'} not fixed by it." if beyond.positive?), unfixed_reason(action.unfixed) ].compact
    when :reboot, :new_kernel then [ kernel_fixes(action), *own_reasons(action, overview, limit), *not_fixed_by_kernel(beyond, action.unfixed) ]
    else [ *own_reasons(action, overview, limit), ("#{number_with_delimiter(beyond)} #{beyond == 1 ? 'is' : 'are'} under a control already." if beyond.positive?) ].compact
    end
  end

  def kernel_fixes(action)
    wait = "#{pluralize(number_with_delimiter(action.hosts), 'host')} #{action.hosts == 1 ? 'waits' : 'wait'}"
    action.kind == :reboot ? "A reboot finishes the fix for a known exploited flaw: #{wait} for one." : "The new kernel has the fix for a known exploited flaw: #{wait} for it."
  end

  # Not "more": the hosts that wait for it are not only the known exploited ones, so these may be among them.
  def not_fixed_by_kernel(beyond, unfixed)
    exploited = ->(hosts) { "#{pluralize(number_with_delimiter(hosts), 'known exploited host')} #{hosts == 1 ? 'is' : 'are'}" }
    [ ("#{exploited.(beyond)} not fixed by it." if beyond.positive?), (unfixed&.positive? ? "#{exploited.(unfixed)} without a fix yet." : unfixed_reason(unfixed)) ].compact
  end

  # "An update of all packages has the fix for CVE-2026-90412 in samba." Where only its packages are known, which of them the button lists.
  def update_fixes(action)
    by = "An update of all packages has"
    return known_exploited_reasons(action, nil, by:).first if action.source.nil?

    what = action.sources.many? ? "fixes for known exploited flaws" : "the fix for a known exploited flaw"
    "#{by} #{what} in #{source_packages(action.sources)}. #{pluralize(number_with_delimiter(action.hosts), 'host')} #{action.hosts == 1 ? 'has' : 'have'} an old #{action.source}."
  end

  # At its end: that action's button, or the list of the hosts.
  def flaw_link(action, overview) = action_link(action || FleetNextActions::Action.new(kind: :flaw, hosts: overview.known_exploited, filter: { vulns: "known_exploited" }))

  # What old data does to it: a line for each source that is not current, or one for them all when there are many.
  def exposure_warnings(freshness, now)
    behind = freshness.behind
    return [ "#{behind.size} data sources are out of date or not imported, so exposure may read wrong" ] if behind.size > WARNINGS_MAX

    behind.map do |source|
      subject = source_name(source).upcase_first
      plural = source.kind.in?(%i[advisories epss])
      state = source.never? ? "#{plural ? 'were' : 'was'} never imported" : "#{plural ? 'are' : 'is'} #{source_age(source, now)} old"
      "#{subject} #{state}, so exposure may read #{source.kind == :triage ? 'wrong' : 'low'}"
    end
  end

  # A source inside a sentence.
  def source_name(source)
    case source.kind
    when :advisories then "#{Ecosystems.distribution_name(source.key)} advisories"
    when :triage then DebianTriage::Trackers.words(source.key)[:data]
    when :kev then "CISA’s list"
    else "exploit scores"
    end
  end

  def source_age(source, now)
    days = source.age_in_days(now)
    days < 2 ? pluralize(((now - source.at) / 1.hour).floor, "hour") : pluralize(days, "day")
  end

  # ---- Do next ----

  def action_title(action)
    hosts = pluralize(number_with_delimiter(action.hosts), "host")
    case action.kind
    when :update then "Update all packages on #{hosts}"
    when :package then action.source ? safe_join([ "Update the #{action.hosts == 1 ? 'host' : hosts} with an old ", action.source ]) : "Update all packages on #{hosts}"
    when :flaw then "#{hosts} #{action.hosts == 1 ? 'has' : 'have'} a known exploited flaw"
    when :overdue then "Fix #{pluralize(number_with_delimiter(action.findings), 'overdue finding')} on #{hosts}"
    when :reboot then "Reboot #{hosts} to finish #{action.hosts == 1 ? 'its' : 'their'} updates"
    when :new_kernel then "Install the new kernel on #{hosts}"
    when :silent then "Check #{hosts} silent for over a day"
    end
  end

  # Why, and what it does: [sentences].
  def action_reasons(action, overview, limit) = [ *own_reasons(action, overview, limit), unfixed_reason(action.unfixed) ].compact

  # A known exploited flaw beside the one the action is for, so that the first group is not taken for dealt with.
  def unfixed_reason(hosts)
    return if hosts.nil?

    hosts.zero? ? "Another known exploited flaw has no fix yet." : "#{number_with_delimiter(hosts)} more #{hosts == 1 ? 'has' : 'have'} no fix yet."
  end

  def own_reasons(action, overview, limit)
    return [ *known_exploited_reasons(action, limit), left_out_reason(action) ].compact if action.known_exploited && action.kind.in?(%i[update package])

    clears = pluralize(number_with_delimiter(action.findings), "finding") if action.findings.to_i.positive?
    case action.kind
    when :update then [ "#{fixes_for(action.findings)} in #{action.source}#{', more than any other package' if action.most}.", left_out_reason(action) ]
    when :package then [ "#{fixes_for(action.findings)}#{', more than any other package' if action.most}.", (up_to(limit) if action.updatable?), left_out_reason(action) ]
    when :flaw then [ action.unranked ? "The update that fixes it is not ranked yet." : "No fix yet: decide, or put a control in place." ]
    when :overdue then [ overdue_reason(action) ]
    when :reboot then [ ("Clears #{clears}." if clears), "No update needed." ]
    when :new_kernel then [ ("#{fixes_for(action.findings)}#{', more than any other update' if action.most}." if clears), "Done on the host: no task installs new packages." ]
    when :silent then [ silent_reason(action.hosts, overview.totals.likely_terminated) ]
    end.compact
  end

  # "38 of them on Media server.", or its name alone where it is the only one. None yet when the counts were just taken again.
  def overdue_reason(action)
    return if action.on.nil?

    action.hosts == 1 ? "On #{action.on.name}." : "#{number_with_delimiter(action.on.overdue)} of them on #{action.on.name}."
  end

  def fixes_for(findings) = findings == 1 ? "Has the fix for 1 finding" : "Has fixes for #{number_with_delimiter(findings)} findings"
  def up_to(limit) = "Up to #{pluralize(limit, 'host')} at a time."

  # The hosts the update cannot reach: "1 more is silent. 2 more cannot take updates from here."; with none it can, "None can take updates from here."
  def left_out_reason(action)
    more = " more" if action.kind == :update
    silent, off = action.left_silent, action.left_out
    return if (silent + off).zero?
    return (action.hosts == 1 ? "It is silent." : "All are silent.") if more.nil? && silent == action.hosts
    return (action.hosts == 1 ? "It cannot take updates from here." : "None can take updates from here.") if more.nil? && off == action.hosts

    [ ("#{number_with_delimiter(silent)}#{more} #{silent == 1 ? 'is' : 'are'} silent." if silent.positive?), ("#{number_with_delimiter(off)}#{more} cannot take updates from here." if off.positive?) ].compact.join(" ")
  end

  # With no action in the list: what is still open, each part a link to it. What the strip has an action for is not said again. First what the vulnerabilities leave; only without any of it the rest,
  # which has its own section or notice on the page. Empty only when nothing the page knows of is open or unknown.
  def still_open(overview, freshness, awaiting, urgent: nil)
    totals = overview.totals
    open_link = ->(number, noun, words, path) { link_to("#{pluralize(number_with_delimiter(number), noun)} #{words}".strip, path) if number.positive? }
    [
      (open_link.(overview.known_exploited, "host", "with a known exploited flaw", hosts_path(vulns: "known_exploited")) unless urgent),
      open_link.(totals.attention, "finding", totals.attention == 1 ? "that needs attention" : "that need attention", hosts_path(vulns: "attention")),
      open_link.(totals.fix, "finding", "with a fix", hosts_path(vulns: "fix")),
      open_link.(overview.hosts - overview.scored, "host", "not evaluated or triaged", hosts_path(vulns: "no_exposure"))
    ].compact.presence || [
      open_link.(awaiting, "VM", "waiting for approval", onboard_path),
      open_link.(totals.low_risk + totals.ignorable, "finding", "of low risk or ignorable", risk_path),
      (link_to("a re-check against CISA’s list", data_sources_path) if freshness.signal(Signals::KEV)&.retriage),
      open_link.(FleetOverview::CIS_SEVERITIES.sum { |severity| totals.cis_failing(severity) }, "failing CIS check", "", compliance_path),
      open_link.(totals.cis_not_readable, "CIS check", "not readable", compliance_path),
      open_link.(overview.hosts - totals.cis_hosts, "host", "without CIS results", compliance_hosts_path(status: "not_evaluated"))
    ].compact
  end

  # Before them: why no update is named.
  def no_action_lead(overview, actions)
    return actions.unranked? ? "Updates are not ranked yet." : "Nothing else to suggest." if actions.urgent
    return "No host is evaluated yet." if overview.scored.zero?

    overview.totals.fix.positive? ? "Updates are not ranked yet." : "No update to suggest."
  end

  def silent_reason(silent, terminated)
    return "Shown as last known until #{silent == 1 ? 'it reports' : 'they report'} again." if terminated.zero?

    return "#{silent == 1 ? 'It is' : 'All are'} likely terminated." if terminated >= silent

    "#{number_with_delimiter(terminated)} #{terminated == 1 ? 'is' : 'are'} likely terminated."
  end

  # by: what has it, where no title says so ("An update of all packages has the fix for ..."). "Has the fix for CVE-2026-90412 in samba." or "Has fixes for 3 known exploited flaws in curl, samba and sudo."; for a package,
  # "Has the fix for a known exploited flaw, as does sudo."
  def known_exploited_reasons(action, limit, by: nil)
    has = by || "Has"
    if action.source
      others = action.sources - [ action.source ]
      also = ", as #{others.one? ? 'does' : 'do'} #{source_packages(others)}" if others.any?
      return [ "#{has} the fix for a known exploited flaw#{also}.", (up_to(limit) if action.kind == :package && action.updatable?) ].compact
    end

    what = action.cves.one? ? safe_join([ "#{has} the fix for ", cve_reference(action.cves.first) ]) : (action.cves.empty? ? "#{has} the fix for a known exploited flaw" : "#{has} fixes for #{pluralize(action.cves.size, 'known exploited flaw')}")
    [ safe_join([ what, (" in #{source_packages(action.sources)}" if action.sources.any?), "." ].compact) ]
  end

  def source_packages(names)
    more = names.size - SOURCES_NAMED
    return names.to_sentence(two_words_connector: " and ", last_word_connector: " and ") if more <= 0

    "#{names.first(SOURCES_NAMED).join(', ')} and #{pluralize(more, 'other package')}"
  end

  # A CVE id, whole on its line, leading to its page (CVE-SEARCH #554).
  def cve_reference(cve) = link_to(cve, cve_path(cve), class: "nowrap")

  # The button: the update's confirmation for the hosts that can take it, or the list of them.
  def action_link(action)
    hosts = pluralize(number_with_delimiter(action.hosts), "host")
    if action.kind == :update
      return link_to("Update #{hosts}", new_task_confirm_path(type: "apply_package_updates", target: { host_ids: action.host_ids }), class: "btn#{' quiet' unless action.known_exploited}")
    end

    link_to("Show #{hosts}", hosts_path(action.filter), class: "btn quiet")
  end

  # The last action, for the sources that are behind: [title, reason].
  def data_action_words(freshness, now)
    behind = freshness.behind
    if behind.size > 1
      never, old = behind.partition(&:never?)
      states = [ ("#{source_list(old)} out of date" if old.any?), ("#{source_list(never)} never imported" if never.any?) ].compact
      return [ "#{behind.any?(&:on) ? 'Refresh' : 'Import'} #{behind.size} data sources", "#{states.join('; ').upcase_first}." ]
    end

    source = behind.first
    name = source.kind == :epss ? "the exploit scores" : source_name(source).then { |words| source.kind == :advisories ? "the #{words}" : words }
    since = if source.never? then "Never imported."
    elsif source.kind == :epss && source.day then "The newest are from #{day_words(source.day, now)}."
    else "Last updated on #{day_words(source.at.utc.to_date, now)}."
    end
    [ "#{source.on ? 'Refresh' : 'Import'} #{name}", source.on ? since : "#{since} This server does not refresh #{source.kind.in?(%i[advisories epss]) ? 'them' : 'it'} by itself." ]
  end

  def source_list(sources) = sources.map { |source| source_name(source) }.to_sentence(two_words_connector: " and ", last_word_connector: " and ")

  # ---- Since yesterday ----

  def activity_words(entry)
    count = "#{'more than ' if entry.more}#{number_with_delimiter(entry.count)}"
    findings = "#{count} #{'finding'.pluralize(entry.count)}"
    hosts = pluralize(number_with_delimiter(entry.hosts), "host")
    case entry.kind
    when :joined then joined_words(entry, count)
    when :listed
      cves = entry.cves.size > SOURCES_NAMED ? pluralize(entry.cves.size, "CVE") : safe_join(entry.cves.map { |cve| cve_reference(cve) }, ", ")
      safe_join([ "CISA listed ", cves, " as exploited. #{hosts} affected." ])
    when :updated then "Updates on #{hosts} cleared #{findings}."
    when :rebooted then "Reboots on #{hosts} cleared #{findings}."
    when :advisories then "New advisories opened #{findings}#{" on #{hosts}" unless entry.more}."
    when :many_advisories then "#{count.upcase_first} new advisories imported."
    when :fixed then "#{entry.hosts == 1 ? entry.names.first : hosts} fixed #{count} failed #{'check'.pluralize(entry.count)}."
    when :failing then "#{entry.hosts == 1 ? entry.names.first : hosts} now #{entry.hosts == 1 ? 'fails' : 'fail'} #{count} #{'check'.pluralize(entry.count)} #{entry.hosts == 1 ? 'it' : 'they'} passed before."
    end
  end

  def joined_words(entry, count)
    who = entry.count <= FleetActivity::NAMES ? ": #{entry.names.to_sentence}." : "."
    waiting = if entry.waiting.positive? && !entry.more
      entry.waiting == entry.count ? " Waiting for #{entry.count == 1 ? 'its' : 'their'} first report." : " #{number_with_delimiter(entry.waiting)} waiting for a first report."
    end
    "#{count.upcase_first} #{'host'.pluralize(entry.count)} joined#{who}#{waiting}"
  end

  # "09:31 UTC", or "Yesterday" for an entry from before midnight.
  def activity_time(at, today)
    tag.time(at.utc.to_date == today ? clock_time(at) : "Yesterday", datetime: at.utc.iso8601, title: utc(at))
  end

  def clock_time(time) = time.utc.strftime("%H:%M UTC")

  # ---- Open findings ----

  # The buckets as parts of one bar, in the drawing's own thousandths, each at least visible and two apart.
  def overview_bucket_bar(totals)
    counts = { **BUCKET_MARKS.to_h { |bucket, css| [ css, totals.public_send(bucket) ] }, "none" => totals.untriaged }.select { |_, count| count.positive? }
    room = 1000.0 - (2 * (counts.size - 1))
    small, large = counts.partition { |_, count| count * room / totals.open < 2 }.map(&:to_h)
    room -= 2 * small.size
    at = 0.0
    parts = counts.map do |css, count|
      width = small.key?(css) ? 2.0 : count * room / large.values.sum
      tag.rect(class: css, x: at.round(1), y: 0, width: width.round(1), height: 12).tap { at += width + 2 }
    end
    tag.svg(safe_join(parts), class: "stack-bar", viewBox: "0 0 1000 12", preserveAspectRatio: "none", "aria-hidden": "true")
  end

  # One bucket's line over the days there are totals for, to now. A day with none breaks it.
  def bucket_spark(name, bucket, overview, marked)
    first = overview.today - FleetOverview::DAYS
    values = overview.days.to_h { |day| [ day.day, day.public_send(bucket) ] }.merge(overview.today => overview.totals.public_send(bucket))
    low, high = values.values.minmax
    x = ->(day) { ((day - first).to_i * SPARK[:width].fdiv(FleetOverview::DAYS)).round(1) }
    y = ->(value) { high == low ? 15.0 : (SPARK[:bottom] - ((value - low) * (SPARK[:bottom] - SPARK[:top]).fdiv(high - low))).round(1) }
    runs = values.keys.slice_when { |a, b| b != a + 1 }
    parts = marked.map { |day| tag.line(class: "event", x1: x.(day), y1: 1, x2: x.(day), y2: 31) }
    parts += runs.map { |days| tag.polyline(points: (days.one? ? days * 2 : days).map { |day| "#{x.(day)},#{y.(values[day])}" }.join(" ")) }
    parts << tag.circle(cx: x.(overview.today), cy: y.(values[overview.today]), r: 2.5)
    tag.svg(safe_join(parts), class: "spark", viewBox: "0 0 #{SPARK[:width]} #{SPARK[:height]}", role: "img",
            "aria-label": "#{name}, #{spark_period(overview)}: from #{number_with_delimiter(values[values.keys.first])} to #{number_with_delimiter(values[overview.today])}")
  end

  def spark_period(overview)
    start = overview.days.first&.day
    start && start > overview.today - FleetOverview::DAYS ? "since #{day_words(start, overview.now)}" : "last #{FleetOverview::DAYS} days"
  end

  # "down 1,459", "up 15" or "same", against the first day there is a total for.
  def bucket_change(bucket, overview)
    return unless (first = overview.days.first)

    change = overview.totals.public_send(bucket) - first.public_send(bucket)
    change.zero? ? "same" : "#{change.positive? ? 'up' : 'down'} #{number_with_delimiter(change.abs)}"
  end

  # The days to mark on the lines: those on which new data or a re-check changed the counts, or the largest of them when many.
  def marked_days(days)
    marked = days.select { |day| day.marks.any? }
    return marked if marked.size <= MARKED_DAYS

    before = days.each_cons(2).to_h { |previous, day| [ day.day, FleetCompliance::BUCKETS.keys.sum { |bucket| (day.public_send(bucket) - previous.public_send(bucket)).abs } ] }
    marked.max_by(LARGEST) { |day| [ before.fetch(day.day, 0), day.day ] }.sort_by(&:day)
  end

  MARK_CAUSES = { "advisories" => "Advisory imports", "kev" => "Changes to CISA’s list", "daily" => "Daily re-checks", "all" => "Full re-checks" }.freeze

  # "Advisory imports on 10, 13 and 18 December changed these counts", or with many days how many and which changed most.
  def marked_days_words(overview, marked)
    all = overview.days.count { |day| day.marks.any? }
    return "New data or a re-check changed these counts on #{all} of #{pluralize(overview.days.size, 'day')}, most on #{dates_words(marked.map(&:day), overview.now)}" if all > marked.size

    causes = MARK_CAUSES.filter_map do |mark, words|
      dates = marked.select { |day| day.marks.include?(mark) }.map(&:day)
      "#{words} on #{dates_words(dates, overview.now)}" if dates.any?
    end
    causes = [ causes.first, *causes.drop(1).map { |words| words.sub(/\A[CDF]/, &:downcase) } ]
    "#{causes.to_sentence(two_words_connector: ' and ', last_word_connector: ' and ')} changed these counts"
  end

  # "10, 13 and 18 December", "28 November and 3 December".
  def dates_words(dates, now)
    months = dates.chunk_while { |a, b| a.month == b.month }.map do |same|
      "#{same.map { |date| date.day.to_s }.to_sentence(two_words_connector: ' and ', last_word_connector: ' and ')} #{day_words(same.last, now).split(' ', 2).last}"
    end
    months.to_sentence(two_words_connector: " and ", last_word_connector: " and ")
  end

  # "18 December", with the year when it is not this one.
  def day_words(date, now = Time.current) = date.strftime(date.year == now.utc.year ? "%-d %B" : "%-d %B %Y")

  # ---- CIS checks and data ----

  # Rounded as everywhere, but never up to a whole 100% while a check does not pass.
  def checks_percent(rate) = rate < 1 && pass_percent(rate) == "100%" ? "99.9%" : pass_percent(rate)

  # The Data section's rows: [name, value, whether it is current]. The advisories share a row while all are current.
  def data_rows(freshness, now)
    advisories = freshness.of(:advisories)
    rows = if advisories.any? && advisories.all?(&:current?)
      names = advisories.map { |source| Ecosystems.family(source.key) }.uniq
      [ [ "#{names.to_sentence(two_words_connector: ' and ', last_word_connector: ' and ')} advisories", source_when(advisories.min_by(&:at), now), true ] ]
    else
      advisories.map { |source| [ source_name(source), source_when(source, now), source.current? ] }
    end
    rows += freshness.of(:triage).reject(&:current?).map { |source| [ source_name(source), source_when(source, now), false ] }
    rows + (freshness.of(:kev) + freshness.of(:epss)).map { |source| [ source.kind == :kev ? "Known exploited (CISA KEV)" : "Exploit scores (FIRST EPSS)", source_when(source, now), source.current? ] }
  end

  def source_when(source, now)
    return source.on ? "Never imported" : "Turned off" if source.never?

    days = source.age_in_days(now) if source.day
    words = days ? { 0 => "Today", 1 => "Yesterday" }.fetch(days) { days.negative? ? "Today" : "#{days} days ago" } : seen_ago(source.at)
    source.on ? words : "#{words}, refresh off"
  end
end
