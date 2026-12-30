# The words of deadlines (SLA-POLICY #551, ADR 0051; approved mockups docs/mockups/enterprise/*deadlines*.html). A deadline that is not
# known says so with its reason, and is never shown as on time.
module DeadlinesHelper
  # A term of the policy, as a finding shows it.
  def deadline_term(term) = term == "known_exploited" ? tag.span("Known exploited", class: "tier t4") : severity_tag(term)
  def deadline_term_name(term) = term.humanize

  # A filter in use, as the host list's chip, a host's tab and an export say it: "Overdue", "Deadline not known".
  def deadline_filter_words(value)
    { "overdue" => "Overdue", "unknown" => "Deadline not known", FleetList::NO_DATA => "Deadline not known, no recent data" }.fetch(value)
  end

  # Since when a policy is in force: "a moment ago", "today", "on 1 December".
  def deadline_set_when(time, now)
    return "a moment ago" if time > now - 5.minutes
    return "today" if time.utc.to_date == now.utc.to_date

    "on #{deadline_day(time, now)}"
  end

  # "31 December", with its year when that is another.
  def deadline_day(time, now) = time.utc.strftime(time.utc.year == now.utc.year ? "%-d %B" : "%-d %B %Y")

  # From today to the day: "Today", "Tomorrow", "In 4 days", "In 11 weeks".
  def deadline_in(time, now)
    days = (time.utc.to_date - now.utc.to_date).to_i
    return %w[Today Tomorrow][days] if days < 2

    "In #{deadline_length(days)}"
  end

  # Days, and weeks from a month on; the day stands beside it.
  def deadline_length(days) = days > 30 ? pluralize((days / 7.0).round, "week") : pluralize(days, "day")

  # "3 days, since 24 December".
  def deadline_late(time, now)
    days = (now.utc.to_date - time.utc.to_date).to_i
    days.zero? ? "Since today" : "#{deadline_length(days)}, since #{deadline_day(time, now)}"
  end

  # A row's deadline: when, or why there is none or it is not known. row: HostFindingDeadlines::Row, or nil for one that left the list
  # as the page was read. page: what has the page's now and the host's reported_at. pro: whether its only fix is in Ubuntu Pro.
  def deadline_cell(row, page, pro: false, reported_at: page.reported_at)
    now = page.now
    case row&.state
    when "overdue" then safe_join([ tag.span("Overdue", class: "tag crit"), tag.span(deadline_late(row.due_at, now), class: "state-note") ])
    when "due" then safe_join([ deadline_in(row.due_at, now), tag.span(deadline_day(row.due_at, now), class: "state-note") ])
    when "none" then tag.span(row.reason == "no_fix" ? (pro ? "None, fix only in Ubuntu Pro" : "None, no fix yet") : "None", class: "muted")
    else safe_join([ tag.span("Not known", class: "not-eval"), tag.span(deadline_unknown_words(row, reported_at, now), class: "state-note") ])
    end
  end

  def deadline_unknown_words(row, reported_at, now)
    case row&.reason
    when "start_not_known" then "By #{deadline_day(row.due_at, now)} at the latest"
    when "package_report_old" then reported_at ? "No report for #{pluralize(((now - reported_at) / 1.day).floor, 'day')}" : "No report yet"
    when "host_not_evaluated" then "Not evaluated"
    when "advisory_data_stale" then "Old advisories"
    when "known_exploited_data_stale" then "CISA’s list is out of date"
    else "Not worked out yet"
    end
  end

  # The host list's: "38 overdue".
  def overdue_tag(count)
    tag.span(tag.span("#{number_with_delimiter(count)} overdue", class: "tag crit"), class: "sub") if count
  end

  def deadline_overdue_figure(totals)
    totals.overdue.positive? ? link_to(number_with_delimiter(totals.overdue), hosts_path(deadline: "overdue")) : "0"
  end

  # Settings' figure: why deadlines are not known, a line each.
  def deadline_reasons(deadlines)
    lines = deadlines.reasons.map do |reason, count|
      number = number_with_delimiter(count)
      case reason
      when :start then "#{number} had their fix before we recorded when#{'. They become overdue once the last possible day has passed.' if deadlines.first_days?}"
      when :data then safe_join([ "#{number} on ", link_to("hosts without recent data", hosts_path(deadline: FleetList::NO_DATA)) ])
      when :advisories then "#{number} on hosts with old advisories"
      when :listed then "#{number} until CISA’s list is up to date"
      when :waiting then "#{number} not worked out yet"
      end
    end
    [ *lines, deadline_hosts_to_come(deadlines) ].compact
  end

  # The overview's, in one line: "43 had their fix before we recorded when, 24 have no recent data".
  def deadline_reasons_line(deadlines)
    words = { start: [ "had their fix before we recorded when" ], data: [ "has no recent data", "have no recent data" ], advisories: [ "has old advisories", "have old advisories" ],
              listed: [ "waits for CISA’s list", "wait for CISA’s list" ], waiting: [ "not worked out yet" ] }
    [ *deadlines.reasons.map { |reason, count| "#{number_with_delimiter(count)} #{count == 1 ? words.fetch(reason).first : words.fetch(reason).last}" }, deadline_hosts_to_come(deadlines) ].compact.join(", ").presence
  end

  def deadline_hosts_to_come(deadlines)
    "#{pluralize(number_with_delimiter(deadlines.hosts_to_come), 'new host')} not worked out yet" if deadlines.hosts_to_come.positive?
  end
end
