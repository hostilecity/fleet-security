# Display helpers for exceptions to CIS-aligned checks (CIS-EXCEPTIONS #550). A failure an exception covers is a failure
# everywhere, marked "excepted" beside, and the pass rate with exceptions never stands without the one without (ADR 0044).
module CisExceptionsHelper
  def long_date(date) = date.strftime("%-d %B %Y")

  # "20 December", with the year when it is not this one.
  def day_words(date) = date.strftime(date.year == Date.current.year ? "%-d %B" : "%-d %B %Y")

  # Where it applies: the hosts of a tag, or one host's checks.
  def exception_target(exception)
    return tag.span(link_to(exception.tag, hosts_path(tag: exception.tag), class: "tag"), class: "tags") if exception.tag

    exception.host.retired? ? exception.host.name : link_to(exception.host.name, config_host_path(exception.host, anchor: "check_#{exception.cis_rule.key}"))
  end

  def exception_hosts(exception, hosts)
    count = hosts[exception.id]
    count.nil? ? tag.span("Counting", class: "muted") : number_with_delimiter(count)
  end

  # The releases a check is for, by name. Two distributions can each have a check with the same title.
  def check_releases(rule)
    rule.current_version.applies_to.flat_map do |platform|
      id, versions = platform.values_at("distribution", "versions")
      next "#{id.capitalize}, every release" unless versions

      versions.map { |version| (profile = Ecosystems::TABLE[[ id, version ]]) ? Ecosystems.distribution_name(profile) : "#{id.capitalize} #{version}" }
    end.join(", ")
  end

  # Where the keyboard goes when a form was refused: the first field with a problem, or the notice when none has one.
  def problem_focus(errors)
    return if errors.empty?

    errors[:second_factor_code] && second_factor_result.status.in?(%i[not_enrolled locked passed]) ? :notice : %i[rule target reason expires_on second_factor_code].find { |field| errors[field] } || :notice
  end

  # "Severity rose to medium on 20 December, so 9 hosts count as failing again". failing: nil when it is not counted here.
  def suspended_words(exception, failing)
    head = "Severity rose to #{exception.suspended_severity} on #{day_words(exception.suspended_at.to_date)}"
    return "#{head}, so its hosts count as failing again" if failing.nil?

    failing.positive? ? "#{head}, so #{pluralize(number_with_delimiter(failing), 'host')} #{failing == 1 ? 'counts' : 'count'} as failing again" : head
  end

  def ending_words(exception, today = Date.current)
    days = (exception.expires_on - today).to_i
    { 0 => "Ends today", 1 => "Ends tomorrow" }.fetch(days) { "Ends in #{days} days" }
  end

  def exception_author(operator) = operator&.display_name || "Command line"

  # What opens the exception's page, by what it needs.
  def exception_action(exception)
    label = if exception.suspended? then "Review" elsif exception.due? then "Extend" else "Change" end
    link_to label, cis_exception_path(exception), "aria-label": "#{label}: #{exception.cis_rule.current_version.title}, #{check_releases(exception.cis_rule)}, #{exception.target_words}"
  end

  # The marks of a failing check on a host's page: "Excepted until 30 June 2027" and the reason, for each exception that covers it.
  def excepted_notes(exceptions)
    safe_join(exceptions.map do |exception|
      tag.p(safe_join([ link_to("Excepted", cis_exception_path(exception), class: "tag warn"), " until #{long_date(exception.expires_on)}#{" for hosts tagged #{exception.tag}" if exception.tag}: ", exception.reason ]), class: "state-note excepted")
    end)
  end

  # The checks to choose from: [label, id], under their distributions when there is more than one, since both have a check of
  # the same name.
  def check_options(rules, selected)
    groups = rules.group_by { |rule| check_releases(rule) }.transform_values { |list| list.map { |rule| [ rule.current_version.title, rule.id ] } }
    groups.size > 1 ? grouped_options_for_select(groups.sort.to_h, selected) : options_for_select(groups.values.first || [], selected)
  end

  # Passing, excepted, not readable and to fix, as one bar; the line under it says the same in words.
  BAR = 1_000
  def compliance_bar(totals)
    counts = { "ok" => totals.cis_passed, "exc" => totals.cis_excepted, "nread" => totals.cis_not_readable, "bad" => totals.cis_failed - totals.cis_excepted }.select { |_, count| count.positive? }
    gap = 2.0
    room = BAR - gap * (counts.size - 1)
    x = 0.0
    bars = counts.map do |name, count|
      width = [ room * count / totals.cis_counted, gap ].max
      tag.rect(class: name, x: x.round(1), y: 0, width: width.round(1), height: 12).tap { x += width + gap }
    end
    tag.svg(safe_join(bars), class: "stack-bar pass", viewBox: "0 0 #{[ x - gap, BAR ].max.round(1)} 12", preserveAspectRatio: "none", role: "img", "aria-label": compliance_bar_words(totals))
  end

  def compliance_bar_words(totals)
    parts = [ [ totals.cis_passed, "pass" ], [ totals.cis_excepted, "excepted" ], [ totals.cis_not_readable, "not readable" ], [ totals.cis_failed - totals.cis_excepted, "to fix" ] ]
    parts.map { |count, words| "#{number_with_delimiter(count)} #{words}" }.join(", ")
  end

  # The line under the pass rate: the rate with exceptions, and which hosts it stands on.
  def pass_rate_notes(totals)
    [
      ("#{pass_percent(totals.pass_rate_with_exceptions)} with exceptions: #{pluralize(number_with_delimiter(totals.cis_excepted), 'failed check')} #{totals.cis_excepted == 1 ? 'is' : 'are'} excepted." if totals.cis_excepted.positive?),
      [ ("#{number_with_delimiter(totals.silent)} of the hosts #{totals.silent == 1 ? 'is silent and counts' : 'are silent and count'} as last known" if totals.silent.positive?),
        ("#{number_with_delimiter(totals.cis_not_evaluated)} #{totals.cis_not_evaluated == 1 ? 'is' : 'are'} not evaluated and not counted" if totals.cis_not_evaluated.positive?) ].compact.join("; ").presence&.then { |words| "#{words.upcase_first}." }
    ].compact.join(" ")
  end
end
