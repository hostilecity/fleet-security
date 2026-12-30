# The words and cells of the fleet list (UX-FLEET #542, FR-1.5, FR-6.2; approved mockups docs/mockups/enterprise/fleet.html and
# fleet-silent.html), with the honesty rules of ExposureHelper: a host that is not evaluated, or whose figures are old, says so in
# words, never a plain 0. A line that qualifies a figure (class keep) stays at every row height; the others leave the compact one.
module FleetListHelper
  # The chips above the list: { parameter => its words }.
  def fleet_chips(fleet)
    fleet.filters.to_h { |name, value| [ name, fleet_chip_words(fleet, name, value) ] }
  end

  def fleet_chip_words(fleet, name, value)
    case name
    when :q then "Search: #{value}"
    when :exposure then value == "act_first" ? FleetList::EXPOSURE_FILTERS.dig(value, 0) : "Exposure: #{FleetList::EXPOSURE_FILTERS.dig(value, 0)}"
    when :status then "Agent: #{FleetList::STATUSES.fetch(value)}"
    when :terminated then "Agent: Likely terminated"
    when :findings then "Findings: #{FleetList::FINDINGS_FILTERS.dig(value, 0)}"
    when :deadline then deadline_filter_words(value)
    when :work then FleetList::WORK_FILTERS.dig(value, 0)
    when :distribution then "Distribution: #{FleetDistributions.name(value)}"
    when :baseline then "Baseline: #{FleetList::BASELINE_FILTERS.fetch(value)}"
    when :tag then "Tag: #{value}"
    when :restarts then "Agent restarted #{FleetList.restart_filter_label.downcase_first}"
    when :recovery then "Recovery mode not set up"
    when :fix then fleet.exploited_fix? ? "Update for a known exploited flaw" : "Fix waiting in #{value}"
    when :silent then FleetList::SILENT_FILTERS.fetch(value)
    end
  end

  # What an empty list means when one of these is its only filter: the outcome the operator wants, said as such (#232, #251, #343, #388).
  def fleet_empty_words(fleet, terminated_after)
    if fleet.only_filter?(:recovery) then [ "all_recovery_set_up", "Every active host that has sent a heartbeat has recovery mode set up." ]
    elsif fleet.only_filter?(:baseline) then [ "no_deviations", "No host deviates from its baseline or has a baseline not known." ]
    elsif fleet.only_filter?(:restarts) then [ "no_restart_loops", "No agent restarted #{FleetList.restart_filter_label.downcase_first}." ]
    elsif fleet.only_filter?(:terminated) then [ "no_likely_terminated", "No host has been offline for over #{pluralize(terminated_after.in_days.to_i, 'day')}." ]
    elsif fleet.only_filter?(:silent) then [ "no_silent", fleet.grouped? ? "Every active host is evaluated and was heard from in the last day." : "Every active host was heard from in the last day." ]
    end
  end

  # ---- The Filter form ----

  # The parameters with no field of their own, or a second one its field cannot show: sent along, so applying a filter drops none.
  def fleet_carried(fleet)
    carried = fleet.filters.slice(:q, :fix, :silent)
    carried[:recovery] = fleet.recovery if fleet.restarts && fleet.recovery
    carried
  end

  def fleet_findings_options(selected)
    grouped_options_for_select({ "By triage group" => FleetList::BUCKET_FILTERS, "By severity" => FleetList::SEVERITY_FILTERS }
                                 .transform_values { |values| values.map { |key, (label, _)| [ label, key ] } }, selected)
  end

  def fleet_agent_options(fleet, terminated_after)
    options = FleetList::STATUSES.invert.to_a
    options.insert(3, [ "Likely terminated", FleetList::STATUS_TERMINATED ]) if terminated_after
    options_for_select(options, fleet.terminated ? FleetList::STATUS_TERMINATED : fleet.status)
  end

  FLEET_SORTS = {
    "exposure" => "Highest exposure", "work" => "Most work", "vulns-desc" => "Most open findings", "cis" => "Lowest CIS pass rate", "name" => "Name", "hostname" => "Hostname",
    "status" => "Agent state", "last_seen" => "Silent longest", "distribution" => "Distribution", "tags" => "Tags", "agent" => "Agent version"
  }.freeze
  def fleet_sort_key(fleet) = "#{fleet.sort}#{'-desc' if fleet.direction == 'desc' && !FleetList::RANKED.key?(fleet.sort)}"

  # Every sort there is. One the list has now and these do not (a column turned round) is there too, so applying a filter keeps it.
  def fleet_sort_options(fleet)
    current = fleet_sort_key(fleet)
    options = FLEET_SORTS.key?(current) ? FLEET_SORTS : { **FLEET_SORTS, current => fleet_sort_words(fleet) }
    options_for_select(options.invert, current)
  end

  def fleet_sort_words(fleet) = "#{(FLEET_SORTS[fleet.sort] || FLEET_SORTS.fetch("#{fleet.sort}-desc")).then { |words| { 'cis' => 'CIS pass rate', 'last_seen' => 'Last seen', 'vulns' => 'Open findings' }.fetch(fleet.sort, words) }}, #{fleet.direction == 'desc' ? 'descending' : 'ascending'}"

  # The list's sort in words, for where no heading shows it (review of #637, N7): its column is not among those shown, or a width
  # drops it (in-heading and for-<column>, application.css). The default sort needs none.
  def fleet_sort_line(fleet, shown)
    return if fleet.sort == FleetList::DEFAULT_SORT

    column = fleet.sort == "name" ? "name" : shown.key(shown.values.find { |_, sort| sort == fleet.sort })
    tag.p("Sorted by: #{FLEET_SORTS.fetch(fleet_sort_key(fleet)) { fleet_sort_words(fleet) }}", class: [ "applied sorted", ("in-heading for-#{column}" if column) ], id: "sorted")
  end

  # ---- Cells ----

  # A line under a cell's first, beside it in compact rows. keep: it qualifies the figure. moved: the column it stands in for where a
  # width drops that column.
  def fleet_line(text, keep: false, moved: nil) = (tag.span(text, class: [ "sub", ("keep" if keep), ("moved for-#{moved}" if moved) ]) if text.present?)

  # A cell's parts, apart in the text too: compact rows put them on one line, and a screen reader reads them as one.
  def fleet_cell_parts(*parts) = safe_join(parts.flatten.compact, " ")

  # "35 seconds", "4 minutes", "27 hours", "23 days".
  def short_age(time, now: Time.current)
    seconds = [ (now - time).floor, 0 ].max
    count, unit = if seconds < 1.minute then [ seconds, "second" ]
    elsif seconds < 1.hour then [ seconds / 60, "minute" ]
    elsif seconds < 2.days then [ seconds / 3600, "hour" ]
    else [ seconds / 86_400, "day" ]
    end
    pluralize(number_with_delimiter(count), unit)
  end

  # The time of the package report a silent host's figures are from, or one that is overdue; else nil.
  def fleet_figures_from(host, row, fleet, scores)
    received = row.packages_received_at
    received if received && (fleet.silent?(host) || fleet.now - received > ReportSchedule::OVERDUE_INTERVALS * scores[:package_interval])
  end

  def fleet_list_exposure(host, row, fleet, scores)
    return tag.span("Not tracked", class: "muted") unless row
    return fleet_cell_parts(tag.span("Not evaluated", class: "not-eval"), *fleet_not_evaluated_lines(host, row).map { |line| fleet_line(line, keep: true) }) unless row.vulns_evaluated?

    figures = row.scores
    return tag.span("Not triaged yet", class: "not-eval") unless figures.scored?
    return fleet_not_known(row) if figures.exposure_points.zero? && scores_stale?(figures, scores[:badges])

    fleet_cell_parts(tier_label(figures.exposure_tier), fleet_exposure_line(host, row, fleet, scores), *row_qualifiers(row, scores[:sources]).map { |line| fleet_line(line.upcase_first, keep: true) })
  end

  # "402 points, 9 need attention", or, of old figures, "8 needed attention 23 days ago".
  def fleet_exposure_line(host, row, fleet, scores)
    figures = row.scores
    count = figures.vuln_attention
    if (from = fleet_figures_from(host, row, fleet, scores))
      age = "#{short_age(from, now: fleet.now)} ago"
      return fleet_line(count.positive? ? "#{number_with_delimiter(count)} needed attention #{age}" : "As of #{age}", keep: true)
    end

    points = pluralize(number_with_delimiter(figures.exposure_points), "point")
    return fleet_line(points) if count.zero?

    fleet_line(safe_join([ tag.span("#{points}, ", class: "extra"), "#{number_with_delimiter(count)} #{count == 1 ? 'needs' : 'need'} attention" ]), keep: true)
  end

  def fleet_not_evaluated_lines(host, row)
    return [ vuln_reason_line(row) ] if row.vuln_reason == HostEvidence::REASON # the distribution is the previous machine's
    return [ "Waiting for its first report" ] if host.last_seen_at.nil?
    return [ vuln_reason_line(row) ] unless off_profile?(host)

    kept = "#{pluralize(number_with_delimiter(row.vulns_open), 'finding')} kept from #{row.kept_from_at ? kept_date(row.kept_from_at) : 'its last evaluation'}, not re-checked" if row.vulns_open.positive?
    [ "#{host_release(host)} is not in the fleet profile", kept ].compact
  end

  def fleet_not_known(row)
    fleet_cell_parts(tag.span("Not known", class: "muted"), fleet_line("Last package report #{seen_ago(row.packages_received_at)}", keep: true))
  end

  def fleet_list_work(row, scores)
    return tag.span("Not tracked", class: "muted") unless row
    return tag.span("Not known", class: "muted") unless row.vulns_evaluated?

    figures = row.scores
    return tag.span("Not counted yet", class: "muted") unless figures.scored?
    return fleet_not_known(row) if figures.work_items.zero? && scores_stale?(figures, scores[:badges])

    reboot = reboot_unknown_words(figures, row.reboot_unknown)
    qualifiers = [ reboot, *VulnerabilityExposure.qualifiers(signals: [], tracker: row_tracker(row, scores[:sources])).map(&:upcase_first) ].compact
    first = if figures.work_items.positive? then tag.b(pluralize(number_with_delimiter(figures.work_items), "item"))
    else tag.span(reboot ? "Not known" : "Nothing to install", class: "muted")
    end
    fleet_cell_parts(first, fleet_line(fleet_work_line(figures)), *qualifiers.map { |line| fleet_line(line, keep: true) })
  end

  # "4 updates and reboot", "3 updates, new kernel and reboot".
  def fleet_work_line(figures)
    updates = pluralize(number_with_delimiter(figures.work_upgrades), "update") if figures.work_upgrades.positive?
    [ updates, ("new kernel" if figures.work_kernel_install), ("reboot" if figures.work_reboot) ].compact.to_sentence(two_words_connector: " and ", last_word_connector: " and ")
  end

  # "88.7%" with "8 failing, 1 excepted, 1 not readable". An excepted check still fails (ADR 0044).
  def fleet_list_checks(host, row, fleet, rules_defined)
    return tag.span("Not tracked", class: "muted") unless row
    return fleet_cell_parts(tag.span("Not known", class: "muted"), fleet_line(cis_reason_line(row, rules_defined))) unless row.cis_evaluated?

    excepted = FleetCompliance::EXCEPTED.sum { |column| row.host.public_send(column) }
    unread = row.host.cis_not_readable
    past = fleet_checks_past(host, row, fleet)
    detail = [ "#{row.cis_failed.zero? ? 'None' : number_with_delimiter(row.cis_failed)} failing#{past}", ("#{excepted} excepted" if excepted.positive?), ("#{unread} not readable" if unread.positive?) ].compact.join(", ")
    fleet_cell_parts(tag.span(pass_percent(row.pass_rate), class: "rate"), fleet_line(detail), (fleet_line(ComplianceHelper::CONFIG_REPORT_PENDING, keep: true) if row.config_report_pending?))
  end

  # Of results that are not the host's now: a newer report waits, or nothing was heard from it for over a day (review of #671, S1).
  def fleet_checks_past(host, row, fleet) = (" when last evaluated" if row.config_report_pending? || fleet.silent?(host))

  def fleet_list_distribution(host)
    return fleet_cell_parts(tag.span(host_release(host), class: "dist off"), fleet_line("Not in the fleet profile", keep: true)) if off_profile?(host)

    fleet_cell_parts(distribution_label(host), baseline_line(host))
  end

  # The lamp, how long ago it was heard from, and whether it is likely gone (#343): a guess from silence, which the list for those hosts
  # and the host's page say in full.
  def fleet_list_agent(host, fleet, cutoff:)
    seen = host.last_seen_at
    flagged = LikelyTerminated.host?(host, cutoff:)
    age = safe_join([ short_age(seen, now: fleet.now), tag.span(" ago", class: "visually-hidden"), (safe_join([ ", ", tag.b("likely terminated", class: "nowrap") ]) if flagged) ].compact) if seen && host.enrollment_state == "active"
    fleet_cell_parts(status_lamp(host), fleet_line(age, keep: flagged || fleet.silent?(host)), recovery_badge(host))
  end

  # What the columns not shown would say to qualify the others: a caveat never goes with its column (review of #637, S2 and S6). Under the
  # host's name, in the columns' order. A column that some widths drop has its line here at every width, and the stylesheet shows it
  # exactly where it drops the column (moved, for-<column>).
  def fleet_caveats(host, row, fleet, scores, shown:, cutoff:)
    caveats = { "exposure" => -> { fleet_exposure_caveats(host, row, fleet, scores) }, "work" => -> { [ fleet_reboot_caveat(row) ] },
                "cis" => -> { [ (fleet_checks_line(host, row, fleet) if shown.include?("cis")), (ComplianceHelper::CONFIG_REPORT_PENDING if row&.config_report_pending?) ] },
                "distribution" => -> { [ off_profile?(host) ? "Not in the fleet profile" : baseline_line(host) ] }, "agent" => -> { fleet_agent_caveats(host, fleet, cutoff) } }
    safe_join(caveats.flat_map do |column, lines|
      next [] if shown.include?(column) && FleetLayout::DROPPED.exclude?(column)

      lines.call.compact.map { |line| fleet_line(line, keep: true, moved: (column if shown.include?(column))) }
    end, " ")
  end

  # For a page with no room for the CIS checks (review of #637, Q1): whether the host fails any, or has no result. An operator who hid
  # the column chose not to see it.
  def fleet_checks_line(host, row, fleet)
    return unless row
    return "CIS checks not known" unless row.cis_evaluated?

    "#{number_with_delimiter(row.cis_failed)} CIS #{'check'.pluralize(row.cis_failed)} failing#{fleet_checks_past(host, row, fleet)}" if row.cis_failed.positive?
  end

  def fleet_reboot_caveat(row) = (reboot_unknown_words(row.scores, row.reboot_unknown) if row&.vulns_evaluated? && row.scores.scored?)

  # The tier itself is not one: the operator chose not to see it.
  def fleet_exposure_caveats(host, row, fleet, scores)
    return [] unless row
    return fleet_not_evaluated_lines(host, row).each_with_index.map { |line, i| i.zero? ? "Not evaluated: #{line.sub(/\A(?:Re-enrolled|Waiting|No|Its|Not)\b/, &:downcase_first)}" : line } unless row.vulns_evaluated?

    figures = row.scores
    return [ "Not triaged yet" ] unless figures.scored?

    from = fleet_figures_from(host, row, fleet, scores)
    count = figures.vuln_attention
    attention = "#{pluralize(number_with_delimiter(count), 'finding')} #{from ? 'needed' : (count == 1 ? 'needs' : 'need')} attention" if count.positive?
    age = "#{short_age(from, now: fleet.now)} ago" if from
    [ (attention || age) && [ attention || "As of", age ].compact.join(" "), *row_qualifiers(row, scores[:sources]).map(&:upcase_first) ].compact
  end

  def fleet_agent_caveats(host, fleet, cutoff)
    silent = "Silent for #{short_age(host.last_seen_at, now: fleet.now)}#{', likely terminated' if LikelyTerminated.host?(host, cutoff:)}" if fleet.silent?(host)
    [ silent, ("Agent recovering" if host.recovering?) ]
  end

  # Whether the update task can run on the host now, as the server and the agent would judge it: its agent takes the task, is not in
  # recovery mode, runs a release of the fleet profile, and was heard from in the last day.
  def takes_updates_now?(host, fleet)
    host.task_exclusion_reason(TaskCatalog.current.entry(FleetNextActions::UPDATE)).nil? && !host.recovering? && !off_profile?(host) && !fleet.silent?(host)
  end

  # The headings of the view of silent hosts and hosts not evaluated: [words, what it means]. The counts are the fleet's, so a list
  # narrowed further has none.
  def fleet_group_words(silent, fleet, counts)
    number = silent ? counts.silent : counts.unheard - counts.silent
    words = if silent then "silent for over a day"
    else counts.unscored > counts.not_evaluated ? "not evaluated or triaged" : "not evaluated"
    end
    [ fleet.built_in_view == :unheard ? "#{number_with_delimiter(number)} #{words}" : words.upcase_first, silent ? "Shown as last known" : "Their exposure is not known, not zero" ]
  end

  # ---- Under the list ----

  # "1 to 25 of 148", and on a page in the middle, whose place a keyset page does not know, "25 of 148 shown".
  def fleet_place_words(fleet, total)
    size = fleet.hosts.size
    count = number_with_delimiter(total)
    return pluralize(count, "host") if fleet.page.previous.nil? && fleet.page.next.nil?

    first = if fleet.page.previous.nil? then 1
    elsif fleet.page.next.nil? && total >= size then total - size + 1
    end
    first ? "#{number_with_delimiter(first)} to #{number_with_delimiter(first + size - 1)} of #{count}" : "#{size} of #{count} shown"
  end

  # Which hosts the sort puts last because it has no figure for them; how many, on the whole fleet's list.
  def fleet_last_words(fleet, counts)
    return if fleet.filtered? && fleet.page.previous.nil? && fleet.page.next.nil? # all in view
    return if fleet.grouped? || !fleet.sort.in?(%w[exposure work vulns cis])
    return "Hosts without CIS results come last." if fleet.sort == "cis"
    return "Hosts not evaluated come last." if fleet.filtered?

    words = counts.unscored > counts.not_evaluated ? "not evaluated or triaged" : "not evaluated"
    "The #{pluralize(number_with_delimiter(counts.unscored), 'host')} #{words} #{counts.unscored == 1 ? 'comes' : 'come'} last." if counts.unscored.positive?
  end

  # The advisory data that is out of date or was never imported: [[distribution, "last updated 3 days ago"]].
  def fleet_stale_data(statuses)
    statuses.select(&:stale).map { |status| [ Ecosystems.distribution_name(status.ecosystem), status.never? ? "never imported" : "last updated #{seen_ago(status.updated_at)}" ] }
  end
end
