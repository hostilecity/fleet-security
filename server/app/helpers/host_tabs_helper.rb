# The host's tab bar (P2-D02 to P2-D04; UX-HOST #543, approved mockup enterprise/host.html): real links, so the current tab is
# aria-current, never a script-driven tab widget. The readout above it is HostReadoutHelper.
module HostTabsHelper
  TABS = { overview: "Overview", vulnerabilities: "Vulnerabilities", config: "Configuration", packages: "Packages", tasks: "Tasks" }.freeze

  def host_tab_path(host, tab, **params)
    case tab
    when :overview then host_path(host, **params)
    when :config then config_host_path(host, **params)
    when :packages then packages_host_path(host, **params)
    when :vulnerabilities then vulnerabilities_host_path(host, **params)
    when :tasks then tasks_host_path(host, **params)
    end
  end

  def host_tabs(host, summary, current:)
    tag.nav(class: "tabs", "aria-label": "Host sections") do
      safe_join(TABS.map do |tab, label|
        count = tab_count(summary, tab)
        link_to(safe_join([ label, (tag.span(count, class: "count") if count) ].compact, " "), host_tab_path(host, tab), "aria-current": (tab == current ? "page" : nil))
      end)
    end
  end

  # The count beside a tab's name: checks failing (none while the host is not evaluated: the readout says so), packages installed ("Unsupported" when unknown), findings to act on (Fix available
  # plus Needs attention; "Not evaluated" when the host is not, unless findings from an earlier evaluation are still
  # open), and tasks running or waiting.
  def tab_count(summary, tab)
    case tab
    when :config then "#{number_with_delimiter(summary.cis.failed)} failing" if summary.cis.failed.positive?
    when :packages
      set = summary.package_set
      return nil unless set
      return "Unsupported" if set.unsupported?
      return "Unreadable" unless set.known?

      number_with_delimiter(set.package_count)
    when :vulnerabilities
      # "N to act on": Fix available plus Needs attention (epic decision 17, VT-HOST-TAB); "N open" while any open
      # finding is not triaged yet, so no zero stands for findings with no bucket (#277 item 15).
      return "Not evaluated" unless summary.vulnerabilities_evaluated? || summary.open_findings.positive?

      act = summary.to_act_on
      act ? "#{number_with_delimiter(act)} to act on" : "#{number_with_delimiter(summary.open_findings)} open"
    when :tasks
      running = summary.open_tasks["running"].to_i
      waiting = summary.open_tasks.values_at("queued", "claimed").sum(&:to_i)
      if running.positive? then "#{running} running"
      elsif waiting.positive? then "#{waiting} waiting"
      end
    end
  end

  # "80.6%", from a pass rate between 0 and 1.
  def pass_percent(rate) = "#{number_with_precision(rate * 100, precision: 1, strip_insignificant_zeros: true)}%"

  # "1 high, 2 medium, 1 unknown".
  def severity_counts(pairs) = pairs.map { |severity, count| "#{count} #{severity}" }.join(", ")
end
