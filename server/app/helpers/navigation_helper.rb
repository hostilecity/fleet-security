# The side navigation (UX-SHELL, FR-6.1): grouped as an operator works, with one entry for each area that exists.
# An entry lists the controllers whose pages it covers ("controller#action" for one page of a controller with several
# areas), so every page marks where it is; spec/requests/navigation_spec.rb checks that every dashboard page has one.
module NavigationHelper
  # due: how many things under the entry need a decision, asked on every page, so one index read at most.
  Entry = Data.define(:label, :icon, :path, :covers, :due) do
    def initialize(due: nil, **) = super
  end
  Group = Data.define(:label, :entries)

  NAVIGATION = [
    Group.new(label: nil, entries: [
      Entry.new(label: "Overview", icon: :overview, path: :root_path, covers: %w[overview first_runs]),
      Entry.new(label: "Hosts", icon: :hosts, path: :hosts_path,
                covers: %w[hosts host_actions host_configs host_packages host_tasks host_vulnerabilities finding_decisions likely_terminated_retirements approvals saved_views fleet_layouts host_tags])
    ]),
    Group.new(label: "Risk", entries: [
      Entry.new(label: "Findings", icon: :findings, path: :risk_path, covers: %w[risk#show]),
      Entry.new(label: "CVEs", icon: :cves, path: :cves_path, covers: %w[cves]),
      Entry.new(label: "Decisions", icon: :decisions, path: :risk_decisions_path, covers: %w[risk#decisions])
    ]),
    Group.new(label: "Compliance", entries: [
      Entry.new(label: "Results", icon: :results, path: :compliance_path, covers: %w[compliance]),
      Entry.new(label: "Rules", icon: :rules, path: :rules_path, covers: %w[rules rule_versions rule_imports]),
      Entry.new(label: "Exceptions", icon: :exceptions, path: :cis_exceptions_path, covers: %w[cis_exceptions], due: -> { CisException.due.count })
    ]),
    Group.new(label: "Operations", entries: [
      Entry.new(label: "Tasks", icon: :tasks, path: :tasks_path, covers: %w[tasks task_creations task_batches task_cancellations]),
      Entry.new(label: "Agents", icon: :agents, path: :agents_path, covers: %w[agent_releases agent_installs rollouts]),
      Entry.new(label: "Load test", icon: :load, path: :load_test_path, covers: %w[load_tests load_test_runs])
    ]),
    Group.new(label: "Administration", entries: [
      Entry.new(label: "Data sources", icon: :data, path: :data_sources_path, covers: %w[data_sources evaluation_runs]),
      Entry.new(label: "Alerts", icon: :alerts, path: :alerts_path, covers: %w[alert_rules alert_destinations alert_deliveries]),
      Entry.new(label: "Audit log", icon: :audit, path: :audit_path, covers: %w[audit_entries]),
      Entry.new(label: "Settings", icon: :settings, path: :settings_path, covers: %w[settings second_factors task_settings deadline_policies service_credentials failed_jobs exports])
    ])
  ].freeze

  # Drawn on a 20 by 20 grid (docs/mockups/enterprise/components.html). Constant markup, never data.
  ICONS = {
    agents: '<rect x="5.5" y="5.5" width="9" height="9"/><path d="M8 2.5v3M12 2.5v3M8 14.5v3M12 14.5v3M2.5 8h3M2.5 12h3M14.5 8h3M14.5 12h3"/>',
    alerts: '<path d="M5 14V8.75a5 5 0 0 1 10 0V14l1.5 1.5h-13zM8.25 17.75h3.5"/>',
    close: '<path d="m5 5 10 10M15 5 5 15"/>',
    columns: '<rect x="3" y="4" width="14" height="12"/><path d="M8 4v12M12.5 4v12"/>',
    audit: '<rect x="4" y="2.75" width="12" height="14.5"/><path d="M7 6.5h6M7 10h6M7 13.5h3"/>',
    cves: '<path d="M3 3.5h6.75l7.25 7.25-6.25 6.25L3 9.25z"/><circle class="solid" cx="6.5" cy="7" r="1.2"/>',
    data: '<ellipse cx="10" cy="5" rx="6.25" ry="2.25"/><path d="M3.75 5v10c0 1.25 2.8 2.25 6.25 2.25s6.25-1 6.25-2.25V5M3.75 10c0 1.25 2.8 2.25 6.25 2.25s6.25-1 6.25-2.25"/>',
    decisions: '<path d="M10 17v-5.5M10 11.5 4.75 7.25V3M10 11.5l5.25-4.25V3M2.75 5l2-2 2 2M13.25 5l2-2 2 2"/>',
    exceptions: '<circle cx="10" cy="10" r="6.75" stroke-dasharray="3.2 2.1"/><path d="M7 10h6"/>',
    done: '<circle cx="10" cy="10" r="7.5"/><path d="m6.5 10.25 2.5 2.5 4.5-5.25"/>',
    down: '<path d="m5 7.5 5 5 5-5"/>',
    filter: '<path d="M2.5 5h15M5.5 10h9M8.5 15h3"/>',
    findings: '<circle cx="10" cy="10" r="6"/><path d="M10 1.75v4.5M10 13.75v4.5M1.75 10h4.5M13.75 10h4.5"/>',
    going: '<circle cx="10" cy="10" r="7.5" stroke-dasharray="3.4 2.49"/>',
    hosts: '<rect x="3" y="3.5" width="14" height="5.5"/><rect x="3" y="11" width="14" height="5.5"/><path d="M9.5 6.25h5M9.5 13.75h5"/><g class="solid"><circle cx="6" cy="6.25" r="1.1"/><circle cx="6" cy="13.75" r="1.1"/></g>',
    later: '<circle cx="10" cy="10" r="7.5"/>',
    load: '<path d="M3.2 14.5a7.5 7.5 0 1 1 13.6 0M10 11.5l3.25-4.25M3.2 14.5h2.3M14.5 14.5h2.3M10 4v2"/>',
    menu: '<path d="M3 5.5h14M3 10h14M3 14.5h14"/>',
    now: '<circle cx="10" cy="10" r="7.5"/><circle class="solid" cx="10" cy="10" r="3"/>',
    overview: '<rect x="2.5" y="4.5" width="15" height="11"/><g class="solid"><circle cx="6.25" cy="8.25" r="1.2"/><circle cx="10" cy="8.25" r="1.2"/><circle cx="13.75" cy="8.25" r="1.2"/></g><path d="M5 12.25h10"/>',
    plus: '<path d="M10 4v12M4 10h12"/>',
    results: '<path d="m2.75 5.75 1.75 1.75L8 4M2.75 13.25 4.5 15 8 11.5M10.75 6h6.5M10.75 13.5h6.5"/>',
    rules: '<rect x="2" y="6.5" width="16" height="7"/><path d="M5.2 6.5v3.25M8.4 6.5v2M11.6 6.5v3.25M14.8 6.5v2"/>',
    search: '<circle cx="8.5" cy="8.5" r="5.25"/><path d="m12.5 12.5 4.75 4.75"/>',
    settings: '<path d="M2.5 6h8M15 6h2.5M2.5 14H5M9.5 14h8"/><circle cx="12.75" cy="6" r="2.1"/><circle cx="7.25" cy="14" r="2.1"/>',
    tasks: '<rect x="3" y="3.5" width="14" height="13"/><path class="solid" d="M8.25 6.9v6.2l4.75-3.1z"/>'
  }.transform_values(&:html_safe).freeze

  # An icon always stands beside its word, so it is hidden from assistive technology.
  def icon(name) = tag.svg(ICONS.fetch(name), class: "icon", viewBox: "0 0 20 20", "aria-hidden": "true")

  def current_navigation_entry
    NAVIGATION.flat_map(&:entries).find { |entry| entry.covers.intersect?([ controller_name, "#{controller_name}##{action_name}" ]) }
  end

  # The entry of the area a page belongs to is marked, on the pages under it too.
  def navigation_link(entry, current: current_navigation_entry)
    due = entry.due&.call.to_i
    count = tag.span(safe_join([ number_with_delimiter(due), tag.span(" due", class: "visually-hidden") ]), class: "n") if due.positive?
    link_to safe_join([ icon(entry.icon), entry.label, count ].compact), public_send(entry.path), "aria-current": ("page" if entry == current)
  end

  # The data's age at the foot of the navigation, linked to its sources. Nothing when it could not be read.
  def navigation_freshness(freshness)
    return unless freshness

    link_to data_sources_path, id: "data_state" do
      tag.span(data_state_words(freshness), class: [ "lamp", freshness.current? ? "online" : "stale" ])
    end
  end

  def data_state_words(freshness)
    behind = freshness.behind
    return "Data current" if behind.empty?
    return "No data imported" if behind.size == freshness.sources.size && behind.all?(&:never?)

    "#{pluralize(behind.size, 'source')} #{behind.all?(&:never?) ? 'not imported' : 'out of date'}"
  end

  # Where a page is, above its heading: links to the pages it is under, outermost first.
  def crumbs(*links)
    tag.nav(class: "crumbs", "aria-label": "Breadcrumb") { tag.ol(safe_join(links.map { |label, path| tag.li(link_to(label, path)) })) }
  end
end
