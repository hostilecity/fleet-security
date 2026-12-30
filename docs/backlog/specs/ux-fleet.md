# UX-FLEET: a fleet list with quick filters, saved views and column choice

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The owner approved every mockup in `docs/mockups/enterprise/` on 2026-12-27 (PR #594). This issue builds `fleet.html`, `fleet-silent.html` and the host list in `narrow.html`. What they do not draw is listed under "Not drawn".

## Scope

- `saved_views` (operator, page, name, query string validated against the page's permitted parameters).
- The explanations now shown above the list move beside the thing they explain.

## Rules and edge cases

- At most 50 views an operator. A view holds parameters, never a URL.
- Keyset paging does not change, and the number of statements stays fixed at any fleet size.

## Decided

- **The four views** are fixed filters with the fleet's counts: all; "Act first", the two highest tiers (`exposure=act_first`), as the mockup's 11 is 2 and 9; "Reboot waiting" (`work=reboot`); "Silent or not evaluated" (`silent=or_not_evaluated`), in two groups. An operator's own views have no counts: each would be a statement.
- **A view is the list it shows.** Its query string is written by the list itself, in one order, so the tab of the list on screen is always marked, however it was reached. The tab's own link also has the view's id: once a stored value stops being one, the view can still be renamed and deleted there. Two views of one operator cannot be the same list or have the same name. Another operator's answers 404. Direction marks are taken out of a name, and one with nothing visible is refused. Views are preferences and are not audited.
- **Filters are split as drawn.** `vulns` became `exposure`, `findings` and `work`, which combine. `vulns` is still read, so links from other pages and bookmarks work. "Agent" is `status` and `terminated`, "Agent health" is `restarts` and `recovery`; when a link sets both parameters of a field, the one not shown is sent along. `fix` and `silent` have chips and no field.
- **Highest exposure first** is the order without a choice, as drawn; it was by name. A link with only `dir` is one from before, and stays by name.
- **25 a page**, as drawn; it was 100. A page is then as many hosts as one task takes. The bulk retire takes one page, so 25 as well.
- **What an operator chose is on their row** (`operators.list_layouts`), which every page has read already: no statement more. A choice is sent as it is made, or by a button without a script.
- **Compact is one line a host** while the CIS column has room (a window of about 1,170 pixels), with the end of a long hostname cut off. Below that, down to phones, the number of findings that need attention goes under the exposure, so those hosts take two lines and the others one. At any width a caveat with no room beside its figure adds lines. Phones have one layout.
- **A narrow page drops columns**: Distribution first, then CIS checks and the ones that are off by default. Columns says so under each name. The list says its sort above the table wherever no heading does: its column is dropped or hidden, it has none, or the page is a phone's. The default sort is not said. Compact drops them at a somewhat wider page than comfortable (Distribution at a window of about 1,400 pixels), because its lines do not wrap.
- **The row is the link** to the host, except the hostname under a mouse, which can be selected. The figures in it are no longer links to the host's tabs.
- **Caveats stay on the figure they qualify**, at both row heights: the date of old figures (a silent host's always, another's when its package report is overdue), KEV, EPSS or triage data not current, a kernel not recognised, reboot state not known, a config report not evaluated yet, findings kept and not re-checked. A caveat never goes with its column: when an operator hides the column, or a narrow page drops it, it moves under the host's name. The stylesheet shows the line there by the rule that drops the column, so exactly one of the two shows at any width. With Exposure or Agent hidden, how many findings need attention and how long a host has been silent are there too. Where a page drops the CIS checks, a host that fails some, or has no result, says so there (owner, 2026-12-29); an operator who hides the column chose not to see it. There and in the column, a silent host's checks are "when last evaluated", as are those of a host whose newer report waits.
- **Gone from the row, as drawn:** the worst severity of the failing checks, which the host's page and Compliance results have; tags and agent version, which are columns to turn on.
- **A page's own notices** are only what changes its figures: advisory data out of date or never imported, half of the hosts likely terminated at once, findings filters that leave out hosts not evaluated, and VMs waiting for approval, which expire. What the figures mean is under "About this list". The counts by status, the compliance sentence, the triage totals and the freshness lines are on the overview, Findings, Compliance results and Data sources, and are gone here. A held-back advisory refresh is said on Findings and Data sources.
- **Who can take updates now**: hosts whose agent takes the task, is not in recovery mode, runs a release of the fleet profile, and was heard from in the last day. The bar counts the others. It sends every host ticked: the confirmation is the place that leaves hosts out, with each reason, and says that a silent one runs it when it returns. With none, the update is not offered; above the most hosts a task takes (Settings), no task is.
- **Ticks survive a live refresh**, while the rows' figures change. A ticked host that leaves the list is no longer ticked. The bulk retire's rows were frozen while one was ticked; now a host that came back leaves the list at once.
- **The bulk retire is as it was**: only under the "Likely terminated" filter, a GET to the confirmation that names every host, the count typed, a CSRF-protected POST, each host checked again. The warning at half of the hosts is short on the list, and in full under the filter and on the confirmation.
- **Tags on several hosts** are added and removed, never replaced, all hosts or none, each through `Host#edit!`.

## Not drawn

For the owner, all minimal: "Sort by" in the Filter form (the phone layout has no headings to press, and "last seen", hostname and open findings have no column); the box that asks for a view's name and the one to rename or delete it; the page to edit tags; the bar's sentence on hosts that cannot take updates; "About this list"; the "Likely terminated" filter's own notice and bar; "25 of 148 shown" on a page in the middle, whose place a keyset page does not know. The tabs wrap on a phone, as UX-SHELL decided, where the mockup scrolls them.

## As built

- `FleetList` (filters, views, counts), `FleetLayout`, `SavedView`, `HostTagChange`; `SavedViewsController`, `FleetLayoutsController`, `HostTagsController`; `FleetListHelper` for every word and cell; `app/views/hosts/_views`, `_toolbar`, `_picks`, `_row`; the controllers `select-all` (extended) and `submit-on-change`.
- Migrations `20261228542001` (`saved_views`) and `20261228542002` (`operators.list_layouts`).
- One statement counts all tabs and notes, in place of three. The compliance totals only the list's panel read (`FleetCompliance.totals`) are gone. Measured at 10,000 hosts: [benchmark.md](../../operations/benchmark.md) (Fleet list).
- Compared with the mockups at 1440, 1200, 768 and 390 pixels on the demo fleet; axe-core clean on the list and both silent views there and at 320; nothing scrolls sideways. Driven in a browser: filter, chips, save and rename a view, row height and columns kept over a reload, ticks kept through a refresh and after going back, each action of the bar, the bulk retire's confirmation.

## Tests

- `spec/requests/fleet_views_spec.rb`: views, including another operator's returning 404, the limit and every refusal; row height and columns; the two groups across pages; dates of silent hosts; who can take updates.
- `spec/requests/host_tags_spec.rb`, `spec/requests/hosts_spec.rb` (each filter by its field and by its old parameter, chips, paging, statements at two fleet sizes), `spec/requests/likely_terminated_spec.rb`, `spec/requests/hostile_input_spec.rb`, `spec/javascript/select_all_controller_spec.rb`, `spec/javascript/submit_on_change_controller_spec.rb`.

## Open questions

None.
