# UX-HOST: a host page that leads with its state and next step

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The owner approved every mockup in `docs/mockups/enterprise/` on 2026-12-27 (PR #594). This issue builds `host.html`, `host-silent.html`, `host-vulns.html`, `task-confirm.html` and `task-confirm-batch.html`.

## Scope

- One header partial, from the host's summary row, on all tabs.
- Actions sit in one menu, with destructive ones apart.
- The confirmation of an update task, as drawn in `task-confirm.html` and `task-confirm-batch.html`: today's page (`task_creations/confirm`) in the new look. Its rules, its refusals and every fact it states stay; long ones may move behind its disclosure. The other steps of the task flow are not redrawn here.

## Rules and edge cases

- No honesty rule is dropped: re-enrolled, not evaluated, stale and deviating hosts still say so in the header.

## Decided

- **Do next follows the overview's rules** (UX-OVERVIEW, #541): known exploited first (the update, then a new kernel, then the reboot, then a decision), then the reboot, the update or the new kernel by how many fixes it has, then decisions. The order is one for both pages, `NextActionOrder`. They share the list, the how-to and the exploited-flaw words too. The overview picks among hosts in SQL; here one host's own work is read (`HostNextActions`).
- **The agent's trouble comes before all of it:** a credential used from another machine, recovery mode, a restart loop, or a host that is offline. Each leads to its notice or says what to do.
- **A new kernel is offered** beside the update when only its packages fix a known exploited flaw.
- **What the last update held back** is said beside the next one, linked to that task, since the same update may change nothing.
- **The update button** is there only when the host can take the task now: supported and enabled on the VM, not silent for over a day, not in recovery mode, its credential not in use elsewhere, and no update already waiting. Otherwise the action says which of these it is. The Vulnerabilities tab's two buttons follow the same check.
- **"Has fixes for", never "clears"**: an update can be held back, phased, or not be on the host's mirror yet. Packages that belong to one kernel are not counted as fixed by the update.
- **"Nothing to do now"** needs every figure in the header to be known and good: evaluated, triaged, sources current, no failing or unreadable check, reports on time, baseline matched, reboot known, the agent well. Otherwise the page lists what is open, each a link. Findings of low risk or ignorable do not withhold it, since almost every host has some: "Nothing to do now. 21 low-risk findings stay open."
- **"No fix this host can install"** is said instead of "no fix yet" when some have a fix only in Ubuntu Pro.
- **Findings kept from an earlier evaluation** suggest nothing.
- **A host not heard from** first asks to be checked; after a day its figures carry the day of their report. A likely terminated one has only that and retiring it, as drawn.
- **The score moved** from the Vulnerabilities tab to the host's own page ("Why Known exploited"); links to it follow. Work remaining, progress and the badges stay on the tab in one disclosure, and the legends and data dates in another.
- **On the tab, one row is one advisory in Needs attention**, not one package as drawn: a decision is for an advisory. Each package row keeps its advisories in a disclosure.
- **"A package's own scripts may restart its service"** replaces "never restarts a service" in the confirmation, its guide and the two mockups: neither the agent nor needrestart restarts one, but a package may (AC-4.5).
- **The confirmation's other facts** (what is sent, the checks on submit, the audit entries, the steps) are in two disclosures. All three task types use the new page.

## As built

- `HostReadoutHelper`, `HostNextActions` and `HostNextHelper`, `HostActivity`; `app/views/hosts/` (`_header`, `_summary`, `_next`, `_score`, `_activity`, `steps/`), `app/views/host_vulnerabilities/`, `app/views/task_creations/confirm` with `briefs/`.
- No migration. The number of statements does not depend on the number of findings. A host with a known exploited flaw takes one more, to name it.
- `keep-open` keeps closed what was closed on the page, and opens the disclosure that the address names, which Turbo's visits do not do by themselves.
- Compared with the mockups at 1440, 768, 390 and 320 pixels on the demo fleet: axe-core clean, no sideways scroll, menus and panels open too.

## Tests

- `spec/requests/host_page_spec.rb`: the order, who is offered an update and why not, silence, what "Nothing to do" needs, the agent's trouble, a flaw only a new kernel fixes, the overview's order, held back packages, kept findings, one header on every tab, exceptions, statements.
- The existing host page specs, moved to the new markup without losing an assertion about state.

## Open questions

None.
