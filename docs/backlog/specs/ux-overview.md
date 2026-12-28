# UX-OVERVIEW: an overview page that answers what changed and what to do next

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The owner approved every mockup in `docs/mockups/enterprise/` on 2026-12-27 (PR #594). This issue builds `overview.html`, `overview-stale.html`, `panel.html` and the overview in `narrow.html`.

## Scope

- `GET /` becomes the overview and the fleet list moves to `GET /hosts`; `/` with any fleet-list query parameter redirects to `/hosts` with it, so old links work.
- Sources: `FleetRisk`, `FleetCompliance`, `HostLiveness` counts, `vulnerability_daily_totals`, `compliance_daily_totals` (CIS-TREND), `vulnerability_quick_wins`. One addition: the daily quick-win build also records how many of an item's findings are known exploited, as no source has that today, and keeps known exploited items whatever their rank in its top 50.

## Rules and edge cases

- Next actions, in order: known exploited with a fix, overdue findings (once SLA exists), reboot into an installed kernel, the quick win clearing the most findings, hosts silent for a day, stale data sources.
- An update action names its real effect (all packages, on at most 25 hosts; ADR 0014 and ADR 0016): above 25 hosts it links to the hosts.
- Data freshness joins the live state at the foot of the navigation (mockups; left out of UX-SHELL), read without adding statements to every other page. Unknown or never imported is never shown as current.
- A fleet not evaluated says so and shows no score. No single invented score is shown.

## Decided

- **The number is the list's.** Each count links to a host list that shows exactly those hosts, so the list gained filters: the tiers, "Not evaluated or not triaged yet", "Waiting for a reboot" and "Waiting for a new kernel" in its Vulnerabilities field; `fix=<source package>` and `silent=day`, which have no field yet and are shown as a line above the list with a way out (UX-FLEET makes them chips).
- **Actions are checked when the page is read.** The daily quick wins only choose which packages to look at. Their hosts and findings are read again from the open findings, through the index the build uses, so an update that hosts have taken since is not shown. What a reboot or a new kernel clears is the daily build's figure.
- **Known exploited, today.** The hosts in the first group and what fixes them are read live while they are no more than one update takes. Beyond that the quick wins name the packages, by their new `known_exploited` count. The build runs again the same day when a re-triage for CISA's list has changed what hosts show.
- **Reboot "to finish their updates"**, not "into the kernel they already have" as drawn: the count includes hosts that need a reboot for another package.
- **A kernel that fixes a known exploited flaw** is in the first place of the order, as a reboot or a new kernel. New kernels are otherwise shown only when they clear more than any package: no task installs them (DEC-16).
- **Silent is over a day without a heartbeat**, whatever the liveness settings call the host.
- **A trend marks at most four days.** On a real server most days have an import, so with more than four the three with the largest changes are marked, and the line under the table says how many days had one.
- **Since yesterday** is the last 24 hours, from records with a time of their own. It credits a check to a host only when the rule did not change and the result still stands, and says "more than" at a limit.
- **Which data counts:** the advisories and triage of the distributions active hosts run, CISA's list and FIRST's scores. A distribution no host runs is left out, since nothing depends on it.
- **The line in the navigation** comes from a copy each process keeps for a minute, so no other page gains a statement. The overview's own read replaces the copy.
- **Installers waiting for approval** are shown above the panel, with the host list's notice: they expire, and the front page has always shown them.

## As built

- `OverviewController`, `FleetOverview`, `FleetNextActions`, `FleetActivity`, `DataFreshness`, `OverviewHelper`, `app/views/overview/`.
- Migrations `20261227541001` (`vulnerability_quick_wins.known_exploited`) and `20261227541002` (index on `advisories.created_at`).
- 23 statements at 10 and at 50 hosts. Measured at 10,000: [benchmark.md](../../operations/benchmark.md) (Overview).
- Compared with the mockups at 1440, 1200, 768 and 390 pixels with the mockups' own fleets of 9, 148 and 10,000 hosts, and with stale data, no host evaluated, and no host; axe-core clean at each and at 320, light and dark; nothing scrolls sideways. In a browser: a retired host leaves the panel within 3 seconds, with the scroll position and the open ranking kept.

**Not here.** The CVE box in the page's header and the links on CVE ids: they lead to `/cves`, which CVE-SEARCH (#554) adds. Overdue work: SLA-POLICY. The first-run steps on an empty server: UX-FIRSTRUN.

## Tests

- `spec/requests/overview_spec.rb`: statements at two fleet sizes; the panel at every scale; the empty, not evaluated, partly evaluated and stale states; the order of the actions; every count against the list it links to; the redirect, through the sign-in too.
- `spec/models/data_freshness_spec.rb`, `spec/services/vulnerability_quick_wins_spec.rb`.

## Open questions

None.
