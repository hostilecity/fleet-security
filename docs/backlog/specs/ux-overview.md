# UX-OVERVIEW: an overview page that answers what changed and what to do next

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- `GET /` becomes the overview and the fleet list moves to `GET /hosts`; `/` with any fleet-list query parameter redirects to `/hosts` with it, so old links work.
- Sources: `FleetRisk`, `FleetCompliance`, `HostLiveness` counts, `vulnerability_daily_totals`, `compliance_daily_totals` (CIS-TREND), `vulnerability_quick_wins`. One addition: the daily quick-win build also records how many of an item's findings are known exploited, as no source has that today, and keeps known exploited items whatever their rank in its top 50.

## Rules and edge cases

- Next actions, in order: known exploited with a fix, overdue findings (once SLA exists), reboot into an installed kernel, the quick win clearing the most findings, hosts silent for a day, stale data sources.
- An update action names its real effect (all packages, on at most 25 hosts; ADR 0014 and ADR 0016): above 25 hosts it links to the hosts.
- Data freshness joins the live state at the foot of the navigation (mockups; left out of UX-SHELL), read without adding statements to every other page. Unknown or never imported is never shown as current.
- A fleet not evaluated says so and shows no score. No single invented score is shown.

## Tests

- Statement-count spec at two fleet sizes; specs for the empty, partly evaluated and stale states; the redirect.

## Open questions

None.
