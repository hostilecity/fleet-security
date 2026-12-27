# CIS-TREND: daily compliance totals, so a trend exists when reports need it

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- `compliance_daily_totals`, built as `vulnerability_daily_totals` is (VT-S08), kept 400 days.
- Marks the days on which rules changed, as a changed rule moves the line without any host changing.

## Rules and edge cases

- The chart is part of UX-OVERVIEW and REPORT-EXEC.
- The summaries split only failures by severity, so only failures are split here.
- A distribution with no evaluated host has no counts to show, never "no failures".

## Tests

- Equal to the sum of the day's summaries; running twice changes nothing.

## Open questions

None.

## As built (#552)

- **`compliance_daily_totals`** (`ComplianceDailyTotals`, `ComplianceDailyTotalsJob` hourly at minute 10, migration `20261227552001`). The key is the UTC day and the distribution. A row holds the active hosts evaluated and not evaluated (`cis_counted > 0`, as the Compliance page), the passing, failing and not readable results, the failures by severity, `rules_changed`, and `taken_at`.
- **The distribution** is the value of the fleet views' filter (`FleetDistributions`): `debian-13`, `ubuntu-26.04`, `not_in_profile`, `not_reported`. Every one has a row each day, with zeros when it has no host. So a day is there for all of them or missing, and an empty fleet is not taken for a missed day.
- **Written once.** All of a day's rows are one `INSERT ... ON CONFLICT DO NOTHING`, so a second run changes nothing and a day is never half written. As in VT-S08, a run late by hours writes the state it finds under the day that ended, and `taken_at` says when; the first row after this upgrade is therefore for the day before it. A day no run wrote has no rows.
- **A host whose distribution is not copied to its summary yet** (`SummaryDistributionBackfill`, after an upgrade from before UB-DASH) makes the job wait for its next run. Counting it under another distribution, or leaving it out, would be a wrong figure kept for 400 days.
- **`rules_changed`** is per distribution, where VT-S08's marks are per day: a change to Debian's rules does not move Ubuntu's line. It is set when a rule change's evaluation run ended since the previous rows' `taken_at` having changed what a host shows, or is still going, for a rule of which any version applies to the distribution. A run going while the rows are taken marks both days, since each holds part of its change. For `not_in_profile` and `not_reported` any change counts.
- **Retention:** `FLEET_DAILY_TOTALS_DAYS` (400), the setting VT-S08 has, for both tables. Not partitioned: four rows a day.
- **Operator API:** `GET /api/operator/v1/compliance/daily-totals?from=&to=`, under `compliance:read` (no new scope: a credential with it can already read every host's counts, and this names no host or rule; threat model K11). At most 366 days a request, no paging. Days without totals are listed in `missing_days`, and counts are `null` where no host was evaluated. Contract: the [README](../../api/operator/README.md)'s "Daily compliance totals".
- **Not built:** any view (UX-OVERVIEW, REPORT-EXEC). A view must show `hosts_not_evaluated` beside the pass rate and check `ComplianceDailyTotal#evaluated?`, since the stored counts are 0, not NULL, where no host was evaluated.
- **Measured** on 100,000 made-up summary rows (PostgreSQL 16, 2 CPUs shared with other work): 50 to 118 ms to build a day, once a day. Reading 366 days from 400 stored took 11 to 62 ms. 400 days take 376 kB. `bin/benchmark jobs --only "compliance:"` measures it on a seeded fleet.
