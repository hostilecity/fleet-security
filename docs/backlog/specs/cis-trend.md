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
- **`rules_changed`** is per distribution, where VT-S08's marks are per day: a change to Debian's rules does not move Ubuntu's line. It says that a change **can** have reached the distribution's hosts since the previous rows' `taken_at`; without it, none did.
  - **Which runs:** every rule change starts an evaluation run. One counts when it ended in that time, whatever its end, or has not evaluated every host yet (queued, running, or failed until its retry or a later run ends). `shown_changed` is not asked (review of #593): a run can end without having seen what it moved, because a batch in flight wrote after its run was superseded, a batch failed after some of its hosts, or a host's own report was evaluated with the new rule first. So an edit that moves nothing, such as a title, marks its day. A mark too many is harmless; one too few would be a false statement kept for 400 days. `VulnerabilityDailyTotals` still asks it (#597).
  - **Which distributions:** those that the rule applies to in its new version or the one before, so a rule that leaves a release marks it once and not at every later edit (review of #593). A run that superseded others counts for their changes too. Enabling or disabling a rule makes no version, so it also marks a release that only the version before applied to. For `not_in_profile` and `not_reported` any change counts.
- **Retention:** `FLEET_DAILY_TOTALS_DAYS` (400), the setting VT-S08 has, for both tables. Not partitioned: four rows a day.
- **Operator API:** `GET /api/operator/v1/compliance/daily-totals?from=&to=`, under `compliance:read` (no new scope: a credential with it can already read every host's counts, and this names no host or rule; threat model K11). The dashboard's description of the scope waits for the owner's approval of its wording (#598). At most 366 days a request, no paging. Days without totals are listed in `missing_days`, and counts are `null` where no host was evaluated. Contract: the [README](../../api/operator/README.md)'s "Daily compliance totals".
- **Excepted failures** (#550, [ADR 0044](../../decisions/0044-cis-exceptions.md)): four more columns, `excepted_critical` to `excepted_low`, part of the failures. The job also waits for its next run while an exception's hosts are being recounted.
- **Not built:** any view (UX-OVERVIEW, REPORT-EXEC). A view must show `hosts_not_evaluated` beside the pass rate and check `ComplianceDailyTotal#evaluated?`, since the stored counts are 0, not NULL, where no host was evaluated.
- **Measured** on 100,000 made-up summary rows (PostgreSQL 16, 2 CPUs shared with other work): 50 to 118 ms to build a day, once a day. Reading 366 days from 400 stored took 11 to 62 ms. 400 days take 376 kB. `bin/benchmark jobs --only "compliance:"` measures it on a seeded fleet.
