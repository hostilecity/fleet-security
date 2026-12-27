# CIS-TREND: daily compliance totals, so a trend exists when reports need it

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- `compliance_daily_totals`, built as `vulnerability_daily_totals` is (VT-S08), kept 400 days.
- Marks the days on which rules changed, as a changed rule moves the line without any host changing.

## Rules and edge cases

- The chart is part of UX-OVERVIEW and REPORT-EXEC.

## Tests

- The summaries split only failures by severity, so only failures are split here.
- Equal to the sum of the day's summaries; running twice changes nothing.

## Open questions

None.
