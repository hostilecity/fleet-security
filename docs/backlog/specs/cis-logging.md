# CIS-LOGGING: auditd, journald, cron and time sync facts and rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Extends the condition format (DEC-12) to several facts by an ADR; still no code in a rule.

## Rules and edge cases

- Rule file format version rises; older servers refuse the file plainly.

## Tests

- Condition schema examples, valid and invalid; the coverage table is generated and checked in CI.

## Open questions

None.
