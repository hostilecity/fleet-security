# EXPORT-CSV: CSV and JSON exports of hosts, findings, compliance and audit

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The job and format may merge first; buttons follow the approved mockups.

## Scope

- `exports` (kind, filters, state, rows, operator, expires at), written by a job to storage in batches by keyset, downloaded by the operator who asked, deleted after 24 hours.

## Rules and edge cases

- At most 3 running an operator.
- The file name says when it was made, and each row carries its host's evaluation time, so the CSV header stays the first line.

## Tests

- Formula-injection, filter parity, expiry and other-operator access specs; a memory check in `bin/benchmark`.

## Open questions

None.
