# AUDIT-STREAM: stream audit and security events to a SIEM

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- A cursor per stream over `audit_entries`; batches of 500.

## Rules and edge cases

- Reading by id misses transactions that commit late: the cursor stays behind the oldest running transaction.

## Tests

- Concurrent commit spec, outage and resume, field mapping to OCSF.

## Open questions

- Which SIEM you want to try first.
