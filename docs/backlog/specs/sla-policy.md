# SLA-POLICY: remediation deadlines by severity and exposure, with overdue tracking

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- `vulnerability_findings.fix_seen_at` records when the finding first had a fix for its host; the due date is derived from it and the policy, stored for paging.
- Summary columns for overdue counts. A finding becomes overdue because time passes, so an hourly job recounts the hosts whose next due date has passed, through an index on it.

## Rules and edge cases

- The clock starts at the later of first seen and fix available: nobody is late for a fix that did not exist.
- An accepted risk pauses nothing; it is shown beside the overdue mark.
- A reopened finding starts a new clock.

## Tests

- Clock specs for each start, reopen, policy change and tag change; recount parity.

## Open questions

- Default days (proposed: known exploited 7, critical 15, high 30, medium 90).
