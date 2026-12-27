# FINDING-WORK: assign remediation work and follow it to done

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- `work_items` and `work_item_hosts`; progress from `vulnerability_work_events`.

## Rules and edge cases

- Only evidence closes an item; a person can cancel it with a reason.

## Tests

- Close and reopen from reports; audit.

## Open questions

None.
