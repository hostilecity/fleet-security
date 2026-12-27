# TICKET-SYNC: create and sync Jira, ServiceNow and GitHub issues

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- One adapter per system over the alert delivery code. GitHub Issues first, as it can be tested here.

## Rules and edge cases

- Tokens encrypted, with the least scopes named in the docs.

## Tests

- Recorded HTTP fixtures; idempotency.

## Open questions

- Which system you use.
