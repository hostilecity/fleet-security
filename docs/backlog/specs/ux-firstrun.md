# UX-FIRSTRUN: first-run guide from empty server to first evaluated host

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- State is derived from existing tables; only the dismissal is stored.

## Rules and edge cases

- Importing rules uses the existing preview and audit.

## Tests

- Request specs for each state.

## Open questions

None.
