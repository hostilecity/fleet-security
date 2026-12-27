# UX-HOST: a host page that leads with its state and next step

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- One header partial, from the host's summary row, on all tabs.
- Actions sit in one menu, with destructive ones apart.

## Rules and edge cases

- No honesty rule is dropped: re-enrolled, not evaluated, stale and deviating hosts still say so in the header.

## Tests

- The existing host page specs, moved to the new markup without losing an assertion about state.

## Open questions

None.
