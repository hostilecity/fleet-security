# ALERT-UI: manage alert rules, destinations and deliveries in the dashboard

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- `/alerts` with Rules, Destinations and Deliveries.

## Rules and edge cases

- A saved secret is never shown again.
- Three ready-made rules are offered, off until chosen.

## Tests

- Request, accessibility and step-up specs.

## Open questions

None.
