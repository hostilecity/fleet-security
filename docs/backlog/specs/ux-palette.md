# UX-PALETTE: global search and keyboard commands

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- `GET /search?q=`: exact CVE id first, then hostname and name prefix, package, rule title.

## Rules and edge cases

- At most 8 results a kind. Rate-limited per operator.

## Tests

- Request specs, query-plan spec for prefix search, accessibility spec.

## Open questions

None.
