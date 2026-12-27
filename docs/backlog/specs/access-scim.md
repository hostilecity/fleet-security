# ACCESS-SCIM: provision and remove operators with SCIM 2.0

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The hostname decision is the owner's.

## Scope

- The SCIM subset both providers use: filter by userName and externalId, PATCH, paging.

## Rules and edge cases

- Exposure: cloud providers must reach it, so it is off by default and its hostname is an owner decision.

## Tests

- Provider conformance payloads as fixtures.

## Open questions

- Whether to expose SCIM on the public hostname at all, given the rule that operator APIs stay private.
