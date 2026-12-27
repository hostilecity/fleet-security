# TRUST-PACK: security documentation for reviewers

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- `docs/security/`. The dictionary is generated from `docs/api/schemas/`.

## Rules and edge cases

- Only claims the code or CI proves. An external penetration test is listed as not done until it is.

## Tests

- The generator's drift check.

## Open questions

- Whether to commission an external penetration test.
