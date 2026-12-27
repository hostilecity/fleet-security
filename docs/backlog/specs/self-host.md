# SELF-HOST: install the server anywhere with Docker Compose

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** Publishing images publicly is the owner's decision.

## Scope

- `ops/compose/`. The current deployment stays as it is.
- The agent already takes a CA file, so an internal CA works without a new build.

## Rules and edge cases

- Defaults are safe: no default password, no public agent API, secrets generated on first start.

## Tests

- Deploy CI starts the compose file from nothing, enrolls an agent, upgrades and restores.

## Open questions

- Where images are published (proposed: ghcr.io/hostilecity).
