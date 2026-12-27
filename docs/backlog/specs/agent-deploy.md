# AGENT-DEPLOY: deploy agents in bulk with an apt repository and an Ansible role

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- `ops/ansible/` and `ops/cloud-init/`. Tokens are passed without appearing in process lists or logs.
- The role works in batches and honours `Retry-After`: a credential may have 25 hosts waiting and write 10 times a minute by default.

## Rules and edge cases

- The operator API credential stays on the controller. A VM never receives it.
- One owner of the agent's version: ADR 0018's channel. apt must never downgrade or fight it.

## Tests

- Molecule-style run in CI against Debian and Ubuntu; second run reports no change.

## Open questions

- Whether an apt repository is wanted, given ADR 0018.
