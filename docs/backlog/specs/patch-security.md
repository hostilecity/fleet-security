# PATCH-SECURITY: update only chosen or security packages

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A task type is an owner decision (DEC-14): nothing merges to the catalog before it.

## Scope

- A new catalog type; parameters are package names matched against what the host has installed. ADR 0016 excluded a security-only scope, so a new ADR supersedes that point.

## Rules and edge cases

- Every rule of ADR 0014 holds: local opt-in, second factor, batch limits. ADR 0052's exception is for `apply_package_updates` only.

## Tests

- Adversarial parameter specs as for the other types; a VM scenario.

## Open questions

- Approve the new task type and what it runs.
