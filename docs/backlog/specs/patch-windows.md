# PATCH-WINDOWS: maintenance windows, rings and reboots

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** Unattended tasks and reboots are owner decisions (DEC-14).

## Scope

- Reuses the rollout engine's stages and halt rules. The reboot type needs its own ADR.

## Rules and edge cases

- A window that closes stops new starts and never interrupts a running task.

## Tests

- Clock changes, missed windows, halts; threat model rows for scheduled tasks.

## Open questions

- Whether tasks may run with nobody present, which ADR 0014 does not allow today.
