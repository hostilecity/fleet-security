# PATCH-WINDOWS: maintenance windows, rings and reboots

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** Unattended tasks and reboots change DEC-14 and the automatic remediation limit in requirements section 1: both are owner decisions, taken before any code.

## Scope

- Reuses the rollout engine's stages and halt rules. The reboot type needs its own ADR.

## Rules and edge cases

- Requirements section 1 rules out automatic remediation. A plan is approved by an operator but runs with nobody present, so this issue needs the owner to change that limit as well as DEC-14.
- A window that closes stops new starts and never interrupts a running task.

## Tests

- Clock changes, missed windows, halts; threat model rows for scheduled tasks.

## Open questions

- Whether tasks may run with nobody present, which ADR 0014 does not allow today.
