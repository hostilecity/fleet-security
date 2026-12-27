# OS-RPM: RHEL, Rocky Linux, AlmaLinux and Amazon Linux 2023

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The fleet profile is an owner decision (DEC-01).

## Scope

- Continues the proposal in #163, which holds the detailed analysis. Contract change first, then Rocky and Alma 9 and 10, RHEL, Amazon Linux.

## Rules and edge cases

- Several versions of one package (kernels) are normal and must be kept.

## Tests

- A version corpus from rpm; fixtures per distribution.

## Open questions

- Access to a RHEL subscription for testing.
