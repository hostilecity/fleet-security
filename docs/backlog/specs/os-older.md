# OS-OLDER: Debian 12 and Ubuntu 24.04 and 22.04 LTS

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The fleet profile is an owner decision (DEC-01): the ADR is approved before code merges.

## Scope

- An ADR amending 0001 and 0036: rows in the profile tables, tracker releases, signed sources and baselines. One release at a time, Ubuntu 24.04 first. This takes over the Ubuntu part of #163.

## Rules and edge cases

- A release past its end of support says so on its hosts.

## Tests

- Fixtures from real images; the per-ecosystem specs run over every profile.

## Open questions

- Order of releases (proposed: Ubuntu 24.04, Debian 12, Ubuntu 22.04).
