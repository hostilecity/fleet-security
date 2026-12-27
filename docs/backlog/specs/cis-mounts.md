# CIS-MOUNTS: mount option and partition facts and rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Fact `filesystem.mounts` from `/proc/self/mountinfo` for `/tmp`, `/dev/shm`, `/home`, `/var`, `/var/tmp`, `/var/log`, `/var/log/audit`.

## Rules and edge cases

- The agent's own mount namespace changes options (ProtectSystem, PrivateTmp): facts are read from pid 1's `mountinfo`, or are not readable. This must be proved in the VM test.

## Tests

- Parser fixtures, including bind mounts, over-mounts and escaped paths; a VM scenario with the hardened unit.

## Open questions

None.
