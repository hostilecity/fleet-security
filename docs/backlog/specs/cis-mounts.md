# CIS-MOUNTS: mount option and partition facts and rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Facts from `/proc/1/mountinfo` for `/tmp`, `/dev/shm`, `/home`, `/var`, `/var/tmp`, `/var/log`, `/var/log/audit`: one for each path's partition and one for each option the benchmarks ask for there, `mount.<path>.partition` and `mount.<path>.nodev`, `.nosuid`, `.noexec`. This spec first had one fact, `filesystem.mounts`; [ADR 0043](../../decisions/0043-one-fact-per-kernel-setting.md) says why settings that are checked one by one are one fact each.
- Rules for both systems, in our own words (DEC-10).

## Rules and edge cases

- The agent's own mount namespace changes options (ProtectSystem, PrivateTmp): facts are read from pid 1's `mountinfo`, or are not readable. The VM test proves it.
- A missing mount and a missing option are different values: `not_mounted` and `not_set`. Both fail the option's rule.
- The mount in effect is found as the kernel finds it, from pid 1's root down by parent ids. The last mount at a path counts; one under a later mount does not, though the table still lists it.
- A bind mount or btrfs subvolume of a file system that also holds a directory above the path is `same_filesystem`: it can carry options, and fails the partition rule because it shares the space.
- An automount with nothing mounted is not readable. The agent never triggers it. A path that is a symbolic link is not readable either.
- A line of the table that does not parse, or a table without one root, makes every fact not readable.

## Tests

- Parser fixtures, including bind mounts, over-mounts and escaped paths; a VM scenario with the hardened unit.

## As built (#563)

- **26 facts and 26 rules in each file,** manifest version 5: 7 partitions and 19 options (no `noexec` for `/home` and `/var`, which the benchmarks do not ask for). Reader: `agent/src/facts/mounts.rs`. No program is run.
- **Pid 1's table is readable under the unit as installed.** VM scenario 315, on both systems' stock cloud images:
  - `ProtectProc=invisible` does not hide pid 1 from the agent. The kernel exempts the root group from it, whatever the capabilities, and the agent is in it.
  - `ProcSubset` is not set. With `pid`, the facts are still read.
  - With `ProtectProc=ptraceable`, `/proc/1` is hidden, as `CAP_SYS_PTRACE` is missing: all 26 facts are not readable. With `PrivatePIDs=yes` the agent is pid 1 itself, which it notices by `/proc/self`: the same.
  - The agent's own namespace has a private `/var/tmp` with `nosuid`, where the stock host has no mount at all. So its own table would have given a false answer.
  - The unit is unchanged.
- **Every answer is compared with the kernel's own:** the mount id of the opened directory and of its parent, device numbers, and `statvfs` flags, on the stock image and after changes (a disk on `/home`, a remount of `/dev/shm`, a mount over another on `/var/tmp`, a directory bound to itself, a mount point with a space and a backslash). btrfs subvolumes are tested on Ubuntu only, as Debian's image has no tools for them, and against expected values, since a subvolume has a device number of its own.
- **Fixtures** are the tables that scenario printed. More stacked cases were taken from a running kernel in a private namespace and agreed with `statvfs`.
- **Severity:** low, but medium for `nosuid` where users write (`/tmp`, `/dev/shm`, `/home`, `/var/tmp`). [cis-rules.md](../../operations/cis-rules.md#partitions-and-mount-options) gives the reasons, and the 18 rules to disable on servers with one partition. A spec keeps that list true.
- **On stock images** 6 of the 26 pass on both systems, which mount `/tmp` and `/dev/shm` in memory. op-works' image was not measured: [the acceptance runbook](../../operations/ubuntu-acceptance.md) captures it.
- **Section numbers.** The CIS documents were not available. 7 Debian rules name a recommendation whose number and title a web search of Tenable's public audit index showed on 2026-12-27; the others, and all of Ubuntu's, name the section.
- **Cost:** a stock Ubuntu snapshot grows from 4.8 to 5.1 KB as PostgreSQL stores it, and an evaluation chunk holds 6 hosts instead of 8. Not measured on a large fleet.
- **Not decided here:** the facts and checks show under "Other" on the Configuration tab, like the kernel's. Leaving a rule out for some hosts only needs [CIS-EXCEPTIONS](cis-exceptions.md).

## Open questions

None.
