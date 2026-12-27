# CIS-KERNEL: sysctl and kernel module facts and rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Facts `kernel.sysctl` (from `/proc/sys`, read only) and `kernel.modules` (from `/proc/modules` and the `modprobe.d` directories, parsed, never run).
- The lists live in the manifest format so a rule can only ask for a listed key.
- Rules written in our own words (DEC-10).

## Rules and edge cases

- Running and configured values can differ. The rule judges the running value; a mismatch with the files is named in the observed value where it is known.
- IPv6 sysctls missing because IPv6 is off read as absent, and the rule treats that as a pass where the benchmark does.
- A driver built into the kernel is missing from `/proc/modules`, and a modprobe block has no effect on it, so "not loaded and blocked" is not proof. `/proc/filesystems` shows supported filesystems; where built-in cannot be ruled out, the result is not readable or the observed value says so.
- The agent's unit sets `ProtectKernelModules=yes`, which hides `/usr/lib/modules` (`agent/src/facts/sshd_options.rs` lists it). So the agent cannot tell whether a module exists on disk: that is never reported as "not available". dpkg's file lists may answer it if proved under the real unit. Relaxing the unit is an owner decision.

## Tests

- Parser specs for `install /bin/false`, `blacklist`, comments and later files winning; fixtures from both distributions; an evaluation spec per rule; a VM scenario under the real unit.

## Open questions

None.
