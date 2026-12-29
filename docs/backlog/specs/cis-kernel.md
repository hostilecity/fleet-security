# CIS-KERNEL: sysctl and kernel module facts and rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- One fact per setting, `sysctl.<name>` (from `/proc/sys`, read only), and per module, `kernel_module.<name>` (from `/proc/modules`, the kernel's configuration and the `modprobe.d` directories, parsed, never run). Why not one list of each: [ADR 0043](../../decisions/0043-one-fact-per-kernel-setting.md).
- The keys are in the manifest, so a rule can only ask for a listed one.
- Rules written in our own words (DEC-10).

## Rules and edge cases

- Running and configured values can differ. The rule judges the running value. A mismatch with the `sysctl.d` files is named in a fact of its own, `sysctl_files.differences`: the observed value is a number, with no room for it.
- IPv6 sysctls missing because IPv6 is off read as `not_present`, and the rule passes on that.
- A driver built into the kernel is missing from `/proc/modules`, and a modprobe block has no effect on it, so "not loaded and blocked" is not proof. `/boot/config-<release>` says which are built in; without it `/proc/filesystems` tells for a file system. Where built-in cannot be ruled out, the result is not readable. A driver that is built in fails, as `built_in`.
- The agent's unit sets `ProtectKernelModules=yes`, which hides `/usr/lib/modules` (`agent/src/facts/sshd_options.rs` lists it). So the agent cannot tell whether a module exists on disk: that is never reported as "not available". What is reported is that the running kernel was built without it (`not_in_kernel`), from its own configuration. Relaxing the unit is an owner decision.

## Tests

- Parser specs for `install /bin/false`, `blacklist`, comments and which file wins (for `modprobe` the **first** `install` line, for `sysctl.d` the last value: this spec first said "later files" for both); fixtures from both distributions; an evaluation spec per rule; a VM scenario under the real unit.

## As built (#562)

- **33 settings and 13 modules**, 46 rules in each file. 7 process settings, 18 IPv4, 8 IPv6; `cramfs`, `freevxfs`, `hfs`, `hfsplus`, `jffs2`, `overlay`, `squashfs`, `udf`, `usb_storage`, `dccp`, `tipc`, `rds`, `sctp`. Manifest version 4.
- **Readers:** `agent/src/facts/sysctl.rs`, `kernel_modules.rs`, and `drop_ins.rs` for both kinds of directory. No program is run.
- **The unit was checked option by option,** by VM scenario 314 on both systems' stock cloud images: every fact is compared with the host's own `sysctl -n`, `lsmod`, `modprobe -n -v`, `modules.builtin` and module files, as shipped, after changes, and booted with `ipv6.disable=1`.
  - `ProtectKernelTunables` makes `/proc/sys` read-only and hides none of these settings.
  - `ProtectProc=invisible` hides processes, not `/proc/modules` or `/proc/filesystems`. `ProcSubset` is not set.
  - `ProtectKernelModules` hides `/usr/lib/modules`, not `/proc/modules`, `/boot` or the `modprobe.d` directories.
  - `ProtectSystem=strict` leaves `/boot` and `/etc` readable.
  - The unit has no network namespace of its own (`PrivateNetwork` is not set), so `net.*` is the host's.
  - The unit is unchanged. Its exposure is still 1.9 (scenario 311).
- **How the files are read** was checked against kmod 34.2 (Ubuntu 26.04's package) and systemd-sysctl 255. Debian 13 has kmod 34.2 too.
- **Fixtures** are what scenario 314 printed on the two images. op-works' hardened image and Debian's other kernels were not measured: [the acceptance runbook](../../operations/ubuntu-acceptance.md) captures the first.
- **Section numbers.** The CIS documents were not available to this work. For Debian 13, 12 rules name a recommendation whose number Tenable's public audit index shows; the others, and all of Ubuntu's, name the section. `kernel.yama.ptrace_scope` names the section because the index shows two numbers for it. The profile levels are not stated.
- **Left out:** `atm`, `can` and `firewire-core`, which other systems' newer benchmarks list, because nothing showed that these two do; the benchmark's open list of other unused file systems (1.1.1.11); an interface's own settings ([CIS-KERNEL-IFACES](cis-kernel-ifaces.md)); the kernel's command line.
- **Titles** of the `all` and `default` rules name the setting, and say that an interface can differ (review of #599): an interface can forward, or check loosely, while they pass.
- **Bounded:** the files of one kind may hold 512 KiB together, else the facts that need them are unreadable. The most costly 512 KiB take the `sysctl.d` reader about 0.3 s; before the review of #599 it took a minute and a half for 1 MB.
- **Alerts:** importing before the agents are updated makes a rule go from not readable to fail, 27 of them on a stock Ubuntu server. #595 raises nothing for a check's first readable result on a host (its `2eafd7a2`), which was checked with these rules in both orders. [cis-rules.md](../../operations/cis-rules.md#kernel-settings-and-modules) says to update the agents first all the same, for the history.
- **Not decided here:** the facts and checks show under "Other" on the Configuration tab. A heading of their own is new wording, for the owner.

## Open questions

None.
