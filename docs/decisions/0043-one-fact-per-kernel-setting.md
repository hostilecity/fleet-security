# ADR 0043: One fact per kernel setting and per module, and what counts as switched off

- Status: Proposed (#562)
- Decision issue: #562 (CIS-KERNEL)
- Requirements: `FR-6.9`, `FR-2.1`, `FR-2.2`; follows [ADR 0012](0012-rule-condition-format.md), changes no earlier decision

## Context

The benchmarks check about 30 kernel settings and a dozen modules. A rule inspects exactly one fact with a closed set of operators, the manifest's types cannot change without a new contract version, and an agent that does not know something must read as not readable, never as a pass. The agent's unit hides `/usr/lib/modules`, and the main unit gains no privilege.

## Decision

- **One fact per setting and per module**: `sysctl.net.ipv4.ip_forward`, `kernel_module.cramfs`. The key is the name, so a rule can only ask for a listed one.
- **A setting is an integer.** An IPv6 setting is a string, because a kernel without IPv6 has no value for it: `not_present`. The type `integer` has no "absent", and an invented number would be a wrong value.
- **A module is one word**: `loaded`, `loaded_but_blocked`, `built_in`, `not_in_kernel`, `blocked`, `blacklisted` or `not_blocked`. A rule passes on `blocked` and `not_in_kernel`.
- **Built in or left out is read from the running kernel's own configuration**, `/boot/config-<release>`, which the unit does not hide. It is used only when it is whole. Without it, a file system can still be judged from `/proc/filesystems`; the rest are not readable. `not_in_kernel` says how the kernel was built. It never says that no file is on the disk: a module from elsewhere with that name is not seen until it is loaded.
- **Rules judge the running value.** Where the files set another one, a fact of its own names both, `sysctl_files.differences`, since an integer has no room for a remark. No rule reads it.

Rejected:

- **One list per kind** (`kernel.sysctl` with `name=value` entries, as the spec first said). A rule would match text (`matches` over every entry), with no "at least". One setting that cannot be read would make all of them unreadable, or be left out of the list, and a list without a name passes a rule about it. Every change would show as a change of the whole list. It saves 128 bytes of 4.8 KB a snapshot.
- **An object type** (`{running, configured}`, `{loaded, blocked}`): a new manifest type is a breaking contract change.
- **dpkg's file lists** to tell whether a module is on the disk: a second source for what the kernel's configuration says more directly, and also for a kernel no package brought.
- **Relaxing `ProtectKernelModules`**: the owner's decision, and not needed.

## Consequences

- Each setting has its own state, reason, history line and rule. A setting added later is a new key, so an older agent never passes it.
- 47 more facts: a stock Ubuntu host's snapshot grows from 4.0 to 4.8 KB as PostgreSQL stores it. It is written again only when a value changes.
- 46 more rules for each system: 46 more `cis_results` rows a host, and 8 hosts in an evaluation chunk instead of 13. Measured in the review of #599 with 10,001 Debian hosts, 2 shared CPUs and PostgreSQL 16:

  | | 71 rules | 117 rules |
  |---|---|---|
  | Evaluate every rule, in bulk, a host | 11.7 ms | 21.5 ms |
  | Evaluate one host after a report | 22 ms | 33 ms |
  | Summary counts, 500 hosts | 34 ms | 43 ms |
  | `cis_results` | 197 MB | 256 MB |

  The import's evaluation took 157 s with one worker, and wrote 460,046 results and about as many history rows (83 MB). A full chunk takes about 0.17 s, inside the 0.2 s it may hold its locks.
- `all` and `default` are what the facts read, so the rules' titles name the setting and say that an interface can differ. [CIS-KERNEL-IFACES](../backlog/specs/cis-kernel-ifaces.md) is to close that gap.
- [CIS-MOUNTS](../backlog/specs/cis-mounts.md) and [CIS-AUTH](../backlog/specs/cis-auth.md) can use the same shape.
