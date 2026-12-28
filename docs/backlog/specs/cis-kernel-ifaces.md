# CIS-KERNEL-IFACES: interfaces whose own kernel settings are looser than the checks

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md). Found in the review of #599.

## Scope

- [CIS-KERNEL](cis-kernel.md)'s facts read `net.ipv4.conf` and `net.ipv6.conf` for `all` and `default` only. The kernel also uses each interface's own value, and for some settings that one alone, so those rules pass on a host with an interface that forwards or checks loosely.
- One new fact lists the interfaces that are looser than the checks ask for, as `<interface> <setting>`. An empty list means that every interface was read and none is.
- One rule in each file reads it.

## Rules and edge cases

- Judge the **effective** value. How the kernel combines `all` and the interface's own is in the table of [cis-rules.md](../../operations/cis-rules.md#kernel-settings-and-modules).
- `IPv6 force_forwarding` exists in newer kernels only. A missing file is not "off" unless the kernel is known not to have it.
- Interfaces come and go: containers' `veth` ones have random names, and each would be a changed snapshot. Fold them into one entry, or leave out what a bridge owns and say so. Decide with numbers from a container host.
- systemd-networkd acts on router advertisements itself, whatever `accept_ra` says. The fact cannot show that from `/proc/sys`; say so, or read networkd's state if the unit allows it.
- An interface that disappears while it is read is left out. One that cannot be read for another reason makes the fact unreadable.
- Bound the number of interfaces read, and the entries reported.
- A forwarding host (containers, VPN, router) fails this rule as it fails the others: the remediation says when to disable it.

## Tests

- The effective value of each setting for every combination of `all` and own value, checked against a kernel in a network namespace; fixtures from both distributions; a VM scenario with networkd's `IPv4Forwarding=` on one interface.

## Open questions

None.
