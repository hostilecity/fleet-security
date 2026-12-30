# ADR 0052: Package updates are on by default

- Status: Accepted (owner, 2026-12-30)
- Decision issue: none; the owner asked for it directly
- Requirements: `FR-3.1`, `FR-3.3`, `NFR-1`
- Amends: [ADR 0014](0014-task-trust-model.md) (which task types are on by default). Everything else in ADR 0014 stays, and so do [ADR 0015](0015-restartable-services.md), [ADR 0016](0016-package-update-policy.md) and [ADR 0018](0018-signed-agent-updates.md)

## Context

ADR 0014 turned the risky task types off on every VM until someone with root on it listed them in its configuration. So the dashboard could offer an update only for VMs that had been edited one by one.

## Decision

The owner, on 2026-12-30: "i want package update task turned on by default".

- **`apply_package_updates` is on** in every agent whose configuration has no `[tasks] enabled` list.
- **Nothing runs by itself.** An operator still starts each task, with the second factor and within the batch limits. This adds no schedule.
- **It is one named exception.** The rule stays that only `read_only` types are on by default. `restart_service` and any later type that changes a VM stay off. The server's catalog lint and the agent each name the one exception, and both refuse a catalog that switches on another.
- **A VM's own list is respected as before:** `enabled = []`, or a list without the type, keeps it off. A `[tasks]` section that is not valid still turns every task off.

## What this changes in the trust model

Before, an upgrade on a VM needed someone with root there to have allowed it. Now it does not, unless the VM opted out:

- **Whoever controls the server or its database** can start an upgrade on every such agent, at once and as often as they like. The second factor and the limit of 25 hosts are the server's own checks, so they do not hold against it.
- **Whoever holds an operator's session and the second factor** can do the same, 25 hosts at a time.

What they can start is `apt-get upgrade` from the package sources that the VM itself is configured with. They choose when, not what:

- An upgrade at a bad moment can restart services through the packages' own scripts, or break one.
- A bad or hostile package that is already in one of the VM's sources gets installed when they say so. It then runs as root and can read the agent's credential ([#666](https://github.com/hostilecity/fleet-security/issues/666), threat C11).

## What still limits it

- The task has no parameters. No package, version, source or option can be sent, and nothing is removed, downgraded or rebooted (ADR 0016).
- The distribution's archive signing, for the sources the VM has. The agent adds no check of its own.
- One task at a time on a VM, at most 60 minutes, and only on a system in the fleet profile.
- For anyone who does not control the server: the second factor, the typed number above 3 hosts, 25 hosts at most, and the audit log.
- The agent API is private (ADR 0005).
- The VM's own configuration, which the server cannot change.

## How to opt out

In `/etc/fleet-agent/config.toml` on the VM, then `fleet-agent check-config && systemctl restart fleet-agent`:

```toml
[tasks]
enabled = ["refresh_reports"]
```

An agent from before this decision accepts the same lines, so a VM can opt out **before** its agent is updated ([install-agent.md](../operations/install-agent.md#before-the-first-release-with-package-updates-on-by-default)).

**Suggested, not decided by the owner:** opt out where an unplanned upgrade is not acceptable, and perhaps on the tunnel VM (threat E1). A VM kept out gets no updates from the dashboard, so it must be patched another way, such as unattended-upgrades or by hand. That matters most for the tunnel VM, which E1 also wants patched.

## Consequences

- **An agent without a list turns the type on at the moment it is updated** to the first release with this catalog. That is wanted. Deploying the server changes nothing on any VM.
- **The installer's old comment is wrong on existing VMs.** It wrote the defaults as comments, so files from before say `# enabled = ["refresh_reports"]`. An agent update does not touch that file. A comment sets nothing, and removing the `#` turns package updates off.
- **`catalog_version` stays 1.** It says which types an agent knows, and the server offers a type only from its `since` on. Raising both would have taken the type away from agents that have it on today. Older agents have their own copy of the catalog and go on with their default. The server reads what each agent reports as on, never its own copy, so any mix of old and new agents and servers works.
- The dashboard cannot tell an agent with the old default from a VM that opted out, because agents report what is on and not why. Its texts name both.
- Rolling an agent back to an older version turns the type off again where no list is set.
