# AGENT-DEPLOY: deploy agents in bulk with an apt repository and an Ansible role

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md). Decisions and the reasons: [ADR 0049](../../decisions/0049-self-hosted-install.md), "What this means for AGENT-DEPLOY".

**Approval.** The owner accepted ADR 0049 on 2026-12-28: there is no apt repository. The role can be built before SELF-HOST: it works with any server.

## Slice 1: the Ansible role

`ops/ansible/roles/fleet_agent`, for Debian 13 and Ubuntu 26.04 LTS on x86-64. On each host:

1. **An enrolled agent is there** (its config and running service): stop here. Nothing is downloaded and the API is not called.
2. **On the controller, once per run:** download binary, manifest and signature from the agent hostname, and check them with minisign and the release key the role carries, by the same rules as [install-agent.md](../../operations/install-agent.md). The version is a role variable. The host checks the binary's SHA-256 again after the copy.
3. **On the controller, per host:** find the host by hostname (`GET /hosts`). Not found: `POST /hosts`. Pending and created by this credential: `POST /hosts/:id/enrollment_token`. Anything else: fail for that host and say why.
4. **On the host:** `fleet-agent install --token-stdin`, with `--ca-file` when one is given.

- The credential needs `hosts:preregister` and `hosts:read` only. An active host is never re-enrolled by the role.
- `fleet_agent_ca_file` also updates `ca_file` on enrolled hosts when its content differs. That is how an internal authority is replaced: first a file with old and new, later the new one alone.

## Slice 2: cloud-init

- `ops/cloud-init/`: the install page's snippet as a file, with an optional `ca.pem`, plus a small script that pre-registers one VM and fills in its token.
- Any local user may be able to read a VM's metadata. The token is worth that one host, once, until it expires. The operator credential is never in it.

## Rules and edge cases

- The operator API credential stays on the controller. A VM never receives it.
- Tokens travel on standard input, never in arguments. Tasks that handle them use `no_log`.
- One owner of the agent's version: ADR 0018's channel. The role never upgrades, downgrades or restarts an enrolled agent for its version. It reports a difference.
- **Limits:** 10 writes a minute and 25 pending hosts a credential, by default. The role works in batches of at most 10 and waits for `Retry-After`. On `too_many_pending_hosts` it stops and names the setting. Hundreds of hosts take about a minute for every 10, and the guide says so.
- An interrupted run is repeated safely: a pending host gets a new token, which replaces the old one.
- Cloned VMs with one machine ID: the troubleshooting guide's steps come first.

## Tests

- In CI on Debian 13 and Ubuntu 26.04 VMs, against a real server: install, then a second run that reports no change and makes no API call.
- Interrupted between pre-registration and enrollment, then repeated.
- `429` with `Retry-After`, and the pending limit.
- A changed binary, another release's manifest and a wrong key: nothing runs on the host.
- Neither token nor credential is in the output at the highest verbosity, in process lists or in files left on the host.
- Replacing the authority keeps every agent connected.

## Open questions

- None. Question 4 of ADR 0049, leaving out an apt repository, was answered yes (owner, 2026-12-28).
