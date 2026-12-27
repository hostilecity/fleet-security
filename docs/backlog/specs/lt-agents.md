# LT-AGENTS: Simulated agents bring the hosts online, with live numbers and a summary

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Proposed**, not yet approved by the owner: [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What you get:** the first complete load test. A few hundred hosts come online, the tab shows how the server copes, and a summary stays afterwards. **This ends the first step of the milestone.**

## The agents

- `server/lib/load_test/agents.rb`: a child process in plain Ruby, without Rails. In the prototype it took 1.2 to 1.4 ms of CPU a request, 12% to 18% of a core at the copy's limit.
- **At the real fleet's current intervals,** read at the start: `agent.heartbeat_seconds`, `agent.inventory_seconds` and `tasks.poll_seconds`, else the agents' defaults (60 s, 15 min, 300 s), and 6 hours for configuration and packages.
- **Spread evenly,** with no list of hosts in memory: for each kind of request, the next host in turn is due every interval / hosts seconds.
- **As a real agent sends them:** HTTPS with a new connection for each request (the agent keeps none open between heartbeats), gzip for packages, the host's own credential, bodies from the contract's examples. The certificate is made for the test. The target is fixed to the copy on `127.0.0.1`, so it cannot be pointed at the real server.
- **At most 24 requests at once.** One that cannot be sent within 10 seconds of when it was due is dropped and counted as not answered, as a real agent moves on to its next heartbeat. It sends no retries.
- The copy's rate limit per credential stays as it is; no simulated host comes near it.
- **Not simulated:** tasks being run, agent updates, enrolling, and changes in the reports. A host's first inventory report does write a snapshot.

## The numbers

Every 2 seconds the supervisor reads the agents' counters and, every 10 seconds, the copy's database, and sends them with its check-in:

| On the page | What it is |
|---|---|
| Hosts kept online | Online hosts in the copy's own database |
| Requests answered | Requests answered with success a second, over the last minute, beside those due |
| Response time | 95th percentile over the last minute, as the agents see it |
| Disk used | The test's databases and write-ahead log, beside the free space |
| Your real server | The check-in's own response time, and real hosts online |

The page's numbers are a Turbo frame that refreshes every 2 seconds from the run's row. No history is kept but one point every 10 seconds for the chart, in the run's row, removed when the test ends.

## The summary

Kept when a test ends: hosts simulated, most hosts kept online, requests a second at that point, response time, disk used, how long it ran, who started it, why it ended. **Previous tests** lists the newest 20 of them.

## Test notes

- Specs over a fake clock: how many requests of each kind are due for a number of hosts, and what is dropped.
- The agents' bodies validate against the contract's schemas.
- Deploy CI: 300 hosts, all online within 2 minutes, none lost for 2 more, then stop and the checks of [LT-FILL](lt-fill.md).

## Open questions

None.
