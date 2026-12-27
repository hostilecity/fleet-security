# LT-AGENTS: Simulated agents, live numbers and a summary

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Proposed**, not yet approved by the owner: [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What the owner gets:** the first whole test. Up to 1,000 hosts come online, the tab shows how the server copes, and a summary stays.

## The agents

- `lib/load_test/agents.rb`, plain Ruby without Rails: one process for each 10,000 active hosts.
- **At the real fleet's intervals,** spread evenly, without a list of hosts in memory: for each kind of request the next host in turn is due every interval / hosts seconds.
- **As a real agent sends them:** HTTPS with a new connection each, gzip for packages, the host's own credential, the contract's examples for its distribution. The target is fixed to `127.0.0.1`.
- **In flight at once:** the requests due in a second, at least 24.
- One not sent within 10 seconds of when it was due is dropped and counts as not answered.
- **Not simulated:** changing reports, tasks, updates and enrolment.

## The numbers

| On the page | What it is |
|---|---|
| Hosts online | Online in the copy's database, only among the hosts asked for: a host stays online for minutes after it goes quiet |
| Requests answered | A second, over the last minute, beside those due |
| Response time | 95th percentile **from when each request was due,** so waiting in the agents' own queue counts |
| Disk used | The test's folder, beside the free space |
| Your real server | How long a check-in takes ("Slow" over half a second), and real hosts online |

- **The test's own limit:** when requests went out late because every slot was taken while answers were quick, or the agents were short of CPU, the page says the test reached its own limit, and no limit is reported for the server.
- A Turbo frame reads the run's row every 2 seconds. No history is kept.
- **The summary:** hosts, whether all stayed online, requests, response time, disk, duration, who, why it ended. Light data is named in its headline. **Previous tests** lists the newest 20.

## Test notes

- Specs over a fake clock for what is due, dropped, and late by whose fault. Bodies validate against the schemas.
- **Deploy CI:** 300 hosts online within 2 minutes, none lost for 2 more, then LT-FILL's checks.

## Open questions

None.
