# LT-AGENTS: Simulated agents, live numbers and a summary

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-27:** [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What the owner gets:** the first whole test. Up to 1,000 hosts come online, the tab shows how the server copes, and a summary stays.

## Hosts come online

A choice on the start form (the owner, 2026-12-28), kept with the run (`arrival`):

- **Gradually,** the default: the agents below run.
- **All at once:** [LT-HERD](lt-herd.md).
- **Stay offline:** the filled fleet and its dashboard alone, as before this issue, with no agents, no jobs and no agent API. Nothing is measured, so the page and the summary say nothing of the server. A test from before the choice counts as this.

## The agents

- `lib/load_test/agents.rb`, plain Ruby without Rails: one process, enough for 10,000 active hosts. LT-LIMIT adds more.
- **At the real fleet's intervals,** as sporadic as real agents: [LT-HERD](lt-herd.md) says when each sends, and replaced the even spread that this issue began with.
- **As a real agent sends them:** HTTPS with a new connection each, gzip for packages, the host's own credential, and the bodies that the fill wrote for its distribution ([LT-FILL](lt-fill.md#what-the-simulated-hosts-are-like)). The target is fixed to `127.0.0.1`, where the copy listens with an RSA certificate made for each test.
- **The copy's jobs run too,** with the real server's processes and threads, and its liveness thresholds and intervals.
- **None waits for another:** as many requests are open at once as are due, up to 2,500 ([LT-LARGER](lt-larger.md)).
- **Not simulated:** tasks, updates and enrolment.

## The numbers

| On the page | What it is |
|---|---|
| Hosts online | Online in the copy's database, only among the hosts asked for: a host stays online for minutes after it goes quiet |
| Requests answered | A second, over the last minute, beside those due |
| Response time | 95th percentile **from when each request was due,** so waiting in the agents' own queue counts |
| Disk used | The test's folder, beside the free space |
| Your real server | How long a check-in takes ("Slow" over half a second), and real hosts online |

- **The server fell behind** when it took over 2 seconds for over 1% of a minute's requests, or did not answer them. A request that still waits counts as soon as it is over the 2 seconds, so a stall is seen within a few seconds, also just before Stop.
- **The test's own limit:** when the agents lost over half a second for over 1% of a minute's requests. A server that stalls never causes that. How the two are told apart is in [LT-HERD](lt-herd.md#the-numbers). When both were seen in a test, the page says that the server did not keep up.
- **Both count from a minute after every host was online,** and then for good. Before that the page says "Still measuring." If not every host is online a minute after each should have sent a heartbeat, both count from then, and the server is not keeping up.
- **The agents' figures come together** or the check-in is refused. One that the last minute does not have is not shown: no response time when nothing was answered.
- A Turbo frame reads the run's row every 2 seconds. No history is kept.
- **The summary:** "All 300 hosts stayed online" only if none was lost, no minute fell behind, the agents were on time, the last 4 minutes were measured with every host online and without a break of over 30 seconds (the hold of [LT-LIMIT](lt-limit.md)), and the operator or the time limit ended the test. The live page says "Its limit is higher" after the same 4 minutes. After any other end, or a shorter test, it says "Limit not found" and why. It has hosts, whether all stayed online, requests, response time, disk, duration, who, why it ended. Light data is named in its headline. **Previous tests** lists the newest 20.

## Test notes

- Specs over a fake clock for what is due, and late by whose fault. Bodies validate against the schemas.
- **Deploy CI:** 300 hosts online within 2 minutes, none lost for 2 more, then LT-FILL's checks. 50 that stay offline: no agent and no job process, and every host offline.

## Open questions

None.
