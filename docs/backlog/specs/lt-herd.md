# LT-HERD: Agents as sporadic as real ones, and a thundering herd

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Asked for by the owner 2026-12-28:** agents that report "in a sporadic way, with higher potential for thundering herd in the higher number of hosts". It amends [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)).

**What the owner gets:** a load that comes in bunches as a real fleet's does, and a third choice for "Hosts come online": **All at once,** what happens after a power cut, with how long the server took to catch up.

## What an agent does

`lib/load_test/agent_loop.rb`: each host has the real agent's five loops, each with one request at a time. The numbers are those of `agent/src/retry.rs`, `agent/src/report/` and `agent/src/tasks/poller.rs`, and a spec compares them.

| | Heartbeat | Poll for tasks | Inventory | Configuration | Packages |
|---|---|---|---|---|---|
| Interval | 60 s | 5 min | 15 min | 6 h | 6 h |
| Shorter each time by | up to 10% | nothing | up to 10% | up to 10% | up to 10% |
| First one after a restart | at once | at once | within 60 s | within 10 min | within 10 min |

- The intervals are the real server's settings where it has them. An interval counts from the answer, except a poll's: that counts from when the poll began. So hosts that polled together do so again every 5 minutes, until one of their polls fails and is tried again at random.
- **Before a new configuration report** the agent asks for the fact manifest, and later only whether it has changed. Without an answer it goes by the one it has. A report that was not taken is sent again without asking.
- **Without an answer** it tries again at random within 5 seconds, then 10, 20 and so on to 5 minutes, never within one. After 401, 403 or 426 it waits about half an hour. `429 rate_limited` is waited out, and `503 overloaded` by the reports only, both with a little more at random and for at most 15 minutes. It gives up after 10 seconds without a connection and 30 without an answer.
- A report that was not taken is sent again with the same id, until it is an interval old.

## Hosts come online

- **Gradually** (default): the fleet has run for long. Each loop has a phase of its own, anywhere in its interval, so all hosts are online within one heartbeat interval. Requests bunch up by chance.
- **All at once:** every agent starts at the same moment. That is a heartbeat and a poll from every host, then the reports as the agent spreads them. Heartbeats stay bunched for some minutes, since an interval varies by only 10%.
- **Stay offline:** as before.

The random numbers come from one seed, made at the start and kept with the run (`seed`). The same seed gives the same phases, waits and changes. The times still depend on when the server answers.

## Reports with something new

| | How often a host has something new | Of its reports | Where from |
|---|---|---|---|
| Packages | 3 times a week: the next 5 of the simulated sources get their security update | 1 in 9 | [ADR 0028](../../decisions/0028-content-addressed-package-sets.md)'s model: about 3 updates a week in the base image |
| Configuration | once a week: root's sign-in over SSH is turned off, or on again | 1 in 28 | the fleet simulator's history |
| Inventory | once a day: more memory | 1 in 96 | the fleet simulator's history |

So for 1,000 hosts about 65 reports an hour are stored as snapshots, evaluated and matched. [scaling.md](../../operations/scaling.md) has no figure for this. **Left out:** the hour in which a real fleet's updates come together (06:00 with unattended-upgrades), new advisories, tasks, agent updates, enrolment, and reports that the server asks for.

## The numbers

- **One process sends for all agents,** so their requests take turns at one processor. The time that a request waits for its turns and has them is the agents', the start of its thread included, and so is the time that an answer was there before its thread got to run: the kernel says how long ago it came. The rest, to the answer, is the server's. When the whole process stood still, that time is the agents' too.
- **No request is dropped, and none waits for another** until 2,500 are open ([LT-LARGER](lt-larger.md)). So an answer that takes 2 seconds keeps no other request waiting, and one that the agents came to late is still sent.
- **The server fell behind** when it took over 2 seconds for over 1% of a minute's requests, or did not answer them. **The test's own limit** is when the agents lost over half a second for over 1%. Both can be true.
- **The time to catch up** (all at once) counts from the moment the agents start until every host was online and the last request was over that was not answered within 2 seconds of when it was due. It is known once a whole minute was answered in time with every host online. The agents' own time is in it, so it never flatters the server.
- **"Caught up" is not the end of the burst.** The agents spread their first configuration and package reports over 10 minutes, about 200 a minute at 1,000 hosts, and all polls come together every 5. A server can fall behind again, and then the page and the summary say so.
- Until then the page says "The server has not caught up yet.", or that the test reached its own limit when only the agents were late. Neither is for good. Two minutes after the start (one heartbeat interval and a minute) the server's part stays until it has caught up, which clears both. The 4 minutes for "Its limit is higher" begin after it. If it has not caught up a minute after each host should have sent a second heartbeat, and the test ends as asked, the summary says "This server did not keep up".

**What one process can do:** a request costs it about 2 ms of processor time on the 2-core machine of the measurements, so about 500 a second.

- **1,000 hosts at once** are 2,000 requests. Against a stand-in that answers at once, on the same two cores, 95% were over within 6 seconds. All of that was told to be the agents' own.
- A server that answers faster than that is measured as no faster: its time to catch up is then the agents'.
- **Above about 1,000 hosts at once** more processes are needed, so the form takes no more: with 2,000, a tenth of the requests to that stand-in were called the server's fault. [LT-LIMIT](lt-limit.md) adds them. Gradually, one process is enough for about 10,000 hosts, which send 220 requests a second.

## Measured

All at once, on 2026-12-29, on 2 cores with nothing else running. The copy had two web processes and shared the cores with its database, its jobs and the agents. Each run went on for 11 minutes after the start, one of them for 26.

| | 1,000 realistic (3 runs) | 1,000 light (2 runs) | 300 realistic (1 run) |
|---|---|---|---|
| Every host online after | 6 to 19 s | 11 to 13 s | 4 s |
| Caught up after | 29 to 42 s | 27 to 36 s | 7 s |
| 95% answered within, between the rounds of polls | 0.1 s, once up to 1.0 | 0.1 s, once up to 0.4 | 0.1 s |
| Polls due in the same second, in every round | 1,000 | 1,000 | 300 |
| 95% of these answered within, from the second round on | 6.6 to 8.5 s | 7.1 to 8.4 s | 2.0 s |
| Behind again | at every round of polls, for about a minute each | the same | never |
| Verdict | "This server did not keep up with 1,000 hosts" | the same | "All 300 hosts stayed online" |
| Memory at the most | 2.0 to 2.1 GB | 1.5 to 1.6 GB | 1.8 GB |

**The verdict at 1,000 hosts is the polls',** not the start. In the run of 26 minutes all 1,000 came in the same second in each of six rounds, since none failed. The minute's figures hold such a round for a minute, and between them the server was never behind. 1,000 requests in one second is more than two web processes on these cores answer in 2. It is what the agents of today would do to a server, and [#659](https://github.com/hostilecity/fleet-security/issues/659) changes them. The times count from when a poll was due, so the agents' own part is in them.

## Test notes

- Specs over a fake clock: every wait against the agent's own constants, phases and splays, the same again from the same seed, and whose time is whose in a stall and in a burst.
- A spec sends changed reports through the real API and jobs: a snapshot each, a CIS check that passes, findings that are gone.
- **Deploy CI:** 1,000 hosts with light data all at once. Every one comes online, the server catches up, and changed reports are stored and evaluated.

## Open questions

None.
