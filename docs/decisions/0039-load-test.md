# ADR 0039: A load test that runs a simulated copy of the server beside the real one

- Status: Proposed
- Decision issue: DEC-39
- Requirements: `FR-S.8`, `FR-S.3`, `FR-S.4`, `NFR-3`, `NFR-4`, `AC-5.1` to `AC-5.6`
- Builds on: [ADR 0019](0019-scale-direction.md) (scale direction), [ADR 0025](0025-first-scale-step.md) (an optional second container), [ADR 0026](0026-dashboard-summaries-and-keyset-pages.md), [ADR 0027](0027-time-partitioned-history.md), [ADR 0031](0031-second-scale-step-readiness.md)

## Context

The owner asked (2026-12-27) for a load test, started and stopped from its own tab in the dashboard, that simulates large numbers of active hosts: a few hundred at first, a million in the end. It cleans up after itself, and a dashboard shows the simulated fleet.

The owner decided two things the same day:

1. **A separate copy.** Start creates temporary databases and a second full dashboard, opened from the Load test tab. Stop deletes it all. The real fleet, its audit log and its backups stay untouched.
2. **This server, with limits** on CPU, memory and disk, and an automatic stop. It shows up to a million hosts if the disk allows, but only as many active as the server can serve.

On seeing this design, the owner added (2026-12-27):

3. "just put a warning on the fleet load test screen if the server isnt scaled right for the test".
4. The server can be made as large as the tests need.

What makes this hard is the shared machine. The real server, its PostgreSQL and the owner's other apps run on it, and the database does much of the work, so limits on an app container alone would not limit the test.

A throwaway prototype was built to test the risky parts. Its results are in [Measurements](#measurements).

## Decision

### Two containers of its own, on a network of its own

With the variable `FLEET_LOAD_TEST` set to `true`, each deploy starts two more containers:

| Container | Image | What it runs |
|---|---|---|
| `fleet-cmdb-loadtest` | the app's, same commit | Idle: a small supervisor in plain Ruby. During a test, also a copy of the web server, its job workers and the simulated agents, as child processes |
| `fleet-cmdb-loadtest-db` | the PostgreSQL image backups use (`FLEET_BACKUP_PG_IMAGE`) | A PostgreSQL server only for the test |

- **An internal Docker network,** `fleet-cmdb_loadtest`, holds the two and the app container (with `FLEET_JOBS_CONTAINER`, the jobs container stays out). It has no route to the internet and none to the real PostgreSQL, and neither container publishes a port.
- **No production secret.** The deploy makes a random token and a random database password for the two containers. They get no `DATABASE_PASSWORD`, session key, encryption key, Google client, Sentry DSN or certificate, and not the storage volume.
- **Limits.** Together they may use all of the server's cores but half of one (two thirds the copy, one third its database), at a low priority, so the real server goes first when both want CPU. They may use half of the server's memory, but at least 3 GB and at most 8 GB (two thirds and one third), with no swap. Both follow the server's size at each deploy, so there is nothing to set after a resize. `FLEET_LOAD_TEST_CPUS` and `FLEET_LOAD_TEST_MEMORY_MB` override them.
- **The web app never gets the Docker socket.** It asks for a test; the supervisor, already running, does the work.

**Why a PostgreSQL server of its own,** and not temporary databases on the real one:

| | On the real PostgreSQL | On its own |
|---|---|---|
| CPU and memory limits | Do not cover the database | Cover everything the test runs |
| Connections | 28 to 33 more, beside 57 planned of 100 | None of the real server's |
| Reaching real data | The network and a role on the same server | No route and no password |
| Dropping the wrong database | Prevented by role ownership, or with the role `cmdb` only by careful code | The real databases are not on that server |
| Write-ahead log, crash recovery | Shared: a full log stops the real database too | Its own |
| Free disk space | Not visible without a superuser | Read from its volume |
| Set-up | The owner runs a superuser step and adds a password secret | Nothing |
| Idle memory | None | About 22 MB, and up to about 150 MB after a test (estimate) |

Both still share the disk; see [What the limits do not cover](#what-the-limits-do-not-cover).

### The supervisor asks, the server answers

The supervisor checks in with the real server every few seconds, over HTTP on the internal network, with its token. It sends how the test is going and gets back what it should be doing. So it never reads the real database, and the real server never has to reach in to start or stop anything.

- **The endpoint** answers only on the app container's plain HTTP port, which is not published, and only with the token. It is a `404` everywhere else, and when load testing is off.
- **Losing touch means stop.** If no check-in succeeds for 30 seconds, the supervisor ends the test and cleans up. That covers a stopped app, a restore, and a real server too busy to answer.
- **The check-in's own response time** is the measure of how the real server is doing, since it waits in the same queue as real agents' requests.

### A test, from start to clean-up

1. **Check.** Start works out the disk the test needs and refuses if it would leave less than the reserve (10 GB, or a tenth of the disk if that is more), or if the server has under 4 GB of memory available. Anything else the server is short of is a warning, not a refusal ([below](#is-the-server-large-enough)).
2. **Set up.** The supervisor creates the test's four databases, migrates them, and fills them from template hosts built through the real API and jobs, in batches of at most 10,000 hosts. The copying is the scale benchmark's (`script/benchmark/seed.rb`), moved to where both can use it. Hosts start as offline.
3. **Run.** The copy starts with the real server's process and thread settings, so a change to those can be tested. Simulated agents then send real requests, over HTTPS, a new connection each, at the real fleet's current intervals.
4. **Find the limit.** The number of active hosts grows by a quarter a minute from 500, or starts at the full number for smaller tests. A step fails when under 99% of its requests are answered within 10 seconds of when they were due, or under 99% of its hosts are online in the copy's own database. The test then goes back to the last number that held, checks it for four minutes, and stays there.
5. **Stop.** By the operator, the time limit (30 minutes, 1 hour or 4 hours; 1 hour by default), or automatically. The supervisor ends the child processes and drops the databases.

**Clean-up never depends on a clean end.** At its start the supervisor drops every database on its server that a test made, and each deploy removes the test's volume and makes a new one. If a clean-up fails, the tab says so, offers to try again, and allows no new test until it succeeds.

### Is the server large enough?

Before Start, one box on the tab warns when the server is small for the chosen hosts and data. It names what is short, what the server has and about what the test needs. It changes with the choices.

**A warning, not a refusal,** for processor cores and memory: with too little, the test runs and finds a lower limit. Two things still refuse a start, because they could harm the real server:

- **Disk,** as above.
- **Under 4 GB of memory available now.** 3 GB is the least the prototype ran in, and so the least a test is given. The other 1 GB keeps the server clear of the automatic stop's 512 MB. With less, the kernel could end one of the real server's own processes. This is what is free, not the server's size: other apps count.

**What a test needs is an estimate,** from [the measurements](#measurements):

| | Worked out as | 10,000 hosts, all active | 1,000,000 hosts |
|---|---|---|---|
| Cores | hosts / 3,500, plus the half core tests leave alone, rounded up. 2 cores kept 7,000 active | about 4 | no figure (below) |
| Memory of the test | 2.5 GB, plus 0.3 GB for each web process it needs (hosts / 4,000, at most one a core), plus 0.15 GB for each 100,000 hosts | 3.4 GB | about 6 GB, on 8 cores |
| Memory of the server | twice that, since a test gets half, rounded up to a multiple of 4 | about 8 GB | about 16 GB |
| Disk | [LT-FILL](../backlog/specs/lt-fill.md)'s estimate, plus the reserve | 11 GB, light | 43 GB, light |

- **Only 2 cores were measured.** More cores are a straight line from there, and the memory figures come from the sizes of a few processes and tables. So the page says "about", and rounds.
- **Above 50,000 active hosts there is no core count.** The line would say about 30 cores for 100,000 and about 290 for a million. That is far past anything measured, and past where the [scaling guide](../operations/scaling.md) spreads the work over several servers. The page says that no single server is expected to keep that many active, and about how many this one should.
- **The server's settings count too.** One web process kept about 4,000 hosts active, and more cores do not change that. When the cores suffice but `WEB_CONCURRENCY` is too low, the box says so. Without this, a server with 8 cores and the default settings would find 4,000 with no warning.
- **Its own results come first.** Once a test has found a limit on a server of this size and with these settings, the box gives that number and its date instead of the estimate.

**Where the server's figures come from.** The supervisor reads them and sends them with its check-in: the cores from the processors its container sees (a `--cpus` limit does not hide any), the total and available memory from `/proc/meminfo`, which in Docker is the server's and not the container's, and the disk from the test's volume.

**After a resize without a deploy** the containers keep the limits they were started with. The deploy tells the supervisor the size it worked from, so the tab can see the difference:

- **Larger:** tests run as before, within the old limits. The box says to run the Deploy workflow, and works with the old limits until then.
- **Smaller:** Start waits for a deploy, since the old memory limit may be more than the server can now spare.

### The automatic stop

A test stops by itself when:

- the real server takes over a second to answer a check-in three times in a row, or does not answer for 30 seconds;
- a check of the real server's `/health` that was fine at the start is failing (its backup's age excepted);
- at least 2 real hosts, and at least 5% of those online at the start, are no longer online;
- free disk space falls under the reserve, or the test has used 1.5 times its estimate;
- the server has under 512 MB of memory available;
- one of the test's own processes ends unexpectedly.

The tab says which it was, with the time and the figure.

### The simulated dashboard

It is at `/load-test/fleet`, on the dashboard's own hostname and behind the usual sign-in. The real server passes each request on to the copy. So it needs no new hostname, certificate or sign-in setup.

- **Read-only.** Only GET and HEAD are passed on, and the copy refuses anything else itself. Pages that only start an action are not there, and no page shows a button for one.
- **A banner on every page** says the fleet is simulated, and links back to the tab.
- **No cookies either way.** The operator's session cookie is never sent to the copy, and the copy cannot set one. Only a fixed list of response headers comes back, the copy's Content Security Policy among them, and redirects only within `/load-test/fleet`.
- **It refreshes itself every 10 seconds** instead of using live updates. The prototype's live updates did work through the real server, but each open page held a connection and two threads there. A timer is simpler, ends with the test, and costs the busy copy less.
- **It cannot tie up the real server.** One request at a time per web process is passed on, for at most 5 seconds. Otherwise the page says the simulated fleet is busy and tries again. The default server has three request threads, which agents need.

### What is kept

One row per test in the real database: settings, who started and stopped it, times, the most hosts kept online, requests asked and answered, response time, disk used, and why it ended. Start and stop are in the audit log, with the operator or the system as actor. Nothing else.

## Honest numbers

- **A million agents** send about 21,200 requests a second on today's default intervals: 60 heartbeats, 12 task polls and 4 inventory reports an hour each, and a config and a package report every 6 hours. The 51,000 a second of the scale assessment assumed a task poll every 30 seconds; the server has asked for 300 since #190.
- **"Online" alone flatters.** In the prototype the copy counted all 8,000 hosts online while it answered only 92% of their requests, because a host stays online for 3 minutes after a heartbeat. So a step also needs its requests answered.
- **Short steps flatter too.** 10,000 hosts held for 45 seconds (9,000 had not, just before), but 8,000 did not hold for 4 minutes. So the limit is checked for four minutes before it is shown.
- **The agents' own cost is shown as part of the test.** They share its CPU limit, so the real server alone could serve somewhat more.

## Measurements

Measured on 2026-12-27 with a prototype since deleted: 2 CPUs shared by everything, 7 GB of memory, PostgreSQL 16, Ruby 3.3 without jemalloc, `main` at 522a4eed. One run of each unless said otherwise, so read them as rough. Docker was not available: the limits were applied with the same kernel controls (CPU weight 51 of 1024, 1.5 CPUs, 3 GB), and the network isolation, the volume's free space and what a container sees of the server's size are **not tested**.

**Filling and dropping.** Light data is each host's current state, its CIS results and one round of history, with findings on the first 100 hosts only. Realistic data adds about 4,450 findings a host and a full retention window of history.

| Hosts | Data | Set-up time | Disk | Drop |
|---|---|---|---|---|
| 300 | Light | 11 s | 89 MB | 0.6 s |
| 300 | Realistic | 30 s | 555 MB | 0.7 s |
| 10,000 | Light | 28 s | 399 MB | 0.8 s |
| 10,000 | Realistic | 22 minutes | 15.6 GB | 4.6 s |
| 100,000 | Light | 2.4 minutes | 3.2 GB | 1.0 s |
| 1,000,000 | Light | *about 25 minutes (estimate)* | *about 32 GB (estimate)* | *seconds (estimate)* |
| 100,000 | Realistic | *about 4 hours (estimate)* | *about 155 GB (estimate)* | |
| 1,000,000 | Realistic | *not practical* | *about 1.5 TB (estimate)* | |

- The estimates are straight lines from the largest size measured. The database's share of the CPU limit would make set-up slower.
- With the database's triggers on (and on the real server's settings), 10,000 light hosts took 630 s to fill instead of 25 s. The fill turns them off and rebuilds the summaries after, as the benchmark can.
- The realistic 10,000 wrote 105 GB of write-ahead log. With settings that are safe only for data nobody needs (`fsync` and `full_page_writes` off, `wal_level=minimal`), a 3,000-host fill wrote 8.9 GB, under a third as much per host. They are for the fill; the run turns `fsync` and full-page writes back on, so its numbers are the real server's.

**Hosts kept active on 2 CPUs,** with the copy, its jobs, its database and the agents all sharing them, over 4 minutes:

| Web processes | Kept up | Fell behind |
|---|---|---|
| 1 (the default) | about 4,000 hosts, 84 requests a second (99.4% answered in time) | 6,000 (45 s run) |
| 2 | 7,000 hosts, 148 a second, 95% within 214 ms | 8,000 (92% answered in time) |

**The agents' share of the CPU,** written in Ruby without Rails: 12% to 18% of one core at 84 to 156 requests a second, 1.2 to 1.4 ms a request. Most of that is the HTTPS connection: over plain, kept-open connections it was 2%. So Ruby is enough, and a second language would save little.

**What a test does to a second app** on the same machine (20 small transactions a second), and to the real fleet page. One 60-second run each:

| | Second app: p50, p95, longest | Fleet page: p50, p95 |
|---|---|---|
| Nothing else running | 2, 3, 10 ms | 102, 138 ms |
| Filling, on the same PostgreSQL, no limits | 4, 13, 152 ms | 113, 171 ms |
| Filling, own PostgreSQL, low priority | 2, 13, 154 ms | 95, 116 ms |
| 9,000 hosts active, on the same PostgreSQL, no limits | 3, 7, 190 ms | 148, 185 ms |
| 9,000 hosts active, own PostgreSQL, low priority | 1, 4, 10 ms | 99, 124 ms |

The rows compared differ in two things at once, the PostgreSQL server and the priority, so they show this design against its alternative, not which of the two helps.

**Other costs.** The copy used 28 to 33 connections and about 1.3 GB of memory with two web processes (shared pages counted more than once). The idle supervisor needs about 25 MB and its idle PostgreSQL about 22 MB.

**The sub-path.** 16 pages loaded with their assets under `/load-test/fleet` through the real server, in a real browser with the Content Security Policy on, and the menu, a sort link, the search form and a live update worked. The only address outside the path, apart from the way back, was the favicon's. No page redirected, so redirects are **not tested**.

## What the limits do not cover

- **The disk's speed.** The table shows it: while a test fills, a second app's slowest requests take over ten times as long, own PostgreSQL or not, and the throwaway settings did not change that (p95 11 ms, longest 120 ms). Docker can limit disk speed only per named device, which the deploy does not know. The fill therefore pauses between batches and checks the real server before each.
- **The disk's size.** Docker's standard storage has no size limit, so this is a check before the start and a watch every few seconds, not a wall. The reserve is sized for that: at the fastest rate measured, about 100 MB a second with the log, 10 GB lasts well over a minute.
- **A backup during a test** runs at normal priority and is not touched, but both use the disk. Nothing of the test is in it. Start refuses nothing at backup time; the automatic stop covers it.
- **A deploy ends a running test,** before the app is replaced. The test's row says so.

## Alternatives rejected

- **Temporary databases on the real PostgreSQL, as the role `cmdb`.** `cmdb` owns the real databases, so one wrong name in a drop loses them, and the copy would hold their password.
- **The same, as a role of its own.** Safer: in the prototype that role could neither drop a real database nor read a real table. But the limits still do not cover PostgreSQL, the owner needs a superuser step, and `DROP DATABASE … WITH (FORCE)` was refused once because the role may not end another role's process (most likely PostgreSQL's own autovacuum), so clean-up can fail for no fault of its own.
- **The test inside the app container.** No separate limits, and its processes could read the production secrets.
- **The app starts containers itself.** That needs the Docker socket, which is root on the server.
- **A second hostname for the simulated dashboard.** It needs DNS, a tunnel route, an Access policy and a Google redirect address.
- **Live updates through the real server.** See above; possible, and not worth its cost.
- **Every host sending from the start.** With a million, each would get one request in hundreds and all would go offline, so the test would show nothing.
- **A load generator in Go or Rust, or an existing tool.** It adds a build or a dependency to the image to save a few percent of a core.
- **A test on another machine.** The owner decided on this server.

## Consequences

- The feature is off by default, and then nothing is started. On, it costs about 50 MB of memory while idle.
- The production image gains the example reports the fill uses (`docs/api/examples`), and the seeding code runs in production mode for the first time. It refuses any database but the test's own server.
- The numbers are for this server while it also does its real work and simulates the agents. They are a floor for what a dedicated server would do.
- Finding the limit needs real time: about 12 minutes of growth to reach 7,000 hosts.
- Deploy CI has to run a short test end to end, since the prototype could not test Docker's part.
- Built by the eight issues of the milestone "Load testing", [LT-CONTAINERS](../backlog/specs/lt-containers.md) to [LT-MILLION](../backlog/specs/lt-million.md).
