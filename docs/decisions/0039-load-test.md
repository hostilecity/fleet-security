# ADR 0039: A load test that runs a simulated copy of the server beside the real one

- Status: Accepted (approved by the owner, 2026-12-27, through the lead; PR #534)
- Decision issue: DEC-39
- Requirements: `FR-S.8`, `FR-S.3`, `FR-S.4`, `NFR-3`, `NFR-4`, `AC-5.1` to `AC-5.6`
- Amended: 2026-12-28 ([Amendment 1](#amendment-1-sporadic-agents-and-all-hosts-at-once-2026-12-28)), asked for by the owner
- Builds on: [ADR 0019](0019-scale-direction.md), [ADR 0025](0025-first-scale-step.md) (an optional second container), [ADR 0026](0026-dashboard-summaries-and-keyset-pages.md)

## Context

The owner asked (2026-12-27) for a load test, started and stopped from its own tab in the dashboard, that simulates large numbers of active hosts: a few hundred at first, a million in the end. It cleans up after itself, and a dashboard shows the simulated fleet. The owner decided:

1. **A separate copy.** Start creates temporary databases and a second full dashboard, opened from the tab. Stop deletes it all. The real fleet, its audit log and its backups stay untouched.
2. **This server, with limits** on CPU, memory and disk, and an automatic stop. It shows up to a million hosts if the disk allows, but only as many active as the server can serve.
3. "just put a warning on the fleet load test screen if the server isnt scaled right for the test".
4. The server can be made as large as the tests need.

On 2026-12-27 the owner approved this design with its screens and wording, and with it these points:

- a PostgreSQL server just for the test, inside its container, and not the existing one;
- one GitHub variable and a deploy turn load testing on;
- the simulated dashboard is read-only and has no Settings;
- it refreshes every 10 seconds, not at once;
- the default limits: all cores but half of one, half of the memory (3 to 8 GB), and 10 GB or a tenth of the disk kept free;
- the warning also says when the server's settings, and not its size, hold it back.

One text came after the approval, "Not updated since 14:05 UTC" on a simulated page whose refresh failed. The owner sees it with the issue that builds it ([LT-SIM-DASH](../backlog/specs/lt-sim-dash.md)).

The hard part is the shared machine: the real server, its PostgreSQL and the owner's other apps run on it, and the database does much of the work. A throwaway prototype tested the risky parts ([Measurements](#measurements)).

## Decision

### One container, with everything of the test in it

With the variable `FLEET_LOAD_TEST` set to `true`, each deploy starts one more container, `fleet-cmdb-loadtest`. Idle, it runs a small supervisor in plain Ruby. During a test, the supervisor also runs, as its child processes, a PostgreSQL server, a copy of the web server and its job workers, and the simulated agents.

- **One limit covers all of it.** All of the server's cores but half of one, at a low priority, so the real server goes first. Half of the server's memory, from 3 to 8 GB, with no swap. Both follow the server's size at each deploy. When the server runs out of memory, the kernel ends the test's processes first.
- **All its data is in one folder of the container's own,** the database included. The volumes hold only the sockets. So the clean-up can delete that whole folder and can reach nothing else.
- **No network at all** (`--network none`), on every Docker version. It and the app talk through two Unix sockets in two small shared volumes in memory, each writable on one side only. Over its socket the test can reach one path of the app, and nothing else: not the real PostgreSQL, the internet, or the server's own services.
- **No production secret,** and no token: nobody else can open the sockets. It gets placeholders where the app insists on a value.
- **Its image** is the app's with a PostgreSQL server added, 265 MB more (measured in Deploy CI), built only when load testing is on, with older ones removed. The app's own image does not change.
- **It can never keep the real server from starting.** If the socket cannot be opened, the server starts without it, and only load testing is off.
- **The web app never gets the Docker socket.** It asks for a test; the supervisor does the work.

**Why not the existing PostgreSQL.** The limits would not cover it, a full write-ahead log would stop the real database too, the test would need about 30 of its connections and a password for it, and the owner would have a superuser step to do. Dropping the wrong database would be prevented only by care or by role ownership.

### The supervisor asks, the server answers

The supervisor checks in with the real server every few seconds, over the app's socket. It says how the test is going and is told what to do. It never reads the real database.

- **Losing touch means stop.** With no answer for 30 seconds, it ends the test and cleans up. That covers a stopped app, a restore, a rollback, and a real server too busy to answer.
- **How long the answer takes** is the measure of how the real server is doing, since the check-in waits in the same queue as real agents.

### A test, from start to clean-up

1. **Check.** Start is refused when the disk would be left with less than the reserve (10 GB, or a tenth of the disk if that is more), or when the server has less memory free than the test needs, plus 1 GB.
2. **Set up.** The supervisor starts PostgreSQL in an empty folder and fills it by copying template hosts, built through the real API and jobs, in batches of about a second, each followed by a pause: a quarter as long while the real server answers fast, as long when it does not, and four times as long while it is slow (the owner, 2026-12-29; before, at least as long as the batch). The copying is the scale benchmark's (`lib/load_test/host_copies.rb`). Half of the hosts are Ubuntu. All start offline.
3. **Run.** The copy uses the real server's process, thread and liveness settings. Simulated agents send real requests over HTTPS, a new connection each, at the real fleet's current intervals.
4. **Find the limit** ([below](#finding-the-limit)).
5. **Stop,** by the operator, automatically, or by the time limit: 1 hour, or 4, counted from the end of the set-up. A set-up may take as long as it needs, and ends the test when it gets no further for 10 minutes ([#655](https://github.com/hostilecity/fleet-security/issues/655); before, after twice its estimate, which stopped a server that was only slow).
6. **Clean up.** The supervisor exits, which ends every process in the container. Docker starts it again, and it deletes the folder before anything else, in a few seconds. That is the only way anything is removed. It needs no database to be running, and a crash, a reboot, a power cut and a full disk end the same way.

**A deploy** removes the container before it builds anything, so a test's disk is free for the build.

### The automatic stop

A test stops by itself, and the tab says why, when:

- the real server takes over a second to answer three times in a row, or does not answer for 30 seconds;
- its database, its every-minute jobs or its live updates fail in `/health` and did not at the start;
- at least 2 real hosts, and at least 5% of those online at the start, are no longer online;
- the free disk falls under the reserve, or the test uses 1.5 times its estimate;
- the server has under 512 MB of memory available;
- one of the test's own processes ends, or the disk does not answer.

A supervisor that hangs is ended by a watchdog within 30 seconds, and the test with it.

It is there from the first test an operator can start.

### Finding the limit

- The number of active hosts grows by half at each step, from 500. The added hosts go first. A step lasts as long as the heartbeat interval plus 30 seconds.
- **A step holds** when 99% of its requests are answered within 2 seconds of when they were due, 99% of its hosts are online, and no background job has waited for a minute. At 5 seconds, a server that was slowly falling behind still passed.
- **A step that fails is tried once more.** Hosts that just came online cost more for a minute: 5,697 failed when 1,900 of them were new, and held right after.
- After a step that fails twice, three more halve the gap. The highest number that held is then kept for 4 minutes, or two steps if that is longer. If that fails, it takes a tenth off and checks again.
- **The result is within about 10% of the real limit,** and the page rounds it down: "about 5,400". Near the limit, the same number can hold once and fail once. On 2 cores the search takes about half an hour, and longer with a longer heartbeat interval: over 2 minutes only the 4 hours are offered, and over 10 minutes no test.
- If the agents themselves could not send on time, the page says the test reached its own limit, not the server's.

### The simulated dashboard

At `/load-test/fleet` on the dashboard's own hostname, behind the usual sign-in. The real server passes each request on. So it needs no new hostname, certificate or sign-in set-up.

- **Read-only, without Settings.** Only GET is passed on. Pages that only change something are not there, and no page shows a button for one. Every page has a banner.
- **The real server writes the page.** It takes from the copy only a status and the content of the main part, filtered by a list of what may pass, and writes the document, the banner, the menu and the security headers itself. They allow one script, its own, which updates the page in place every 10 seconds, so focus and scroll position stay. If that fails, the page says since when it is old. Nothing the copy sends can run as the operator or make the browser ask for anything. No cookie passes either way.
- **It cannot tie up the real server:** one request at a time per web process, 5 seconds in all, and a size limit. One more may wait for 2 seconds.

### Is the server large enough?

One box before Start warns when the server is small for the chosen hosts and data. It names what is short, what the server has, and about what the test needs. **It warns and does not refuse:** with too little, the test finds a lower limit. Only the two checks above refuse, since they protect the real server.

| | Worked out as | 10,000 hosts |
|---|---|---|
| Cores | hosts / 3,500, plus the half core tests leave alone, rounded up | about 4 |
| Memory of the test | 2.5 GB, plus 0.3 GB for each web process it needs, plus 0.15 GB for each 100,000 hosts, at most 8 GB | 3.4 GB |
| Memory of the server | twice that, rounded up to a multiple of 4 | about 8 GB |
| Disk | 1 GB, plus 32 KB a host (light) or 1.7 MB (realistic; 2 until 2026-12-29) | 1.3 GB, or 18 GB |

- **These are estimates from one server with 2 cores.** The page says "about" or "perhaps". Once a test has found a limit on a server of this size and settings, that number replaces them.
- **Above 50,000 active hosts there is no core count.** A straight line would say about 30 cores for 100,000 and 290 for a million, far past anything measured. The page says that no single server is expected to keep that many active.
- **The settings count too.** One web process keeps about 3,500 hosts active, however many cores there are. The box says so when `WEB_CONCURRENCY` is what is short.
- **The figures are the server's own,** read by the supervisor: a container's limits hide neither the cores nor the memory from it.
- **After a resize** the container keeps its old limits until the next deploy. The box says so, and Start waits for that deploy.

### What is kept

One row per test in the real database, with its settings, who started and stopped it, the limit found and why it ended, and the audit entries for start and stop. A backup taken during a test holds that row. After a restore it is closed as interrupted, never started.

## What the numbers mean

They are an estimate for this server under a steady fleet. They are neither a floor nor a ceiling:

- **Higher than a real fleet's:** no advisories arrive, and no tasks, updates or enrolments run. With light data the tables are small. The test's PostgreSQL serves nothing else, and has its own version and settings.
- **Lower:** the agents share the test's CPU limit, and the real server keeps half a core and goes first.

A million agents would send about 21,200 requests a second on today's default intervals.

## Measurements

On 2026-12-27, with a prototype since deleted: 2 CPUs, 8 GB of memory, PostgreSQL 16, Ruby 3.3 without jemalloc. One run of each, so they are rough.

**Set-up,** in one container held to 1.5 CPUs unless noted:

| Hosts | Data | Time | Disk |
|---|---|---|---|
| 300 | Realistic | 32 s | 0.6 GB, 1.6 with the log |
| 10,000 | Realistic | 22 minutes (2 CPUs, Debian only) | 15.6 GB |
| 100,000 | Light | 2.5 minutes | 3.2 GB, 4.1 with the log |
| 1,000,000 | Light | *about 25 minutes (estimate)* | *about 33 GB (estimate)* |
| 1,000,000 | Realistic | *not practical* | *over 1.5 TB (estimate)* |

These are without pauses. With them, set-up took about twice as long, and takes about a quarter longer since 2026-12-29.

**Hosts kept active for 4 minutes,** in one container held to 1.5 CPUs, with the copy, its jobs, its database and the agents in it, 100,000 hosts of light data, half of them Ubuntu:

| Web processes | Held | Did not hold |
|---|---|---|
| 1 (the default) | 3,500 hosts, 74 requests a second, 95% within 99 ms | 4,000: 96.6% within 2 seconds |
| 2 | 5,459 hosts, 116 a second, 95% within 345 ms | 6,765. Around 6,000 it held once and failed once |

Times count from when a request was due. Nothing else used the machine: under 0.05 of a CPU outside the container, load average 2 to 6. Earlier figures of this pull request (7,000 hosts, and about 5,000) were taken without the limit, or while other work ran, and are withdrawn.

**Other results**

- **The agents** used 1.5 to 1.9 ms of CPU a request, most of it for HTTPS: about a fifth of a core at 5,459 hosts. So Ruby is enough.
- **Memory:** the test's processes held 1.1 GB with two web processes; the rest of what it used was file cache. The idle supervisor needs about 25 MB.
- **A second app on the machine** answered its slowest request in 10 ms normally, and in about 150 ms while a test was filling, on the real PostgreSQL or on its own. While a test ran, it was 190 ms on the real PostgreSQL without limits and 10 ms with this design's.
- **Without a network,** in Docker 24.0.7 and 29.9: the container had only its loopback, and nothing outside it answered. Over the socket, every path but the check-in was a `404`, and neither side could write to the other's volume. With the real Puma settings the app started with the socket's folder missing, owned by root, full, or with something in the way.
- **A full disk:** with its write-ahead log out of space, PostgreSQL stopped with a PANIC and did not start again. Deleting the folder freed the disk, and a new server started in it. The same after the container was killed, and after the supervisor exited during an insert of 40 million rows: 2 seconds later no process, no folder and no shared memory was left.
- **The dashboard without its JavaScript:** 13 pages, the menu, sorting and the search form worked in a browser under a policy that allows only the reload script. Focus, scroll position, selected text, open sections and typed text survived the refreshes. A page made to attack ran nothing and could send no form elsewhere.
- **Pauses during the set-up** help a little: of 1,500 small requests of a second app, 0 to 10 took over 50 ms, against 7 to 13 without them. The longest were 48 to 181 ms against 72 to 263. This was a plain insert into a table with four indexes, in 75-second runs.
- **Shorter pauses** (2026-12-29): the same number of requests of a second app during a realistic set-up at the container's low priority, each a new connection, a read and a write to another PostgreSQL. None took over 50 ms, in any run.

  | | 95% within | The longest |
  |---|---|---|
  | 2 cores, no set-up | 7 ms | 12 ms |
  | 2 cores, pauses of a quarter (two runs) | 7 and 8 ms | 19 and 20 ms |
  | 2 cores, pauses as long as the batch | 7 ms | 18 ms |
  | 1 core, no set-up | 6 ms | 11 ms |
  | 1 core, pauses of a quarter (two runs) | 8 ms | 9 and 13 ms |
  | 1 core, pauses as long as the batch (two runs) | 6 and 7 ms | 10 and 22 ms |

**Not tested:** more than 2 cores, PostgreSQL 17, Debian 13's own Docker (26.1), a deploy from start to end, and the kernel's choice when memory runs out.

## What the limits do not cover

- **The disk's speed.** The set-up writes hard, and the owner's other apps feel it. The pauses make that rarer and do not end it. The automatic stop is the backstop. Docker can limit disk speed only for a named device, which the deploy does not know.
- **The disk's size.** It is checked before the start and watched every 2 seconds. At the fastest rate measured, about 100 MB a second, the reserve lasts over a minute.

## Alternatives rejected

- **Temporary databases on the real PostgreSQL:** see above.
- **Two containers, one for the database:** Docker cannot give two containers one shared limit without a systemd slice that root sets up. Two fixed parts waste what one leaves, and a second container needs a password and its own clean-up.
- **An internal Docker network:** the server's own services answer on its gateway address. Docker 28 can close that, but 24.0.7 accepts the option and ignores it, and Debian 13's own Docker is older than 28 too.
- **The test inside the app container:** no separate limits, and its processes could read the production secrets.
- **The app starts containers itself:** that needs the Docker socket, which is root on the server.
- **A second hostname:** it needs DNS, a tunnel route, an Access policy and a Google redirect address.
- **Live updates in the simulated dashboard:** they worked in the prototype, but each open page held a connection and two threads on the real server, and the copy would choose what runs in the operator's browser.
- **Every host sending from the start:** a million would each get one request in hundreds, and all would go offline.

## Consequences

- Off by default. On, it costs about 25 MB of memory and 265 MB of disk.
- The benchmark's seeding code runs in production mode for the first time. It refuses any database but the test's own.
- A rollback to a commit from before this feature leaves the idle container in place, with no test data. `upgrades.md` has the one command that removes it.
- **Two issues of [ADR 0040](0040-self-hosted-enterprise.md) look alike and stay apart:** UX-DEMO (#546) seeds a small believable fleet on a developer's machine to look at, and OPS-SCALE (#583) publishes figures and a tested layout with several servers. The load test finds the limit of the server it runs on. OPS-SCALE may use its figures later.
- Built by the nine issues of the milestone "Load testing", [LT-CONTAINER](../backlog/specs/lt-container.md) to [LT-MILLION](../backlog/specs/lt-million.md).

## Amendment 1: Sporadic agents, and all hosts at once (2026-12-28)

The owner ran the first tests and asked for hosts that come online and "report in their findings in a sporadic way, with higher potential for thundering herd in the higher number of hosts", as a choice beside hosts that stay offline. So ([LT-HERD](../backlog/specs/lt-herd.md)):

- **Agents send when real ones would,** and no longer evenly spread: a phase of its own for each loop of each host, the real agent's jitter, and its retries. The random numbers come from a seed kept with the run.
- **"All at once"** starts every agent at the same moment, as after a power cut, and shows how long the server took to catch up.
- **Some reports have something new,** at the rates of ADR 0028's model and the fleet simulator: about 65 an hour for 1,000 hosts. This replaces "reports never change", so evaluation and matching are part of every number since. The limits measured below, before this, had neither them nor bunched requests, and are likely higher than what a test finds now.
- **The agents' own time is measured** for each request: they share one processor, and wait for each other there. What is left is the server's.
- **One process starts about 1,000 hosts at once.** That is where the agents take as long as the time a request has. LT-LIMIT adds processes.
