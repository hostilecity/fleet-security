# LT-FILL: Start and stop a test safely

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-27:** [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What the owner gets:** start a test of up to 1,000 hosts, watch it being set up, and stop it. Every protection of the real server is there from the first start. The hosts are all offline and cannot be looked at yet.

## The run

- **Table `load_test_runs`:** settings, state (`requested`, `setting_up`, `running`, `stopping`, `finished`), who started and stopped it, times, the reason it ended, the limit found, and the sizing it ran with. An index allows one unfinished run.
- **Each check-in names its run.** A run the supervisor does not know is closed as interrupted, unless it was requested in the last minute. That covers a restored backup and a lost container.
- **Audit:** `load_test.started` and `load_test.stopped`, by the operator or the system. No second factor: neither reaches a real host.

| Setting | Choices | Default |
|---|---|---|
| Hosts | 300, 1,000, 10,000, 100,000, 1,000,000, or a number | 300 |
| Data | Realistic, Light | Realistic |
| Stop after | 1 hour, 4 hours, **from the end of the set-up** | 1 hour |

Only the sizes built so far are shown: up to 1,000 here.

## Refused before the start

- **Disk:** 1 GB, plus 32 KB a host (light) or 2 MB (realistic), would leave less than 10 GB, or a tenth of the disk if that is more. The page offers light data if that fits, or the most hosts that do.
- **Memory:** less than 3.5 GB is available: 2.5 GB for the test and 1 GB for the real server. Tests of 300 and of 1,000 realistic hosts, kept online by their agents, took about 1.7 GB at the most with two web processes (2 cores, PostgreSQL 16); each further web or job process adds 200 MB. Hosts that stay offline need no agents and no jobs: 0.9 GB at the most, so 2.5 GB available is enough, 1.5 GB of it for the test. So at least 1 GB stays available, well clear of the automatic stop at 512 MB. Each later issue adds what it runs, and [LT-WARNING](lt-warning.md) what larger sizes need. A server with under 4.5 GB in all (3.5 GB for hosts that stay offline) is told that it can never be enough, and to have at least 6 GB (4 GB).
- **A resize since the last deploy.** Not said of a check-in from before the app started: the deploy that brought both has seen the new size.

## The fill

- The copying code of `script/benchmark/seed.rb` moves to `lib/load_test/host_copies.rb`, used by both. `lib/load_test/fill.rb` adds the batches and what a test needs. `bin/benchmark` keeps its options, results and refusal in production. Here it runs only when `LOAD_TEST_COPY` is set and the database is the socket in `/data/load-test`.
- **PostgreSQL** starts in the empty folder, on a socket only, with `fsync`, `full_page_writes` and `synchronous_commit` off and `wal_level=minimal`. The first three are turned on, and the data written out, before the first request, so the test's numbers are not flattered.
- **In batches of about one second,** each its own transaction and sized from the speed of the one before. Never under 5 hosts: a batch costs as much as about one host more, whatever its size, and on a slow core the size used to shrink to one host and stay there ([#655](https://github.com/hostilecity/fleet-security/issues/655)). Batches are not forced to the disk one by one: that made a second app slower, not faster.
- **After each batch comes a pause** (the owner, 2026-12-29), by how long the real server's last answer took, looked at again every half second. A check-in without an answer counts as the slowest:

  | Its answer | The pause, against the batch |
  |---|---|
  | up to 100 ms | a quarter as long |
  | up to 500 ms | as long |
  | longer | four times as long |

- **The findings' two foreign keys are left out while hosts are copied.** Their checks were a quarter of the work, for copies of rows that had been checked. The fill drops them after it has made sure that the database is the test's own, and adds them again before anything else uses it, which makes PostgreSQL check every row once. Every trigger stays.
- **The set-up may take as long as it needs, but must get on.** The fill writes down every step: each template host, each batch, each part of the end. After 10 minutes without one, the test ends.
- **The time left** is worked out from how long the hosts made so far took. The time shown before the start is this server's own last measured speed with such data (at least 100 hosts), or a slow server's until there is one.
- **Measured** (2026-12-29), 1,000 realistic hosts with everything of the test held to a quarter of a core: 516 and 588 s in two runs, 348 and 390 of them writing. Before #655 it was at 346 hosts when the measurement was stopped after about 8 minutes, at 0.66 s of writing a host, in batches of one. The time a host takes grows by about a sixth from the first quarter of the hosts to the last there, and not at all on a full core.
- **The container's log** has one line for each set-up, done or not: hosts, batches, seconds of writing and of pausing, how much of that because the real server was slow, and its slowest answer.
- The page shows the hosts done.
- **Data:** light is one round of history a host, with findings on the first 100. Realistic is the benchmark's full history and about 4,450 findings on every host. Half of the hosts are Ubuntu, a tenth of those with Pro.
- **Hosts** are `sim-0000001` and up, tagged `simulated`, offline, last seen an hour ago.
- **Triggers stay on,** so the summaries and per-rule counts are right without a rebuild. The plan was to turn them off for speed. Measured with batches of whole hosts, a realistic host takes about 0.11 s either way. [LT-MILLION](lt-million.md) looks at it again for its sizes.
- **It leaves no work behind:** the evaluation runs its imports queue are marked finished and the job queue is emptied. Left alone, they were picked up minutes later and took much of the CPU.
- **The copy's settings:** new keys for each test, placeholders for the Google client (production mode refuses to start without one), no Sentry, every feed address empty.

## The clean-up

**A test is started once.** The app gives it to one start of the supervisor, told by an id that is new at each start. Whatever becomes of that one, no other gets the test: it is closed as interrupted.

**A supervisor that hangs is ended.** All rules run in its one loop, so a check that never returns would stop them all, and Stop too. A watchdog, a process of its own that never touches the disk, kills the supervisor and what it started when the loop has not come round for 30 seconds, in every phase, the clean-up included. Besides, `df` and `du` get 5 seconds, `initdb` 20. A disk that does not answer in that time ends the test.

**Every test ends the same way, a crash included:** the supervisor sends the result in a last check-in, writes it to `/data/ended.json` too, and exits, **whether or not either worked** (the disk may be full). The kernel then ends every process in the container and empties its `/dev/shm`. Docker starts the container again, and the supervisor deletes the folder before it does anything else. Its first check-in brings the file's result, if there is one, and only then is the file deleted. Without any result the run is closed as interrupted.

- Deleting the folder while something still runs does not work: PostgreSQL waits for its clients, and a large insert goes on writing after the main process is killed.
- Temporary files go into the folder too (`TMPDIR`).
- **On the tab:** "Stopping" until that first check-in, a few seconds, then the result. After 30 seconds without one, "not answering".
- The run is finished, and the page says "removed", only when nothing is left. If the folder is not gone, the tab and the test's page say so, no test can start, and the supervisor tries again every minute.

## The automatic stop

The rules are ADR 0039's.

| Rule | Watched by |
|---|---|
| Check-ins slow or unanswered, disk, memory, a process that ended, the time limits | the supervisor, every 2 seconds |
| `/health`'s `database`, `job_liveness` and `live_updates`; real hosts online | the app, in the check-in |

- Other `/health` checks do not count: a test cannot cause them, and `failed_jobs` stays red for a day after any failed download.
- The rules hold from the start of the set-up. The reason is kept as a code with its figure and time.


## What the simulated hosts are like

- **They report what the newest released agent does** (`lib/load_test/reports.rb`, version 0.2.1: raise it with each release): recovery mode set up, the agent's process, and what listens and runs.
- **Their configuration is a real server's,** as it is after its installation (`lib/load_test/facts.json`). Ubuntu's facts are those the agent's own readers give for a stock Ubuntu 26.04; Debian's are the same with what differs there, and the kernel and the mounts of a stock Debian 13. So 72 of Debian's 143 checks pass, 63 fail and 8 cannot be read; of Ubuntu's 145, 70, 67 and 8. An agent from before the kernel and mount checks reports none of these: the simulated ones are ahead of it until it is released.
- **Every host is evaluated** when the set-up is done, and says its own name. What the agents then report is what is stored, so nothing is evaluated again. "Not evaluated yet" in the simulated fleet means that the copy is behind.
- **Their findings are judged** by CISA's list, FIRST's scores, Debian's tracker and Ubuntu's triage (`lib/load_test/exploitation.rb`), invented for the 1,500 simulated CVEs. So most are low risk or ignorable, and 45 to 150 a host need attention. No host has a CVE of CISA's list, since all are copies and so all would.
- **Smaller than a real server's:** FIRST's scores for 1,500 CVEs instead of some 300,000, and 3 entries of CISA's list instead of over 1,000.

## Test notes

- **Deploy CI:** start 300 hosts, count them, stop; the folder is gone and the real databases gained one run and two audit entries. The same after each of: Stop during a large insert, killing the container during a batch, a deploy during a test, and a disk that fills up (a small `tmpfs` as `/data`) until PostgreSQL stops for good. Each time, `/dev/shm` is empty and no process but the supervisor is left.
- A spec for each rule on both sides of its threshold. With the app paused, a test ends within a minute.
- A spec: with `/data` full and the app not answering, the supervisor still exits.
- Specs: the fill refuses any other database; the folder's path cannot be changed.
- What a fill does to a second app, measured in Deploy CI (4 cores, 16 GB) with the real app as that second app, a new HTTPS connection each time: while 1,000 realistic hosts were made in 215 seconds, `/health` (76 queries) was answered within 36 ms for 95% of 1,630 requests, the slowest in 50 ms. Before it, it was 39 and 71 ms. So nothing was noticeable. A server with fewer cores was not measured.

## Open questions

None.
