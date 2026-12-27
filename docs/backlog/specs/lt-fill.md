# LT-FILL: Start sets up a simulated fleet, and Stop removes it

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Proposed**, not yet approved by the owner: [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What you get:** choose up to 1,000 hosts, press Start, see them being set up, press Stop, and nothing is left. The hosts are all offline and there is no way to look at them yet.

## The run

- **Table `load_test_runs`:** the settings, state (`requested`, `setting_up`, `running`, `stopping`, `finished`, `clean_up_failed`), who started and stopped it, times, the reason it ended, and the summary figures. A partial unique index allows one unfinished run.
- **Audit:** `load_test.started` (the settings) and `load_test.stopped` (the reason and the result), with the operator as actor, or the system when it stopped by itself. The actor types exist already, so the audit log's guard is not touched.
- **No second factor** to start or stop: neither reaches a real host. CSRF protection as everywhere.
- **Time limit** 30 minutes, 1 hour (default) or 4 hours, counted from the end of the set-up, and kept by the supervisor, so it holds when the app is away.

## Settings on the page

| Setting | Choices | Default |
|---|---|---|
| Hosts | 300, 1,000, 10,000, 100,000, 1,000,000, or a number from 1 to a million | 300 |
| Data | Realistic, Light | Realistic |
| Stop after | 30 minutes, 1 hour, 4 hours | 1 hour |

This issue offers up to 1,000 hosts; [LT-LIMIT](lt-limit.md), [LT-LARGE](lt-large.md) and [LT-MILLION](lt-million.md) raise it.

**The estimate** beside Start: disk = 1 GB for the write-ahead log and the empty databases, plus 32 KB a host (light) or 1.6 MB (realistic); the time from the rates in ADR 0039. The free space is the supervisor's last reading. When what is left would be under the reserve (10 GB, or a tenth of the disk if that is more), Start is refused with the need and the room, and the page offers light data if that fits, or the most hosts that do.

## Is the server large enough?

One box above Start (mockups [`small-server.html`](../../mockups/load-test/small-server.html) and [`million.html`](../../mockups/load-test/million.html)), nothing when nothing is short. The rules and their reasons are in [ADR 0039](../../decisions/0039-load-test.md#is-the-server-large-enough).

- **`LoadTest::Sizing`,** plain Ruby: from the hosts, the data, the server's size, the test's limits, the web processes and the last limit found, it gives what is short, as codes with figures. All the constants are there, each with the measurement it comes from.

| Short | When | The page says |
|---|---|---|
| Cores | hosts / 3,500 is more than the test's core limit, up to 50,000 hosts | what it has, and hosts / 3,500 + 0.5, rounded up |
| Memory | the test needs more than its limit | what the server has, and twice the need, rounded up to a multiple of 4 GB |
| Settings | the cores suffice, but hosts / 4,000 is more than the web processes | the web processes, as cores used for requests, and hosts / 4,000 rounded up |
| Any one server | over 50,000 hosts | no core count; about how many this one should keep |

- **The memory a test needs:** 2.5 GB + 0.3 GB for each web process (hosts / 4,000, rounded up, at most the server's cores) + 0.15 GB for each 100,000 hosts, and never more than 8 GB, the most a test gets by default. So a very large server is not told to grow.
- **"About how many":** the smaller of 3,500 for each core of the limit and 4,000 for each web process, rounded down to a thousand, or to five thousand above 10,000.
- **With limits set by hand,** the box names the limit ("Tests may use 3 GB of memory") and not the server's size, so it never asks for a larger server when the setting is what is short.
- **Refused, not warned:** too little disk, under 4 GB of memory available, or a server smaller than at the last deploy. A refusal is the box's first line and any warning follows it, so there is never more than one box.
- **It follows the choices:** the estimate, the box and Start are one Turbo frame, `GET /load-test/estimate`, asked for again when a choice changes, and announced politely to screen readers. Start checks everything again on the server.
- **An unknown size is said to be unknown,** never fine. That is the case only while the supervisor is not answering, when Start is off anyway.
- With at most 1,000 hosts offered, this issue shows the memory lines and the refusals. The others are built and tested here, and appear as [LT-LIMIT](lt-limit.md), [LT-LARGE](lt-large.md) and [LT-MILLION](lt-million.md) offer more.
- The run's row keeps the cores, memory, limits and web processes it ran with.

## The fill

- **The copying code of `script/benchmark/seed.rb` moves to `lib/load_test/fill.rb`,** used by both, so the two cannot drift. `bin/benchmark` keeps its options, its refusal in production, and its results.
- **It runs in production mode only against the test's own server:** it refuses unless the host is `fleet-cmdb-loadtest-db`, the database's name starts with `load_test`, and `LOAD_TEST_COPY` is set. `FleetSimulator`'s and the benchmark's own guards stay as they are.
- The example reports it uses (`docs/api/examples/v1`) join the image through the `api` build context.
- **Data:** light is one inventory, configuration and package snapshot, one status event and one receipt a host, with findings on the first 100. Realistic is the benchmark's defaults with `--advisories-per-source 5`, on every host.
- **Hosts are named** `sim-0000001` and up, at `sim-0000001.example.lan`, and tagged `simulated`.
- **Triggers are off** while it copies (`session_replication_role`, which the test's own server allows). The summaries and the per-rule counts are rebuilt after, with the existing tasks.
- **Everyone starts offline,** last seen an hour ago, so nothing has to go offline in one go.
- **It leaves no work behind.** The imports queue fleet-wide evaluation runs. Left unfinished, `EvaluationRunWatchJob` picks them up minutes later, and they took a large share of the CPU in the prototype. The fill marks them finished and empties the queue database before the web server starts.
- **The copy's settings:** a new `SECRET_KEY_BASE` and `FLEET_ENCRYPTION_KEY` for each test, no Sentry, every feed address empty (`FLEET_ADVISORY_FEED_URL`, `FLEET_UBUNTU_ADVISORY_FEED_URL`, `FLEET_DEBIAN_TRACKER_URL`, `FLEET_UBUNTU_TRIAGE_URL`, `FLEET_KEV_URL`, `FLEET_EPSS_URL`), its release folder in the container.

## The clean-up

- The supervisor ends its child processes (SIGTERM, then SIGKILL after 20 seconds), then drops the four databases with `FORCE`, whose names it takes from one constant.
- A failure sets `clean_up_failed`, is shown on the tab with **Try again**, and blocks a new start.

## Test notes

- A spec for each step at which the supervisor can be killed: after each, a restart leaves no `load_test` database and the run ends as "interrupted".
- Specs for `LoadTest::Sizing` on both sides of each line, with the ADR's examples: 10,000 hosts on 2 cores and 6 GB, a million on 8 cores and 16 GB, 8 cores with one web process.
- Request specs: a warning leaves Start on, and each refusal turns it off and refuses a forged POST.
- Specs for the fill's refusal: it aborts on any other host, name or environment.
- Deploy CI: start 300 hosts, count them in the copy, stop, and check that no database is left and that the real databases gained one run and two audit entries. Again with a deploy in the middle.

## Open questions

None.
