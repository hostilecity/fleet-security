# LT-CONTAINER: One limited container for the load test, and its tab

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Proposed**, not yet approved by the owner: [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What the owner gets:** one GitHub variable and a deploy turn load testing on, and the new tab says whether it is ready. Nothing can be started yet.

## The image

- The `Dockerfile` names the finished app stage `app` and gets a last stage, `loadtest`, with Debian's `postgresql` package on top: without recommended packages, and without the cluster Debian makes by itself. `/data` and the two socket folders in it belong to user 1000.
- **Every build names its stage,** since a build without `--target` takes the last one: `--target app` in `deploy.sh`, `deploy-ci.yml`, `server/README.md` and the `Dockerfile`'s own comment.
- **Tag `fleet-cmdb-loadtest:<sha>`,** built only when load testing is on. After each deploy the older ones are removed as the app's are, and all of them when it is off.
- **Size:** about 200 MB on top of the app's image, from the packages' sizes. Measure it and the build time here.
- **Updates:** this layer is built again when the base image changes. Nothing can reach that PostgreSQL. Its main version is Debian's, not the real server's.
- The contract's example reports (`docs/api/examples/v1`) go in too, and their folder becomes a setting.

## Deploy

- **Variable `FLEET_LOAD_TEST`** (`true`, `false` or unset), checked by `cd.yml` as `FLEET_JOBS_CONTAINER` is.
- **First, before anything is built:** `docker rm -f fleet-cmdb-loadtest`, by that fixed name, whatever the variable says. That ends a running test and frees its disk.
- **On,** once the new app answers, the container starts. If it does not, the deploy warns and still succeeds.

**No network.** The container runs with `--network none`: it has no interface but its own loopback, on every Docker version. It and the app talk through two Unix sockets, each in a small volume that only its owner can write to:

| Volume | The app | The test | Socket |
|---|---|---|---|
| `fleet-cmdb_loadtest_app` | writes | `:ro` | the app's, for check-ins |
| `fleet-cmdb_loadtest_copy` | `:ro` | writes | the copy's, for the simulated pages |

Nobody else can open them, so there is no token. The app's own container keeps its network. The jobs container gets neither volume.

| `docker run` | Value |
|---|---|
| `--cpus` | the server's cores less half of one, or `FLEET_LOAD_TEST_CPUS` |
| `--cpu-shares` | 51, against Docker's usual 1024. Deploy CI checks the resulting `cpu.weight` against the app's |
| `--memory`, `--memory-swap` | half of the server's memory, from 3072 to 8192 MiB, or `FLEET_LOAD_TEST_MEMORY_MB` (at least 3072) |
| `--oom-score-adj` | 1000, so the kernel ends the test and not the real PostgreSQL or the app, which has no limit |
| `--shm-size` | 512m: PostgreSQL's parallel work needs more than Docker's 64 MB |
| `--log-opt` | `max-size=10m`, `max-file=3`. The copy logs warnings only |
| Others | `--init`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--restart unless-stopped`, user 1000 |

**What it is given,** as a list of what is allowed: the two hostnames, `APP_REVISION`, and the cores and memory the deploy saw. The sizing comes with each check-in.

**It fails closed.** After starting it, the deploy reads the container's network mode, and removes the container if it is not `none`. When it starts, the supervisor looks for any interface but `lo`, and if there is one it reports that and runs nothing.

## The supervisor

- `bin/load-test-supervisor`, plain Ruby without Rails. Whenever it starts, it first deletes `/data/load-test` and everything in it. The path is a constant in the code and cannot be set.
- **It checks in** with `POST /load-test/check-in` over the app's socket every 5 seconds, and every 2 during a test: its state, the test it is running, its numbers, and the server's cores, memory (`/proc/meminfo`) and disk. It gets what to do and the real server's sizing: its actual number of web processes (never `auto`), its thread and job settings, liveness thresholds and agent intervals.
- **Without an answer for 30 seconds** it ends the test.

## The endpoint

- With load testing on, Puma also listens on the app's socket. `HostSeparation` knows such a request by `env["puma.socket"]` being a `UNIXSocket`, which no header can fake. Over that socket only `/load-test/check-in` exists; everywhere else that path is a `404`. So the test can reach nothing else of the app.
- The body is held to 16 KB and checked against a schema.
- The last check-in is kept in a table of one row, which the tab reads.

## The tab

**Load test** joins the menu after Agents: turned off, ready, or not answering (nothing heard for 30 seconds).

## Test notes

- **Deploy CI,** from inside the container: `lo` is the only interface and there is no route; the real PostgreSQL, the app over the network, an internet address and the server's own address do not answer; over the socket, the check-in does and every other path is a `404`; the app's volume cannot be written. The limits, the weight, the kernel's order and the log limits are as set. No production secret is in its settings. Memory and cores read as the runner's. Two deploys in a row leave one load-test image. Turned off, no container, image or volume of it is left.
- Request specs: the check-in on every host name over HTTP and HTTPS is a `404`.
- The [threat model](../../decisions/phase-3-threat-model.md) gains the endpoint, the container, and what remains: whoever controls the copy controls what is shown under `/load-test/fleet`.
- `install-server.md`, `configuration.md`, `scaling.md`, and in `upgrades.md` what to run after a rollback to before this feature: remove the container, its image and its two volumes by name. Until then the idle container stays, without data.

## Open questions

None of its own. The default limits are in the pull request's list for the owner.
