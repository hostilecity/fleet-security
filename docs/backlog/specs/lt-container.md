# LT-CONTAINER: One limited container for the load test, and its tab

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-27:** [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What the owner gets:** one GitHub variable and a deploy turn load testing on, and the new tab says whether it is ready. Nothing can be started yet.

## The image

- The `Dockerfile` names the finished app stage `app` and gets a last stage, `loadtest`, with Debian's `postgresql` package on top: without recommended packages, and without the cluster Debian makes by itself. `/data` belongs to user 1000.
- **It is built on the app's finished image** (`--build-arg APP=fleet-cmdb:<sha>`), not on the app's stage. So no step of the app can run again next to the running server, whatever has become of the Ruby image or the build cache. `--pull`, as in the app's build, would look the Ruby image up once more, and could find a newer one.
- **Every deploy installs PostgreSQL anew,** with its security updates: the deploy removes that step from the build cache after each build. So the cache does not grow by 264 MB for each version of the app. Tried with four versions in a row, on Docker 24.0.7 (overlay2) and 29.9.3 (containerd's image store). A download that fails is a warning, and load testing does not answer until the next deploy.
- **Every build names its stage,** since a build without `--target` takes the last one: `--target app` in `deploy.sh`, `deploy-ci.yml`, `server/README.md` and the `Dockerfile`'s own comment.
- **Tag `fleet-cmdb-loadtest:<sha>`,** built only when load testing is on. After each deploy the older ones are removed as the app's are, and all of them when it is off.
- **Size:** 264 MB on top of the app's 410 MB, measured in Deploy CI. The build took 14 seconds there.
- **Nothing can reach that PostgreSQL.** Its main version is Debian's, not the real server's.
- The contract's example reports (`docs/api/examples/v1`) go in too, and their folder becomes a setting.

## Deploy

- **Variable `FLEET_LOAD_TEST`** (`true`, `false` or unset), checked by `cd.yml` as `FLEET_JOBS_CONTAINER` is.
- **First, before anything is built:** `docker rm -f fleet-cmdb-loadtest`, by that fixed name, whatever the variable says. That ends a running test and frees its disk.
- **On:** both volumes are made before the app starts. Once the new app is up and checked, and the backup lock is free again, the image is built (10 minutes at most) and the container starts. So load testing never holds up the real app. If any of it fails, a calculation included, the deploy warns and still succeeds. Without the volumes, nothing is built or started.

**No network.** The container runs with `--network none`: it has no interface but its own loopback, on every Docker version. It and the app talk through two Unix sockets, each in a volume that only its owner can write to:

| Volume | The app | The test | Socket |
|---|---|---|---|
| `fleet-cmdb_loadtest_app` | writes | `:ro` | the app's, for check-ins |
| `fleet-cmdb_loadtest_copy` | `:ro` | writes | the copy's, for the simulated pages |

Nobody else can open them, so there is no token. The app's own container keeps its network. The jobs container gets neither volume.

**The volumes are in memory only,** made new at each deploy, with their owner, since the app's image has no such folder and a plain volume would belong to root:
`docker volume create -o type=tmpfs -o device=tmpfs -o o=size=1m,uid=1000,gid=1000,mode=0755 <name>`. If that fails, the app starts without them.

If the app cannot be started with the volumes, it is started once more without them.

**The app always starts.** Puma ends when it cannot open a listener, so load testing must never give it one that fails. `config/puma.rb` clears away what is not a socket, opens a trial socket in the folder, and adds the listener only if that worked. Otherwise it logs a warning, and the tab says "not answering". Tried with the real `config/puma.rb` on Docker 24.0.7 and 29.9:

| The folder | The app | Its socket |
|---|---|---|
| as made above; also with two web processes, and after a kill | starts | works |
| full of data; a file, a folder, a dead link or an old socket in the way | starts | works |
| missing | starts | none (`ENOENT`) |
| owned by root | starts | none (`EACCES`) |
| no room for a new entry | starts | none (`ENOSPC`) |

| `docker run` | Value |
|---|---|
| `--cpus` | the server's cores less half of one, or `FLEET_LOAD_TEST_CPUS` |
| `--cpu-shares` | 51, against Docker's usual 1024. Docker 29 makes that a `cpu.weight` of 11 against the app's 100, older versions 2 (Deploy CI checks for an eighth at most) |
| `--memory`, `--memory-swap` | half of the server's memory, from 3072 to 8192 MiB, or `FLEET_LOAD_TEST_MEMORY_MB` (at least 3072) |
| `--oom-score-adj` | 1000, so the kernel ends the test and not the real PostgreSQL or the app, which has no limit |
| `--shm-size` | 512m: PostgreSQL's parallel work needs more than Docker's 64 MB |
| `--log-opt` | `max-size=10m`, `max-file=3`. The copy logs warnings only |
| Others | `--init`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--restart unless-stopped`, user 1000 |

**What it is given,** as a list of what is allowed: the two hostnames, `APP_REVISION`, and the cores and memory the deploy saw. The sizing comes with each check-in.

**It fails closed.** The deploy makes the container, reads back its network mode and its limits on cores and memory, and starts it only if they are as asked; otherwise it removes it. When it starts, the supervisor looks for any interface but `lo` that is up or has an address, and if there is one it reports that and runs nothing. (Some kernels put tunnel interfaces in every container. They are down, and without capabilities nothing in it can bring them up.)

## The supervisor

- `bin/load-test-supervisor`, plain Ruby without Rails. Whenever it starts, it first deletes `/data/load-test` and everything in it. The path is a constant in the code and cannot be set.
- **It checks in** with `POST /load-test/check-in` over the app's socket every 5 seconds, and every 2 during a test: its state, the test it is running, its numbers, and the server's cores, memory (`/proc/meminfo`) and disk. It gets what to do and the real server's sizing: its actual number of web processes (never `auto`), its thread and job settings, liveness thresholds and agent intervals.
- **Without an answer for 30 seconds** it ends the test.

## The endpoint

- With load testing on, Puma also listens on the app's socket. `HostSeparation` knows such a request by `env["puma.socket"]` being a `UNIXSocket`, which no header can fake. It checks that first, before it trusts any forwarded header, since Puma gives these requests the address 127.0.0.1. Over that socket only `/load-test/check-in` exists; everywhere else that path is a `404`. So the test can reach nothing else of the app.
- **At most 16 KB,** refused before the body is read: Puma sets its body limit for each connection, so `config/puma.rb` can give this socket its own. Of 60 MB sent, 128 KB were taken, then came a `413`. The rest of the app keeps its limit. The body is checked against a schema.
- **One at a time per web process.** A second gets a `503` at once.
- The last check-in is kept in a table of one row, which the tab reads.

## The tab

**Load test** joins the menu after Agents: in today's top bar, and in the grouped navigation of UX-SHELL (#539) in **Operations**, after Agents, whichever is on `main` by then. The tab shows turned off, ready, or not answering (nothing heard for 30 seconds).

## Test notes

- **Deploy CI,** from inside the container: `lo` is the only interface and there is no route; the real PostgreSQL, the app over the network, an internet address and the server's own address do not answer; over the socket, the check-in does and every other path is a `404`; the app's volume cannot be written. The limits, the weight, the kernel's order and the log limits are as set. No production secret is in its settings. Memory and cores read as the runner's. Two deploys in a row leave one load-test image. Turned off, no container, image or volume of it is left.
- Deploy CI: the app starts and serves the dashboard and the agent API with the socket's folder missing, owned by root and full, and the tab says "not answering".
- Request specs: the check-in on every host name over HTTP and HTTPS is a `404`.
- The [threat model](../../decisions/phase-3-threat-model.md) gains the endpoint, the container, and what remains: whoever controls the copy controls what is shown under `/load-test/fleet`.
- `install-server.md`, `configuration.md`, `scaling.md`, and in `upgrades.md` what to run after a rollback to before this feature: remove the container, its image and its two volumes by name. Until then the idle container stays, without data.

## Open questions

None. The default limits are the owner's decision (2026-12-27).
