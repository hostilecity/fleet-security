# LT-CONTAINER: One limited container for the load test, and its tab

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Proposed**, not yet approved by the owner: [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What the owner gets:** one GitHub variable and a deploy turn load testing on, and the new tab says whether it is ready. Nothing can be started yet.

## The image

- The `Dockerfile` gets a last stage, `loadtest`, from the finished app image plus Debian's `postgresql` package. `deploy.sh` builds the app with `--target app`, and this stage only when load testing is on.
- The contract's example reports (`docs/api/examples/v1`) go into this stage. Their folder becomes a setting, as the schemas' is: today's code looks for it beside the repository.

## Deploy

- **Variable `FLEET_LOAD_TEST`** (`true`, `false` or unset), checked by `cd.yml` as `FLEET_JOBS_CONTAINER` is.
- **First, before anything is built:** `docker rm -f fleet-cmdb-loadtest`, by that fixed name, whatever the variable says. That ends a running test and frees its disk. There is no volume to remove.
- **On,** once the new app answers: create the network if it is missing, connect `fleet-cmdb` to it, start the container. **Off:** remove the network.
- **The token** is made with `openssl rand -hex 32` before the app starts, and goes to the app and to this container only, not to the jobs container. It is never printed.
- **If the container does not start,** the deploy warns and still succeeds.

| `docker run` | Value |
|---|---|
| `--network` | `fleet-cmdb_loadtest`: `--internal`, IPv6 off, `-o com.docker.network.bridge.gateway_mode_ipv4=isolated`. The last closes the way to the server's own services. A Docker that does not know it (before 28) gets no load test, and the deploy says why |
| `--cpus` | the server's cores less half of one, or `FLEET_LOAD_TEST_CPUS` |
| `--cpu-shares` | 51, against Docker's usual 1024. Deploy CI checks the resulting `cpu.weight` against the app's |
| `--memory`, `--memory-swap` | half of the server's memory, from 3072 to 8192 MiB, or `FLEET_LOAD_TEST_MEMORY_MB` (at least 3072) |
| `--oom-score-adj` | 1000, so the kernel ends the test and not the real PostgreSQL or the app, which has no limit |
| `--shm-size` | 512m: PostgreSQL's parallel work needs more than Docker's 64 MB |
| `--log-opt` | `max-size=10m`, `max-file=3`. The copy logs warnings only |
| Others | `--init`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--restart unless-stopped`, user 1000, no `-v` |

**What it is given,** as a list of what is allowed: the token, the app's address, the two hostnames, `APP_REVISION`, and the cores and memory the deploy saw. The sizing comes with each check-in.

## The supervisor

- `bin/load-test-supervisor`, plain Ruby without Rails. Whenever it starts, it first deletes `/data/load-test` and everything in it. The path is a constant in the code and cannot be set.
- **It checks in** with `POST http://fleet-cmdb:3000/load-test/check-in` every 5 seconds, and every 2 during a test: its state, the test it is running, its numbers, and the server's cores, memory (`/proc/meminfo`) and disk. It gets what to do and the real server's sizing: its actual number of web processes (never `auto`), its thread and job settings, liveness thresholds and agent intervals.
- **Without an answer for 30 seconds** it ends the test and cleans up.

## The endpoint

- `HostSeparation` lets this one path through for the host `fleet-cmdb`, and only when `rack.url_scheme` is `http`, read before `assume_ssl` changes it. Not the port: Puma takes that from the request's own `Host` header. `config.hosts` allows the name for this path only. Everywhere else, and with load testing off, it is a `404`.
- The token is compared in constant time. The body is held to 16 KB and checked against a schema.
- The last check-in is kept in a table of one row, which the tab reads.

## The tab

**Load test** joins the menu after Agents: turned off, ready, or not answering.

## Test notes

- **Deploy CI,** from inside the container: the app answers; the real PostgreSQL, an internet address, the network's gateway and the server's own address do not. The limits, the weight, the kernel's order and the log limits are as set. No production secret is in its settings. Memory and cores read as the runner's. Turned off, nothing is left.
- Request specs for the endpoint on every host name, over HTTPS with a forged `Host: fleet-cmdb:3000`, and without a token.
- The [threat model](../../decisions/phase-3-threat-model.md) gains the endpoint, the container, and what remains: whoever controls the copy controls what is shown under `/load-test/fleet`.
- `install-server.md`, `configuration.md`, `scaling.md`, and in `upgrades.md` what to run after a rollback to before this feature: `docker rm -f fleet-cmdb-loadtest && docker network rm fleet-cmdb_loadtest`. Until then the idle container stays, without data.

## Open questions

None of its own. The default limits are in the pull request's list for the owner.
