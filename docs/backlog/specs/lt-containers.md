# LT-CONTAINERS: Two limited containers, and the Load test tab in its off and ready states

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Proposed**, not yet approved by the owner: [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What you get:** a deploy setting turns load testing on, and the new tab says whether it is ready. Nothing can be started yet.

## Deploy

- **Variable `FLEET_LOAD_TEST`** (`true`, `false` or unset; unset is off), checked by `cd.yml` as `FLEET_JOBS_CONTAINER` is, and passed to `ops/deploy/deploy.sh`.
- **On,** `deploy.sh`, once the new app answers:
  - creates the internal Docker network `fleet-cmdb_loadtest` (`--internal`) if it is missing, and connects `fleet-cmdb` to it;
  - makes a random token and a random database password (`openssl rand -hex 32`), new at each deploy, written to mode-0600 env files that are deleted as today's are. Neither is ever printed;
  - removes the volume `fleet-cmdb_loadtest` and makes it again;
  - starts `fleet-cmdb-loadtest-db` from `FLEET_BACKUP_PG_IMAGE` on that volume, and `fleet-cmdb-loadtest` from the app's image, with the volume mounted read-only only to read the disk's free space.
- **The old test containers go first,** before the app is replaced, whether the setting is on or off. Off also removes the network and the volume.
- **The token** has to reach the app too, so it is made before the app starts and added to the app's env file.
- **A test container that does not start is a warning,** never a failed deploy: the real server does not need it.

**Limits,** set on the two containers in the shares two thirds and one third (the first is the copy, the second its database):

| | Default total | Setting |
|---|---|---|
| CPU (`--cpus`) | the server's cores less half of one | `FLEET_LOAD_TEST_CPUS` |
| Memory (`--memory`, no swap) | half of the server's memory, at least 3072 MiB and at most 8192 | `FLEET_LOAD_TEST_MEMORY_MB`, at least 3072 |
| CPU priority (`--cpu-shares`) | 51, a twentieth of the normal 1024 | none |

Both also get `--cap-drop ALL` where the image allows it (the PostgreSQL image's start needs a few back; name them in the PR), `--security-opt no-new-privileges` and `--restart unless-stopped`. As for the jobs container, the deploy warns when Docker did not apply a limit.

**The defaults follow the server.** `deploy.sh` works them out at each deploy from `nproc` and `MemTotal`, and gives the supervisor the cores and memory it saw and the limits it set (`LOAD_TEST_SERVER_CPUS`, `LOAD_TEST_SERVER_MEMORY_MB`, `LOAD_TEST_CPUS`, `LOAD_TEST_MEMORY_MB`). A server of 16 GB gives tests 8 GB, one of 8 GB gives 4, and one of 6 GB or less gives 3.

**What the copy's container gets,** and nothing else: the token, the four sizes above, its database's address and password, the two hostnames, `APP_REVISION`, and the sizing settings of the real server that are set (`WEB_CONCURRENCY`, `RAILS_MAX_THREADS`, `JOB_THREADS`, `JOB_CONCURRENCY`, `JOB_REALTIME_THREADS`, `EVALUATION_THREADS`, `FLEET_REPORT_MAX_IN_FLIGHT`, `FLEET_LIVE_REFRESH_SECONDS`). It is a list of what is allowed, not of what is left out.

## The supervisor

- `server/lib/load_test/supervisor.rb`, started by `bin/load-test-supervisor`: plain Ruby and `pg`, without Rails, so it needs about 25 MB idle. The image's entrypoint migrates nothing for it.
- **At its start** it drops every database whose name starts with `load_test` on its server. Its server holds nothing else.
- **It checks in** with the app every 5 seconds, and every 2 during a test: `POST /load-test/check-in`, on `http://fleet-cmdb:3000`, with the token as a bearer token. It sends its state (`idle`, `setting_up`, `running`, `stopping`, `clean_up_failed`), its numbers, the server's size (below) and the disk's free space, and gets what it should be doing.
- **The server's size,** read at each check-in: the cores with `Etc.nprocessors` (a `--cpus` limit does not lower it), `MemTotal` and `MemAvailable` from `/proc/meminfo` (the server's own, not the container's), and the volume's size and free space. Never the container's own limits.
- **A resize since the last deploy** shows as a different number of cores, or memory more than 5% apart, from what the deploy saw. The tab says to run the Deploy workflow. If the server is now smaller, Start waits for it.
- **No successful check-in for 30 seconds** while a test exists: it ends the test and cleans up.

## The endpoint

- `HostSeparation` lets this one path through for the host name `fleet-cmdb`, and only on the plain HTTP port, which is not published. On 443, on any other host name, or with load testing off, it is a `404`.
- The token is compared in constant time. A wrong one is a `401` and says nothing more.
- It writes the last check-in to a one-row table, `load_test_supervisors`. The tab reads that row and never calls the container.

## The tab

- **Load test** joins the top menu after Agents. `/load-test` shows "off" with the two steps to turn it on, "ready" when the supervisor checked in within the last 30 seconds, or "not answering" with the deploy as the next step.

## Test notes

- Deploy CI: with the setting on, both containers run with their limits; from inside the copy's container the real PostgreSQL's name does not resolve or connect, and an address on the internet does not connect; `docker inspect` shows none of the production secrets. With it off again, nothing is left.
- Deploy CI: from inside the limited container, the cores and memory read are the runner's, not the limits. A container that starts again with an old `--cpus` above a smaller server's cores is checked by hand once.
- Request specs for the endpoint on every host name and port.
- `ops/test/`: the shell checks of the settings, as `jobs-memory-test.sh` does.
- The [threat model](../../decisions/phase-3-threat-model.md) gains rows for the endpoint and the containers.
- [install-server.md](../../operations/install-server.md), [scaling.md](../../operations/scaling.md) and [configuration.md](../../operations/configuration.md) gain the settings.

## Open questions

The share of the cores and the disk reserve (ADR 0039; in the pull request's list for the owner).
