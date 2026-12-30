#!/usr/bin/env bash
# Builds and runs the server on its VM (P1-O03): the "Build and run" step of .github/workflows/cd.yml, run there over
# SSH from the shipped code, and by Deploy CI in its recovery check (#138).
#
#   deploy.sh <dir> <sha> <database network> <jobs container: true|false> [<jobs container's memory in MiB, default 1536>
#             [<load testing: true|false, default false> [<its cores> [<its memory in MiB>]]]]
#
# Load testing (FR-S.8, ADR 0039) is in load-test.sh beside this file. It can neither fail nor hold up the real app.
#
# <dir> holds build-<sha>/ (server, docs/api, agent/trust, agent/release-keys) and the app's env file fleet-cmdb.env,
# which is deleted once the containers have started.
#
# The app's HTTPS listener is published on host port 443. DEPLOY_HTTPS_PORT changes that port, for Deploy CI only: a
# GitHub runner may have a program of its own on port 443 (#448). cd.yml does not set it.
#
# First it takes the backup lock (~/.local/state/fleet-cmdb/backup.lock, ops/backup/lock.sh), held through the build
# until the new app is up and the old app images are removed: it refuses at once while a restore runs, or while an unfinished restore left its marker
# (~/.local/state/fleet-cmdb/restore-incomplete), and waits up to 20 minutes for a running backup or restore drill,
# well inside cd.yml's 60-minute job timeout, so its own message is what fails the job. A running pg_dump holds a share lock on every table, so the new app's migrations would otherwise
# queue behind it, and every query on those tables behind the migrations (#138). The backup timer, in turn, waits for
# the deploy.
set -euo pipefail

if [ "$#" -lt 4 ] || [ "$#" -gt 8 ]; then
  echo "usage: deploy.sh <dir> <sha> <database network> <jobs container: true|false> [<jobs container's memory in MiB> [<load testing: true|false> [<its cores> [<its memory in MiB>]]]]" >&2
  exit 2
fi
dir="$1" sha="$2" network="$3" jobs_container="$4" jobs_memory="${5:-1536}"
load_test="${6:-false}" load_test_cpus="${7:-}" load_test_memory="${8:-}"
if ! [[ "$jobs_memory" =~ ^[1-9][0-9]{2,6}$ ]] || (( jobs_memory < 1024 )); then
  # An idle jobs container holds about 350 MiB and the largest real import adds about 310, so less would stop every import.
  echo "FLEET_JOBS_MEMORY_MB must be a whole number of MiB, at least 1024, not '$jobs_memory': the app was not replaced" >&2
  exit 2
fi
if ! [[ "$load_test" =~ ^(true|false)$ && "$load_test_cpus" =~ ^([0-9]{1,3}(\.[0-9]{1,2})?)?$ && "$load_test_memory" =~ ^([1-9][0-9]{3,6})?$ ]] \
  || [[ "$load_test_cpus" =~ ^[0.]+$ ]] || { [ -n "$load_test_memory" ] && ((load_test_memory < 3072)); }; then # 0 cores would be no limit
  echo "FLEET_LOAD_TEST must be true or false, FLEET_LOAD_TEST_CPUS a number of cores, and FLEET_LOAD_TEST_MEMORY_MB a whole number of MiB, at least 3072, not '$load_test', '$load_test_cpus' and '$load_test_memory': the app was not replaced" >&2
  exit 2
fi
https_port="${DEPLOY_HTTPS_PORT:-443}"
if ! [[ "$https_port" =~ ^[1-9][0-9]{0,4}$ ]] || (( https_port > 65535 )); then
  echo "DEPLOY_HTTPS_PORT must be a port number from 1 to 65535, not '$https_port'" >&2
  exit 2
fi
# shellcheck source=ops/deploy/load-test.sh
. "$(dirname "${BASH_SOURCE[0]}")/load-test.sh"
cd "$dir"
echo "==> wait for any backup to finish (the backup lock)"
lock_file="$HOME/.local/state/fleet-cmdb/backup.lock"
mkdir -p "$(dirname "$lock_file")"
exec 9>> "$lock_file"
if ! flock -n 9; then
  holder="$(cat "$lock_file" 2> /dev/null || true)"
  if [[ "$holder" == restore* ]]; then
    echo "a restore is in progress ($holder): the app was not replaced. Deploy again when it has finished" >&2
    exit 1
  fi
  echo "waiting for: $holder"
  flock -w 1200 9 || { echo "still busy after 20 minutes: $holder. The app was not replaced; run the workflow again later" >&2; exit 1; }
fi
if [ -e "$HOME/.local/state/fleet-cmdb/restore-incomplete" ]; then
  echo "$(cat "$HOME/.local/state/fleet-cmdb/restore-incomplete"): the app was not replaced. Finish the restore first (docs/operations/backup-and-restore.md)" >&2
  exit 1
fi
printf 'deploy of %s since %s, pid %s\n' "$sha" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$$" > "$lock_file"
echo "==> database network $network"
docker network inspect "$network" >/dev/null \
  || { echo "the Docker network $network does not exist: start the PostgreSQL container first, or fix FLEET_DB_NETWORK" >&2; exit 1; }
load_test_end
echo "==> storage volume"
docker volume create fleet-cmdb_storage >/dev/null
echo "==> build fleet-cmdb:$sha"
build_contexts=(--build-context api="build-$sha/docs/api" --build-context trust="build-$sha/agent/trust" --build-context release-keys="build-$sha/agent/release-keys")
docker build --pull -q --target app "${build_contexts[@]}" -t "fleet-cmdb:$sha" -t fleet-cmdb:latest "build-$sha/server"
echo "==> replace the container"
# The TCP listeners on the app's host port, on any address: "" when there are none (or no ss to ask).
port_listeners() {
  command -v ss >/dev/null 2>&1 || return 0
  ss -Hltn "sport = :$https_port" | awk '{print $4}' | xargs
}
# Whether the app container, running or not, is configured to publish its HTTPS listener on the port: its saved
# configuration (HostConfig.PortBindings), which does not change while it restarts, unlike `docker port`.
app_binds_port() {
  docker container inspect -f '{{range (index .HostConfig.PortBindings "3443/tcp")}}{{.HostPort}} {{end}}' fleet-cmdb 2>/dev/null \
    | tr ' ' '\n' | grep -qx "$https_port"
}
# A program other than the app on the port would make docker run fail once the old app is gone (#448). When no
# fleet-cmdb container is configured to publish the port, anything listening there is another program: refuse now,
# before anything is replaced. One that is configured to may own the listener (its docker-proxy), so it is left to
# the wait below and to docker run (review of #456).
if ! app_binds_port; then
  listeners="$(port_listeners)"
  if [ -n "$listeners" ]; then
    echo "port $https_port is in use by another program (listening on $listeners): the app was not replaced. Free the port (as root: ss -ltnp 'sport = :$https_port' names it), then deploy again" >&2
    exit 1
  fi
fi
# The jobs container goes first, so no job of the old commit runs against the new commit's migrations. It is
# removed when FLEET_JOBS_CONTAINER is off too, which goes back to one container. Both are stopped before they are removed
# (SIGTERM, up to 30 s), so Solid Queue, which runs in the app container by default, puts back the jobs that do not end in
# its 5 s instead of leaving them to be marked failed (#677). The app answers nothing from its SIGTERM on: with no job
# running it is gone in under a second, with one in at most 5 s. server/config/puma.rb limits what else can hold it up. A
# container that does not stop is killed after the 30 s, and removed by force as before.
stop_seconds=30
docker stop -t "$stop_seconds" fleet-cmdb-jobs >/dev/null 2>&1 || true
docker rm -f fleet-cmdb-jobs >/dev/null 2>&1 || true
docker stop -t "$stop_seconds" fleet-cmdb >/dev/null 2>&1 || true
docker rm -f fleet-cmdb >/dev/null 2>&1 || true
# Waits up to 30 s for the old container to be gone and nothing to listen on the port (#448), then starts the new app
# whatever it found: the wait only adds time, and docker run decides, its own error printed below if it fails. A
# listener is not proof that Docker cannot bind (another address, or a daemon without userland proxies), so the wait
# must never end the service by itself (review of #456).
for _ in $(seq 1 30); do
  listeners="$(port_listeners)"
  if ! docker container inspect fleet-cmdb >/dev/null 2>&1 && [ -z "$listeners" ]; then released=yes; break; fi
  sleep 1
done
if [ -z "${released:-}" ]; then
  if docker container inspect fleet-cmdb >/dev/null 2>&1; then
    echo "warning: the old container fleet-cmdb is still there 30 s after docker rm -f; starting the new app anyway" >&2
  else
    echo "warning: port $https_port is still in use 30 s after the old container was removed (listening on $listeners); starting the new app anyway" >&2
  fi
fi
# No capabilities and no privilege gain (setuid): the app binds ports above 1024 and needs neither. --init: Docker's
# init is PID 1, forwards signals to the app and reaps orphans, such as an `xz -dc` child (UB-OSV) left by a worker
# that was killed outright (an OOM kill, or Solid Queue's exit! after its shutdown timeout). Docker's own error is
# printed with the step that failed, so the deploy's log says why (#448). --stop-timeout: a docker stop or restart by hand
# gives it as long as the deploy does, not Docker's 10 s (#677). So does a restart of the machine, but if PostgreSQL is on it,
# it stops too, and running jobs cannot be put back (docs/operations/health-and-jobs.md).
run_app() {
  err="$(docker run -d --init --stop-timeout "$stop_seconds" --name fleet-cmdb -p "$https_port:3443" --network "$network" --restart unless-stopped \
    --cap-drop ALL --security-opt no-new-privileges \
    -v fleet-cmdb_storage:/rails/storage --env-file fleet-cmdb.env "$@" "fleet-cmdb:$sha" 2>&1 >/dev/null)"
}
load_test_make_volumes || true
run_app "${load_test_app_options[@]}" && started=yes || started=
if [ -z "$started" ] && [ "$load_test" = true ]; then
  # A volume that cannot be mounted must not keep the app from starting: once more, without load testing's.
  load_test_error="$err"
  load_test_volumes=
  docker rm -f fleet-cmdb >/dev/null 2>&1 || true
  if run_app -e FLEET_LOAD_TEST=true; then
    started=yes
    load_test_warn "load testing will not answer, because the app could not be started with its volumes"
  fi
fi
if [ -z "$started" ]; then
  echo "starting the app container failed (docker run): $err" >&2
  exit 1
fi
echo "==> wait for /up (the first start creates and migrates the databases)"
for _ in $(seq 1 60); do
  if docker exec fleet-cmdb curl -fsS -o /dev/null http://localhost:3000/up 2>/dev/null; then up=yes; break; fi
  sleep 5
done
if [ -z "${up:-}" ]; then docker logs --tail 100 fleet-cmdb; echo "the app did not answer /up" >&2; exit 1; fi
if [ "$jobs_container" = true ]; then
  # Started once the app has migrated the databases. No port; the same storage volume (job code writes release
  # files there); no capabilities and no privilege gain, which it never needs. Its settings are the app's
  # without the TLS certificate and key (FLEET_TLS_*): only Puma serves HTTPS, and this is the container that
  # parses downloaded feeds, uploads, and release archives. The env files are deleted below, and by the
  # clean-up step if this fails.
  # Its memory is limited (FLEET_JOBS_MEMORY_MB), with no swap on top (--memory-swap counts both), so a job that takes
  # too much is killed here, and not PostgreSQL or the app by the VM's own OOM killer (docs/operations/scaling.md).
  echo "==> start the jobs container"
  (umask 077 && grep -v '^FLEET_TLS_' fleet-cmdb.env > fleet-cmdb-jobs.env)
  if ! err="$(docker run -d --init --stop-timeout "$stop_seconds" --name fleet-cmdb-jobs --network "$network" --restart unless-stopped \
    --memory "${jobs_memory}m" --memory-swap "${jobs_memory}m" \
    --cap-drop ALL --security-opt no-new-privileges \
    -v fleet-cmdb_storage:/rails/storage --env-file fleet-cmdb-jobs.env "fleet-cmdb:$sha" ./bin/jobs 2>&1 >/dev/null)"; then
    rm -f fleet-cmdb-jobs.env
    echo "starting the jobs container failed (docker run): $err" >&2
    exit 1
  fi
  # A kernel that cannot limit memory, or swap, makes Docker drop the limit with a warning and start the container all the
  # same. The deploy goes on too, as it did before there was a limit, but says so (an annotation on the workflow run).
  if [ -n "$err" ]; then echo "::warning::Docker, starting the jobs container: ${err//$'\n'/ }"; fi
  limit=$(( jobs_memory * 1024 * 1024 ))
  has="$(docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}' fleet-cmdb-jobs 2>/dev/null || true)"
  if [ "$has" != "$limit $limit" ]; then
    echo "::warning::the jobs container is not limited to $jobs_memory MiB of memory with no swap on top: Docker reports '${has:-nothing}' (memory, memory with swap), expected '$limit $limit'. Background jobs run, but a large one can take the server's memory (docs/operations/scaling.md)"
  fi
  rm -f fleet-cmdb-jobs.env
  jobs_in=fleet-cmdb-jobs
else
  jobs_in=fleet-cmdb
fi
# Jobs run once the three workers (realtime, default, evaluation) of the container they belong to have registered in the
# queue database. The app answers /up without them, so nothing else here would notice (#535).
echo "==> wait for the job workers in $jobs_in"
jobs_host="$(docker inspect -f '{{.Config.Hostname}}' "$jobs_in")"
# The count is a line of its own, found by its label: the app logs to the same output, before it and after it, with
# RAILS_LOG_LEVEL=debug.
workers=''
count_error="$(mktemp)"
for _ in $(seq 1 12); do
  answer="$(docker exec fleet-cmdb ./bin/rails runner 'print "\njob workers: #{SolidQueue::Process.where(kind: "Worker", hostname: ARGV.first).count}\n"' "$jobs_host" 2>"$count_error" || true)"
  counted="$(sed -n 's/^job workers: \([0-9][0-9]*\)$/\1/p' <<< "$answer" | tail -n 1)"
  workers="${counted:-$workers}" # the last count that could be read
  if [ "${workers:-0}" -ge 3 ]; then break; fi
  sleep 5
done
error="$(head -n 5 "$count_error")" # Ruby writes the cause first, then where it happened
rm -f "$count_error"
# A container's log from where Puma starts (or its first line), where the cause is, and its end: on a busy server the app
# has logged many requests since.
show_log() {
  local log start
  log="$(mktemp)"
  docker logs "$1" > "$log" 2>&1 || true
  start="$(grep -n -m 1 'Puma starting' "$log" | cut -d: -f1 || true)"
  start="${start:-1}"
  if [ "$(wc -l < "$log")" -le $((start + 159)) ]; then
    tail -n "+$start" "$log"
  else
    sed -n "$start,$((start + 59))p" "$log"
    echo "[... lines left out ...]"
    tail -n 100 "$log"
  fi
  rm -f "$log"
}
if [ -z "$workers" ]; then
  # Never counted: that is no sign that jobs do not run, so it does not fail a deploy that may be healthy. One whose app
  # does not answer fails at the check below.
  show_log fleet-cmdb
  head -n 5 <<< "$answer"
  printf '%s\n' "$error"
  echo "::warning::the new version was started, but its job workers could not be counted (error above), so it is not known whether background jobs run: job_liveness in /health says so within about 5 minutes"
elif [ "$workers" -lt 3 ]; then
  show_log "$jobs_in"
  if [ "$jobs_container" = true ]; then
    echo "the jobs container's workers did not start, so no background job runs: fix it, or set FLEET_JOBS_CONTAINER=false and run the workflow again" >&2
  else
    echo "the new version was started, but its job workers did not start, so no background job runs: fix the cause (log above) and run the workflow again, or roll back (docs/operations/install-server.md)" >&2
  fi
  exit 1
fi
rm -f fleet-cmdb.env
# The HTTPS listener agents and the tunnel use (inside the container; -k: this checks the listener, the deploy
# checked the certificate before shipping).
docker exec fleet-cmdb curl -fsSk -o /dev/null https://localhost:3443/up \
  || { docker logs --tail 100 fleet-cmdb; echo "the app does not answer HTTPS on 3443" >&2; exit 1; }
docker ps --filter name='^fleet-cmdb(-jobs)?$' --format 'table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
echo "/health: $(docker exec fleet-cmdb curl -s http://localhost:3000/health)"
docker images fleet-cmdb --format '{{.Tag}}' | grep -vx -e latest -e "$sha" | sed 's/^/fleet-cmdb:/' | xargs -r docker rmi >/dev/null || true
# The backup lock ends here, so a slow clean-up holds up no backup, restore or other deploy: what follows touches no
# container and no database. The old app images above are removed under it: later, that could be the image the next deploy
# just built.
exec 9>&-
# Without the volumes the container could reach nobody.
if [ "$load_test_volumes" = yes ]; then
  load_test_safely "load testing will not answer, because its container could not be prepared" load_test_start
  load_test_safely "a copy of PostgreSQL stays in the build cache for 3 days" load_test_forget_step
fi
load_test_safely "what is left of load testing could not be removed" load_test_clean_up
# The app is replaced and answers: a clean-up that fails or hangs from here on is a warning, never a failed deploy.
clean_up() {
  local what="$1" why
  shift
  if ! why="$(timeout -k 10 300 "$@" 2>&1 >/dev/null)"; then
    echo "::warning::the deploy succeeded, but removing $what failed or took over 5 minutes: ${why//$'\n'/ }. The disk can fill up (docs/operations/install-server.md)"
  fi
}
clean_up "old images" docker image prune -f
# The build cache no build has used for 3 days (#530): every build adds to it, and the limits at which Docker removes it by
# itself are too high for a small disk. BuildKit goes by the last use, not by age, so what this deploy's build used stays.
# After the images, whose layers count as in use. Without --all, which would also take the cache of layers that images
# still hold, and the Dockerfile frontend: it frees little and slows the next build.
clean_up "unused build cache" docker builder prune -f --filter until=72h
