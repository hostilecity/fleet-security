# shellcheck shell=bash disable=SC2034,SC2154 # deploy.sh sets build_contexts, sha, load_test, load_test_cpus and load_test_memory, and reads load_test_volumes
# Load testing's part of deploy.sh (FR-S.8, ADR 0039; docs/operations/scaling.md), which sources this file.
#
# Nothing here may fail the deploy or hold up the real app: every command has a time limit, what goes wrong is a warning,
# and the load test's image is built, and its container started, only once the new app is up and checked.

load_test_container=fleet-cmdb-loadtest
load_test_app_volume=fleet-cmdb_loadtest_app   # the app writes: its socket, for the test's check-ins
load_test_copy_volume=fleet-cmdb_loadtest_copy # the test writes: its copy's socket, for the simulated pages (LT-SIM-DASH)
load_test_error=
load_test_volumes= # yes once the app runs with both volumes

# load_test_try SECONDS COMMAND...: runs it with a time limit; $load_test_error is what it printed.
load_test_try() {
  local limit="$1" status=0
  shift
  load_test_error="$(timeout -k 10 "$limit" "$@" 2>&1 >/dev/null)" || status=$?
  if ((status == 124 || status == 137)); then load_test_error="it was stopped after $limit seconds. $load_test_error"; fi
  return "$status"
}

load_test_warn() {
  echo "::warning::the deploy goes on, but $1: ${load_test_error//$'\n'/ }"
}

# load_test_safely WHAT FUNCTION: runs one part of load testing in a shell of its own, which ends at the first thing that
# fails in it, a calculation or a missing variable included. All that reaches the deploy is a warning. It must not be
# called in a condition: Bash then goes on after what fails.
load_test_safely() {
  local status
  set +e
  (
    set -e
    "$2"
  )
  status=$?
  set -e
  if [ "$status" -ne 0 ]; then
    load_test_error="it ended with status $status (above)"
    load_test_warn "$1"
  fi
}

# Before anything is built, whatever the setting: this ends a running test and frees its disk and memory.
load_test_end() {
  load_test_try 60 docker rm -f "$load_test_container" || true
}

# The options the app's docker run gets, in $load_test_app_options. Both volumes are in memory, made new here with their
# owner: the image has no such folders, and an ordinary volume would belong to root. Called when the old app is gone, since a
# volume in use cannot be removed.
load_test_make_volumes() {
  local volume
  load_test_app_options=()
  if [ "$load_test" != true ]; then return; fi
  load_test_app_options=(-e FLEET_LOAD_TEST=true)
  for volume in "$load_test_app_volume" "$load_test_copy_volume"; do
    if ! load_test_try 20 docker volume rm -f "$volume" \
      || ! load_test_try 20 docker volume create -o type=tmpfs -o device=tmpfs -o o=size=1m,uid=1000,gid=1000,mode=0755 "$volume"; then
      load_test_warn "load testing will not answer, because its volume $volume could not be made"
      return
    fi
  done
  load_test_app_options+=(-e LOAD_TEST_SOCKET=/run/load-test/app/app.sock
    -v "$load_test_app_volume:/run/load-test/app" -v "$load_test_copy_volume:/run/load-test/copy:ro")
  load_test_volumes=yes
}

# Builds the image and starts the container. The image is built on the app's finished one (APP), not on its stage in the
# Dockerfile: so no step of the app can run again, whatever has become of the Ruby image or the build cache since.
load_test_start() {
  local cores memory cpus limit bytes nano has dashboard_host agent_host
  echo "==> load testing: build fleet-cmdb-loadtest:$sha"
  if ! load_test_try 600 docker build -q --target loadtest --build-arg "APP=fleet-cmdb:$sha" "${build_contexts[@]}" -t "fleet-cmdb-loadtest:$sha" "build-$sha/server"; then
    load_test_warn "load testing will not answer, because its image could not be built"
    return
  fi
  dashboard_host="$(timeout -k 10 20 docker exec fleet-cmdb printenv FLEET_DASHBOARD_HOST)"
  agent_host="$(timeout -k 10 20 docker exec fleet-cmdb printenv FLEET_AGENT_HOST)"
  cores="$(nproc)"
  memory="$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)"
  # All cores but half of one, and half of the memory from 3 to 8 GB (owner decision 2026-12-27).
  cpus="${load_test_cpus:-$((cores - 1)).5}"
  limit="$load_test_memory"
  if [ -z "$limit" ]; then
    limit=$((memory / 2))
    if ((limit < 3072)); then limit=3072; elif ((limit > 8192)); then limit=8192; fi
  fi
  bytes=$((limit * 1024 * 1024))
  nano="$(LC_ALL=C awk -v cpus="$cpus" 'BEGIN { printf "%.0f", cpus * 1000000000 }')"
  echo "==> load testing: start $load_test_container ($cpus of $cores cores, $limit of $memory MiB of memory, no network)"
  # Its settings are named one by one, so no production secret can be among them. The kernel ends it first when the
  # server's memory runs out (--oom-score-adj), and the real server goes first when the cores are busy (--cpu-shares).
  # --init must stay: without it the supervisor is process 1, which its watchdog cannot kill (lib/load_test/watchdog.rb).
  if ! load_test_try 60 docker create --init --name "$load_test_container" --network none --restart unless-stopped \
    --cap-drop ALL --security-opt no-new-privileges --user 1000:1000 \
    --cpus "$cpus" --cpu-shares 51 --memory "${limit}m" --memory-swap "${limit}m" --oom-score-adj 1000 --shm-size 512m \
    --log-opt max-size=10m --log-opt max-file=3 \
    -v "$load_test_app_volume:/run/load-test/app:ro" -v "$load_test_copy_volume:/run/load-test/copy" \
    -e LOAD_TEST_SOCKET=/run/load-test/app/app.sock -e "APP_REVISION=$sha" \
    -e "FLEET_DASHBOARD_HOST=$dashboard_host" -e "FLEET_AGENT_HOST=$agent_host" \
    -e "LOAD_TEST_DEPLOY_CORES=$cores" -e "LOAD_TEST_DEPLOY_MEMORY_MB=$memory" -e "LOAD_TEST_LIMIT_CPUS=$cpus" -e "LOAD_TEST_LIMIT_MB=$limit" "fleet-cmdb-loadtest:$sha"; then
    load_test_warn "load testing will not answer, because its container could not be made"
    load_test_end
    return
  fi
  # Read back before it starts: without its limits, or with a network, it must not run. Docker only warns when a kernel
  # cannot limit memory.
  has="$(timeout -k 10 20 docker inspect -f '{{.HostConfig.NetworkMode}} {{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}' "$load_test_container" 2>&1 || true)"
  if [ "$has" != "none $nano $bytes $bytes" ]; then
    load_test_error="network, cores, memory and memory with swap are '$has', not 'none $nano $bytes $bytes'"
    load_test_warn "load testing will not answer, because its container has not the limits it must have"
    load_test_end
    return
  fi
  if ! load_test_try 60 docker start "$load_test_container"; then
    load_test_warn "load testing will not answer, because its container could not be started"
    load_test_end
  fi
}

# Removes PostgreSQL's step from the build cache, which would keep its 264 MB for 3 days for each version of the app. The
# image keeps its files. So every deploy installs PostgreSQL anew, with its security updates.
load_test_forget_step() {
  local steps step
  steps="$(timeout -k 10 60 docker buildx du --verbose | awk '/^ID:/ { id = $2 } /^Description:.*create_main_cluster/ { print id }')"
  for step in $steps; do
    load_test_try 120 docker builder prune -af --filter "id=$step" || load_test_warn "a copy of PostgreSQL in the build cache could not be removed"
  done
}

# Removes the load test's images but this deploy's; turned off, all of it: container, images and volumes.
load_test_clean_up() {
  local tag keep="$sha" volume
  if [ "$load_test" != true ]; then
    keep=
    # Asked for first: removing what is not there is an error for some versions of Docker.
    if timeout -k 10 20 docker container inspect "$load_test_container" >/dev/null 2>&1; then
      load_test_try 60 docker rm -f "$load_test_container" || load_test_warn "the container $load_test_container could not be removed"
    fi
    for volume in "$load_test_app_volume" "$load_test_copy_volume"; do
      load_test_try 20 docker volume rm -f "$volume" || load_test_warn "the volume $volume could not be removed"
    done
  fi
  while IFS= read -r tag; do
    if [ -n "$tag" ] && [ "$tag" != "$keep" ]; then
      load_test_try 120 docker rmi "fleet-cmdb-loadtest:$tag" || load_test_warn "the old image fleet-cmdb-loadtest:$tag could not be removed"
    fi
  done < <(timeout -k 10 20 docker images fleet-cmdb-loadtest --format '{{.Tag}}' 2>/dev/null || true)
}
