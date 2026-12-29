#!/usr/bin/env bash
# Tests load testing's part of the deploy (FR-S.8, ops/deploy/load-test.sh) against a stub `docker`: what it runs turned on
# and off, and that whatever of it fails or hangs, the app is deployed all the same, with a warning. Deploy CI runs it, and
# then tries the real thing. It needs bash, flock and timeout.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
failed=0
expect() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$2', got '$3'"; failed=1; fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "ok   $1"; else echo "FAIL $1: '$2' not in: $3"; failed=1; fi; }

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/bin" "$root/home" "$root/deploy" "$root/state"
real_timeout="$(command -v timeout)"
export HOME="$root/home" STUB_STATE="$root/state" REAL_TIMEOUT="$real_timeout" PATH="$root/bin:$PATH" DEPLOY_HTTPS_PORT=9446
printf '#!/bin/sh\n' > "$root/bin/ss"
printf '#!/bin/sh\necho 4\n' > "$root/bin/nproc"
# The time limit is kept but made short, so a command that hangs is stopped in 1 second.
cat > "$root/bin/timeout" << 'STUB'
#!/usr/bin/env bash
exec "$REAL_TIMEOUT" -k 1 1 "${@:4}"
STUB
# Whatever matches the pattern in state/fail fails, and what matches state/hang hangs.
cat > "$root/bin/docker" << 'STUB'
#!/usr/bin/env bash
s="$STUB_STATE"
echo "$*" >> "$s/calls"
if [ -s "$s/hang" ] && grep -qE -f "$s/hang" <<< "$*"; then sleep 60; fi
if [ -s "$s/fail" ] && grep -qE -f "$s/fail" <<< "$*"; then printf 'Error response\nfrom daemon\n' >&2; exit 1; fi
case "$*" in
  "container inspect fleet-cmdb-loadtest") [ -e "$s/left" ] ;;
  "container inspect"*) exit 1 ;;
  "images fleet-cmdb-loadtest"*) printf '%s\n' abc old1 old2 ;;
  "inspect -f {{.HostConfig.NetworkMode}}"*) cat "$s/limits" ;;
  "inspect -f {{.HostConfig.Memory}}"*) echo "1610612736 1610612736" ;; # the jobs container's
  "buildx du --verbose")
    printf '%s\n' 'ID:  app1' 'Description:  [build 5/9] COPY . .' '' 'ID:  old1' 'Description:  mount / from exec /bin/sh -c apt-get update && create_main_cluster' '' \
      'ID:  app2' 'Description:  mount / from exec /bin/sh -c apt-get update' '' 'ID:  old2' 'Description:  mount / from exec /bin/sh -c apt-get update && create_main_cluster' ;;
  *"printenv FLEET_DASHBOARD_HOST") echo fleet.example.com ;;
  *"printenv FLEET_AGENT_HOST") echo vm.example.com ;;
  *SolidQueue::Process*) echo "job workers: 3" ;;
esac
STUB
chmod +x "$root/bin/"*

# deploy [FAIL [HANG]] -- ARGS: runs deploy.sh with these answers, setting out, rc, app (its docker run) and seconds.
deploy() {
  : > "$STUB_STATE/calls"
  : > "$STUB_STATE/fail"
  : > "$STUB_STATE/hang"
  if [ "$1" != -- ]; then printf '%s' "$1" > "$STUB_STATE/fail"; shift; fi
  if [ "$1" != -- ]; then printf '%s' "$1" > "$STUB_STATE/hang"; shift; fi
  shift
  printf '%s\n' PGHOST=postgres DATABASE_PASSWORD=secret > "$root/deploy/fleet-cmdb.env"
  started=$SECONDS
  out="$(bash "$repo/ops/deploy/deploy.sh" "$root/deploy" abc fleet-db "$@" 2>&1)" && rc=0 || rc=$?
  seconds=$((SECONDS - started))
  app="$(calls '^run .*--name fleet-cmdb ' | tail -n 1)"
}
calls() { grep -E -e "$1" "$STUB_STATE/calls" || true; }
line() { grep -nE -e "$1" "$STUB_STATE/calls" | head -n 1 | cut -d: -f1; }
warnings() { grep -c '^::warning::' <<< "$out" || true; }
gib=$((1024 * 1024 * 1024))
as_asked="none 3500000000 $((4 * gib)) $((4 * gib))" # what Docker reports of the container made below

echo "== turned off, as by default"
for args in "false" "true 1536" "false 1536 false"; do
  # shellcheck disable=SC2086 # several arguments
  deploy -- $args
  expect "deploy.sh … $args: the deploy succeeds with no warning" "0 0" "$rc $(warnings)"
  expect "the app gets nothing of load testing" "run -d --init --name fleet-cmdb -p 9446:3443 --network fleet-db --restart unless-stopped --cap-drop ALL --security-opt no-new-privileges -v fleet-cmdb_storage:/rails/storage --env-file fleet-cmdb.env fleet-cmdb:abc" "$app"
  expect "nothing of it is built, made or started" "" "$(calls '^(build .*--target loadtest|buildx|create|start|volume create .*loadtest)')"
done
expect "what is left of it is removed" "volume rm -f fleet-cmdb_loadtest_app|volume rm -f fleet-cmdb_loadtest_copy|rmi fleet-cmdb-loadtest:abc|rmi fleet-cmdb-loadtest:old1|rmi fleet-cmdb-loadtest:old2" \
  "$(calls '^(volume rm|rmi fleet-cmdb-loadtest)' | paste -sd '|')"
deploy 'loadtest' -- false
expect "if that fails, the deploy succeeds" 0 "$rc"
contains "and says what is left" "::warning::the deploy goes on, but the volume fleet-cmdb_loadtest_app could not be removed: Error response from daemon" "$out"

echo "== turned on"
echo "$as_asked" > "$STUB_STATE/limits"
deploy -- false 1536 true 3.5 4096
expect "the deploy succeeds with no warning" "0 0" "$rc $(warnings)"
contains "the app gets the setting, the socket and both volumes, the test's read-only" \
  "-e FLEET_LOAD_TEST=true -e LOAD_TEST_SOCKET=/run/load-test/app/app.sock -v fleet-cmdb_loadtest_app:/run/load-test/app -v fleet-cmdb_loadtest_copy:/run/load-test/copy:ro fleet-cmdb:abc" "$app"
made="$(calls '^create ')"
expect "the container is made with its limits, no network, and only what it may know" "create --init --name fleet-cmdb-loadtest --network none --restart unless-stopped --cap-drop ALL --security-opt no-new-privileges --user 1000:1000 --cpus 3.5 --cpu-shares 51 --memory 4096m --memory-swap 4096m --oom-score-adj 1000 --shm-size 512m --log-opt max-size=10m --log-opt max-file=3 -v fleet-cmdb_loadtest_app:/run/load-test/app:ro -v fleet-cmdb_loadtest_copy:/run/load-test/copy -e LOAD_TEST_SOCKET=/run/load-test/app/app.sock -e APP_REVISION=abc -e FLEET_DASHBOARD_HOST=fleet.example.com -e FLEET_AGENT_HOST=vm.example.com -e LOAD_TEST_DEPLOY_CORES=4 -e LOAD_TEST_DEPLOY_MEMORY_MB=$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo) -e LOAD_TEST_LIMIT_CPUS=3.5 -e LOAD_TEST_LIMIT_MB=4096 fleet-cmdb-loadtest:abc" "$made"
expect "a running test ends before anything is built" yes "$([ "$(line '^rm -f fleet-cmdb-loadtest')" -lt "$(line '^build ')" ] && echo yes || echo no)"
expect "its image is built once the app has answered on its HTTPS port" yes "$([ "$(line '^build .*--target loadtest')" -gt "$(line 'https://localhost:3443/up')" ] && echo yes || echo no)"
expect "its old images are removed" "rmi fleet-cmdb-loadtest:old1|rmi fleet-cmdb-loadtest:old2" "$(calls '^rmi fleet-cmdb-loadtest' | paste -sd '|')"
expect "of the build cache, only PostgreSQL's steps go" "builder prune -af --filter id=old1|builder prune -af --filter id=old2" "$(calls '^builder prune .*id=' | paste -sd '|')"
deploy -- true 1536 true 3.5 4096
expect "with a jobs container too" "0 0" "$rc $(warnings)"
expect "which gets nothing of it" 0 "$(calls '^run .*--name fleet-cmdb-jobs' | grep -c -i load || true)"
deploy -- false 1536 true
contains "by default it gets all cores but half of one" "--cpus 3.5 " "$(calls '^create ')"
memory="$(calls '^create ' | sed -E 's/.*--memory ([0-9]+)m .*/\1/')"
expect "and from 3 to 8 GB of memory" yes "$([ "$memory" -ge 3072 ] && [ "$memory" -le 8192 ] && echo yes || echo no)"

echo "== whatever of it fails, the app is deployed"
# check WHAT FAIL [HANG]: the deploy succeeds with a warning, and the app was started and is not removed after that.
check() {
  deploy "$2" ${3:+"$3"} -- false 1536 true 3.5 4096
  expect "$1: the deploy succeeds with a warning" "0 yes" "$rc $([ "$(warnings)" -ge 1 ] && echo yes || echo no)"
  expect "the app is started" yes "$([ -n "$app" ] && echo yes || echo no)"
  contains "the warning says so on one line" "::warning::the deploy goes on, but load testing will not answer, because" "$out"
}
check "its volumes cannot be made" 'volume create .*loadtest'
expect "the app starts without them" 0 "$(grep -c loadtest <<< "$app" || true)"
expect "and nothing is built or made for load testing" "" "$(calls '^(build .*--target loadtest|create|start)')"
contains "but knows that load testing is on" "-e FLEET_LOAD_TEST=true" "$app"
check "its volumes cannot be mounted" '^run .*loadtest_app'
expect "the app is started once more, without them" "2 0" "$(calls '^run .*--name fleet-cmdb ' | grep -c .) $(grep -c loadtest <<< "$app" || true)"
expect "and nothing is built or made for load testing" "" "$(calls '^(build .*--target loadtest|create|start)')"
check "its image cannot be built" 'build .*--target loadtest'
expect "no container is made" "" "$(calls '^create ')"
expect "it is built on the app's finished image, never on the app's own steps" 1 "$(calls '^build .*--target loadtest --build-arg APP=fleet-cmdb:abc ' | grep -c . || true)"
check "its image build hangs" 'nothing' 'build .*--target loadtest'
contains "saying that it hung" "its image could not be built: it was stopped after 600 seconds." "$out"
expect "it is stopped" yes "$([ "$seconds" -lt 30 ] && echo yes || echo no)"
check "its container cannot be made" '^create '
check "its container cannot be started" '^start '
expect "it is removed" "rm -f fleet-cmdb-loadtest" "$(calls '^(start|rm -f fleet-cmdb-loadtest)' | tail -n 1)"
check "its container starts and hangs" 'nothing' '^start '
for bad in "bridge 3500000000 $((4 * gib)) $((4 * gib))" "none 3500000000 0 -1" "none 0 $((4 * gib)) $((4 * gib))" ""; do
  echo "$bad" > "$STUB_STATE/limits"
  check "Docker reports '$bad'" 'nothing'
  expect "it is removed and never started" "0 rm -f fleet-cmdb-loadtest" "$(calls '^start ' | grep -c . || true) $(calls '^rm -f fleet-cmdb-loadtest' | tail -n 1)"
done
echo "$as_asked" > "$STUB_STATE/limits"
check "the app does not say its hostnames" 'printenv'
expect "no container is made" "" "$(calls '^create ')"
mv "$root/bin/nproc" "$root/nproc"
printf '#!/bin/sh\necho "no such file" >&2; exit 1\n' > "$root/bin/nproc" && chmod +x "$root/bin/nproc"
check "the cores cannot be counted" 'nothing'
expect "no container is made" "" "$(calls '^create ')"
expect "the clean-up after it still runs" "builder prune -f --filter until=72h" "$(tail -n 1 "$STUB_STATE/calls")"
mv "$root/nproc" "$root/bin/nproc"

echo "== whichever of its steps hangs, it is stopped, and the app is deployed"
hangs() { # hangs PATTERN LOAD_TEST
  deploy 'nothing' "$1" -- false 1536 "$2" 3.5 4096
  expect "load testing $2, $1" "0 yes yes" "$rc $([ -n "$app" ] && echo yes || echo no) $([ -n "$(calls "$1")" ] && [ "$seconds" -lt 20 ] && echo yes || echo no)"
}
for step in '^rm -f fleet-cmdb-loadtest$' '^volume rm .*_app$' '^volume create .*_copy$' '^build .*--target loadtest' 'printenv' '^create ' \
  '^inspect -f ..\.HostConfig\.NetworkMode' '^start ' '^buildx du' '^builder prune -af --filter id=old1' \
  '^images fleet-cmdb-loadtest' '^rmi fleet-cmdb-loadtest'; do hangs "$step" true; done
touch "$STUB_STATE/left"
for step in '^rm -f fleet-cmdb-loadtest$' '^container inspect fleet-cmdb-loadtest$' '^volume rm .*_app$' '^images fleet-cmdb-loadtest' '^rmi fleet-cmdb-loadtest'; do hangs "$step" false; done
rm "$STUB_STATE/left"

deploy '^run .*--name fleet-cmdb ' -- false 1536 true
expect "an app that cannot start at all still fails the deploy" 1 "$rc"
contains "with Docker's own words" "starting the app container failed (docker run): Error response" "$out"

echo "== settings that are not valid are refused before anything is touched"
for bad in "yes" "true 0" "true 0.0" "true x" "true 1.555" "true 2 3071" "true 2 4g"; do
  # shellcheck disable=SC2086 # several arguments
  deploy -- false 1536 $bad
  expect "$bad" "2 " "$rc $(cat "$STUB_STATE/calls")"
done
expect "cd.yml hands them over" 1 "$(grep -c "ops/deploy/deploy.sh' .* '\$LOAD_TEST' '\$LOAD_TEST_CPUS' '\$LOAD_TEST_MEMORY_MB'\"" "$repo/.github/workflows/cd.yml")"
# cd.yml's own checks, run as it runs them.
settings() {
  # shellcheck disable=SC2016 # matched as written
  sed -n '/\[\[ "\$LOAD_TEST" =~/,/^ *fi$/p' "$repo/.github/workflows/cd.yml" > "$root/settings.sh"
  LOAD_TEST="$1" LOAD_TEST_CPUS="$2" LOAD_TEST_MEMORY_MB="$3" bash -e "$root/settings.sh" > /dev/null && echo ok || echo refused
}
expect "cd.yml takes what deploy.sh takes" "ok ok ok ok" "$(settings false '' '') $(settings true '' '') $(settings true 1.5 '') $(settings true 12 3072)"
expect "and refuses what it refuses" "refused refused refused refused refused" \
  "$(settings yes '' '') $(settings true 0 '') $(settings true 0.0 '') $(settings true '' 3071) $(settings true '' 4g)"

exit "$failed"
