#!/usr/bin/env bash
# Load testing on a real Docker (FR-S.8, ADR 0039, AC-5.3): deploy.sh with it on, twice, and off; what its container can
# reach; and that the app starts whatever its socket's folder is like, and whatever of load testing fails. Deploy CI runs it
# last, on the app, PostgreSQL and certificates it already has:
#
#   DASHBOARD, AGENT (hostnames), TLS_DIR, DB_PASSWORD, DEPLOY_HTTPS_PORT, RUNNER_TEMP, GITHUB_SHA
set -euo pipefail

failed=0
expect() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$2', got '$3'"; failed=1; fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "ok   $1"; else echo "FAIL $1: '$2' not in: $3"; failed=1; fi; }
test=fleet-cmdb-loadtest
socket=/run/load-test/app/app.sock
deploy_dir="$RUNNER_TEMP/deploy-load-test"
mkdir -p "$deploy_dir"
(umask 077 && docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' fleet-cmdb | grep . | grep -v '^SOLID_QUEUE_IN_PUMA=' > "$RUNNER_TEMP/load-test-app.env")

# deploy SHA JOBS_CONTAINER LOAD_TEST [ENV LINE...]: ships the code and runs deploy.sh, as cd.yml does. Sets out and rc.
ship() {
  mkdir -p "$deploy_dir/build-$1"
  tar -cf - server docs/api agent/trust agent/release-keys ops/deploy | tar -xf - -C "$deploy_dir/build-$1"
}
deploy() {
  local sha="$1" jobs="$2" on="$3"
  shift 3
  (umask 077 && { cat "$RUNNER_TEMP/load-test-app.env"; [ "$jobs" = true ] || echo SOLID_QUEUE_IN_PUMA=1; [ "$#" = 0 ] || printf '%s\n' "$@"; } > "$deploy_dir/fleet-cmdb.env")
  { bash "$deploy_dir/build-$sha/ops/deploy/deploy.sh" "$deploy_dir" "$sha" fleet-db "$jobs" 1536 "$on" 2>&1 && echo "exit 0" || echo "exit $?"; } \
    | while IFS= read -r line; do printf '%(%T)T %s\n' -1 "$line"; done > "$RUNNER_TEMP/load-test-deploy.log"
  out="$(cat "$RUNNER_TEMP/load-test-deploy.log")"
  rc="$(sed -n '$s/.* exit //p' <<< "$out")"
  grep -e '==>' -e '::warning::' <<< "$out" | sed 's/::warning::/warning: /' || true
}
warnings() { grep -c '::warning::' <<< "$out" || true; }
code() { curl -s -o /dev/null -w '%{http_code}' --cacert "$TLS_DIR/ca.pem" --resolve "$AGENT:$DEPLOY_HTTPS_PORT:127.0.0.1" "$@"; }
url="https://$AGENT:$DEPLOY_HTTPS_PORT"
serves() {
  expect "$1: the dashboard is served" 200 "$(code -H "Host: $DASHBOARD" "$url/sign_in")"
  expect "$1: and the agent API" 401 "$(code -X POST -H 'Content-Type: application/json' -d '{}' "$url/api/v1/heartbeat")"
}
# The Load test tab's text as an operator sees it (the app's own code in a second process; only the sign-in is left out).
tab() {
  # shellcheck disable=SC2016 # Ruby
  docker exec fleet-cmdb bin/rails runner '
    LoadTestsController.allow_unauthenticated_access
    session = ActionDispatch::Integration::Session.new(Rails.application)
    session.host!(ENV.fetch("FLEET_DASHBOARD_HOST"))
    session.get("/load-test")
    print Nokogiri::HTML(session.response.body).at_css("main").text.squish' 2>/dev/null
}
wait_for_check_in() {
  for _ in $(seq 1 30); do docker logs "$test" 2>&1 | grep -q "the app answers" && return 0; sleep 1; done
  echo "FAIL no check-in: $(docker logs "$test" 2>&1 | tail -n 5)"
  failed=1
}
in_test() { docker exec "$test" "$@"; }

echo "== one container (the owner's layout), load testing on"
first="$GITHUB_SHA" second="${GITHUB_SHA%?}x"
ship "$first"
deploy "$first" false true
expect "the deploy succeeds with no warning" "0 0" "$rc $(warnings)"
serves "with load testing on"
wait_for_check_in
echo "its image: $(docker image inspect -f '{{.Size}}' "fleet-cmdb-loadtest:$first") bytes; the app's: $(docker image inspect -f '{{.Size}}' "fleet-cmdb:$first")"
docker history --format '{{.Size}} {{.CreatedBy}}' "fleet-cmdb-loadtest:$first" | cut -c1-120 | head -n 8

layers() { docker image inspect -f '{{range .RootFS.Layers}}{{println .}}{{end}}' "$1" | grep .; }
expect "its image is the app's with more on top" "$(layers "fleet-cmdb:$first")" "$(layers "fleet-cmdb-loadtest:$first" | head -n "$(layers "fleet-cmdb:$first" | wc -l)")"
sleep 11 # two more check-ins
echo "its memory while idle: $(docker stats --no-stream --format '{{.MemUsage}}' "$test")"
expect "the app does not log them" "" "$(docker logs fleet-cmdb 2>&1 | grep -i -e 'check-in' -e 'CheckIns' || true)"

echo "== it has no network (AC-5.3)"
expect "its only interface is its loopback" lo "$(in_test ls /sys/class/net | xargs)"
expect "it has no route" 0 "$(in_test sh -c 'tail -n +2 /proc/net/route | wc -l')"
address() { docker inspect -f "{{(index .NetworkSettings.Networks \"fleet-db\").$2}}" "$1"; }
answers() { docker exec "$1" timeout 5 bash -c "echo > /dev/tcp/$2/$3" 2>/dev/null && echo yes || echo no; }
for target in "PostgreSQL|$(address postgres IPAddress)|5432" "the app|$(address fleet-cmdb IPAddress)|3443" "the server|$(address fleet-cmdb Gateway)|$DEPLOY_HTTPS_PORT" "the internet|1.1.1.1|443"; do
  IFS='|' read -r name ip port <<< "$target"
  expect "$name ($port) answers the app's container but not the load test's" "yes no" "$(answers fleet-cmdb "$ip" "$port") $(answers "$test" "$ip" "$port")"
done

echo "== over the app's socket, the check-in and nothing else"
report='{"state":"ready","cores":1,"memory_bytes":1,"memory_free_bytes":1,"disk_bytes":1,"disk_free_bytes":1}'
over_socket() { in_test curl -s -o /dev/null -w '%{http_code}' --unix-socket "$socket" "$@"; }
expect "a check-in is answered" 200 "$(over_socket -d "$report" http://localhost/load-test/check-in)"
for path in / /up /health /sign_in /load-test /cable /api/v1/heartbeat /api/operator/v1/hosts; do
  expect "$path is not" "404 404 404" "$(over_socket "http://localhost$path") $(over_socket -H "Host: $DASHBOARD" "http://localhost$path") $(over_socket -X POST -H "Host: $AGENT" -H "X-Forwarded-Host: $AGENT" "http://localhost$path")"
done
expect "more than 16 KB is refused" 413 "$(in_test sh -c "head -c 20000 /dev/zero | curl -s -o /dev/null -w '%{http_code}' --unix-socket $socket --data-binary @- http://localhost/load-test/check-in")"
expect "over the network there is no check-in, on either hostname or inside the app's container" "404 404 404" \
  "$(code -d "$report" "$url/load-test/check-in") $(code -H "Host: $DASHBOARD" -d "$report" "$url/load-test/check-in") $(docker exec fleet-cmdb curl -s -o /dev/null -w '%{http_code}' -d "$report" http://localhost:3000/load-test/check-in)"
writes() { docker exec "$1" sh -c 'touch "$1/probe" 2>/dev/null && rm "$1/probe" && echo yes || echo no' sh "$2"; }
expect "each side writes to its own volume only" "yes no no yes" \
  "$(writes fleet-cmdb /run/load-test/app) $(writes "$test" /run/load-test/app) $(writes fleet-cmdb /run/load-test/copy) $(writes "$test" /run/load-test/copy)"
expect "it cannot remove the app's socket" no "$(in_test rm -f "$socket" 2>/dev/null && echo yes || echo no)"

echo "== its limits"
memory="$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)"
limit=$((memory / 2)); if ((limit < 3072)); then limit=3072; elif ((limit > 8192)); then limit=8192; fi
expect "memory, with no swap on top" "$((limit * 1048576)) 0" "$(in_test cat /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.swap.max | xargs)"
expect "all cores but half of one" "$(($(nproc) * 100000 - 50000)) 100000" "$(in_test cat /sys/fs/cgroup/cpu.max)"
weights="$(in_test cat /sys/fs/cgroup/cpu.weight) $(docker exec fleet-cmdb cat /sys/fs/cgroup/cpu.weight)"
echo "cpu.weight, the load test's and the app's: $weights"
# Docker 29 turns 51 shares into a weight of 11, older ones into 2. The app has the usual 100.
expect "at most an eighth of the app's weight when the cores are busy" yes "$(awk '{ print ($1 * 8 <= $2) ? "yes" : "no" }' <<< "$weights")"
expect "the kernel ends it before the app" "1000 0" "$(in_test cat /proc/1/oom_score_adj) $(docker exec fleet-cmdb cat /proc/1/oom_score_adj)"
expect "512 MB of shared memory" 512M "$(in_test df -h --output=size /dev/shm | tail -n 1 | xargs)"
expect "30 MB of log" "map[max-file:3 max-size:10m]" "$(docker inspect -f '{{.HostConfig.LogConfig.Config}}' "$test")"
expect "uid 1000, no capabilities, no privilege gain" "1000 0000000000000000 1" \
  "$(in_test id -u) $(in_test sed -n 's/^CapEff:[[:space:]]*//p' /proc/1/status) $(in_test sed -n 's/^NoNewPrivs:[[:space:]]*//p' /proc/1/status)"

echo "== what it knows"
# Its own settings, beside the ones the image has (docker inspect of the image).
settings() { docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$1" | grep . | cut -d= -f1 | sort; }
expect "its settings are the ones listed in the spec" "APP_REVISION FLEET_AGENT_HOST FLEET_DASHBOARD_HOST LOAD_TEST_DEPLOY_CORES LOAD_TEST_DEPLOY_MEMORY_MB LOAD_TEST_SOCKET" \
  "$(comm -23 <(settings "$test") <(settings "fleet-cmdb-loadtest:$first") | xargs)"
known="$(docker inspect "$test"; in_test sh -c 'cat /proc/1/environ | tr "\0" "\n"; env')"
for name in DATABASE_PASSWORD SECRET_KEY_BASE FLEET_ENCRYPTION_KEY FLEET_TLS_KEY_BASE64 GOOGLE_CLIENT_SECRET; do
  value="$(sed -n "s/^$name=//p" "$RUNNER_TEMP/load-test-app.env" | head -n 1)"
  # GOOGLE_CLIENT_SECRET is "ci" here, which is in other words too: its name must be missing.
  if [ "${#value}" -lt 16 ]; then value="$name"; fi
  expect "it has no $name" no "$(grep -qF -e "$value" <<< "$known" && echo yes || echo no)"
done
wait_for_check_in
sleep 6 # the check-in above said 1 core: the container's own comes again within 5 seconds
# shellcheck disable=SC2016 # Ruby
expect "it reads the server's cores and memory, not its limits" "$(nproc) $(awk '/^MemTotal:/ { print $2 * 1024 }' /proc/meminfo)" \
  "$(docker exec fleet-cmdb bin/rails runner 'report = LoadTestCheckIn.last_one.report; print report["cores"], " ", report["memory_bytes"]')"
contains "the tab says ready" "Load testing is ready This server has $(nproc) processor cores" "$(tab)"
# PostgreSQL has its libraries, its locale, its time zones and its user, and it really runs.
# shellcheck disable=SC2016 # expanded in the container
out="$(docker run --rm -i --network none --cap-drop ALL --security-opt no-new-privileges --entrypoint bash "fleet-cmdb-loadtest:$first" -euo pipefail 2>&1 << 'PG' || true
bin="$(ls -d /usr/lib/postgresql/*/bin)"
{ ldd "$bin"/* "${bin%/bin}"/lib/*.so 2> /dev/null || true; } | grep 'not found' || echo "libraries: all found"
mkdir /data/try && cd /data/try
"$bin/initdb" --pgdata=pg --username=cmdb --auth=trust --encoding=UTF8 --locale=C.UTF-8 > /dev/null
"$bin/pg_ctl" -D pg -w -o "-c listen_addresses='' -c unix_socket_directories=/data/try -c jit_above_cost=0" start > /dev/null
psql -h /data/try -U cmdb -d postgres -At -v ON_ERROR_STOP=1 -c "SELECT 'locale: ' || lower('ÄÖ')" -c "SELECT 'time zone: ' || (timestamptz '2027-07-01 12:00+00' AT TIME ZONE 'Europe/Amsterdam')" \
  -c "CREATE EXTENSION pg_trgm" -c "SELECT 'sum: ' || sum(i * 2) FROM generate_series(1, 100000) i"
"$bin/pg_ctl" -D pg -m fast stop > /dev/null
echo "packages: $(dpkg-query -W -f '${Package} ${db:Status-Abbrev}\n' 'postgresql-1*' | xargs), broken: $(dpkg --audit | wc -l)"
PG
)"
echo "$out"
expect "PostgreSQL runs in the finished image" "libraries: all found|locale: äö|time zone: 2027-07-01 14:00:00|CREATE EXTENSION|sum: 10000100000" "$(head -n 5 <<< "$out" | paste -sd '|')"
contains "and the system knows its package" "broken: 0" "$out"
expect "PostgreSQL's server is in the image, without a cluster" "yes no" \
  "$(in_test sh -c 'ls /usr/lib/postgresql/*/bin/initdb > /dev/null 2>&1 && echo yes || echo no; ls -d /var/lib/postgresql/*/main > /dev/null 2>&1 && echo yes || echo no' | xargs)"
# shellcheck disable=SC2016 # expanded in the container
expect "and the contract's example reports" yes "$(in_test sh -c 'test -s "$FLEET_API_EXAMPLES_DIR/heartbeat.request/valid/typical.json" && echo yes')"
in_test sh -c 'mkdir -p /data/load-test/postgresql && echo left > /data/load-test/postgresql/file'
docker restart -t 5 "$test" > /dev/null
sleep 3
expect "whatever a test left is deleted when it starts" no "$(in_test test -e /data/load-test && echo yes || echo no)"

echo "== the next deploy, with a jobs container and two web processes"
ship "$second"
echo "# another version of the app" >> "$deploy_dir/build-$second/server/config/puma.rb"
deploy "$second" true true WEB_CONCURRENCY=2
expect "the build cache keeps no PostgreSQL of either version of the app" 0 "$(docker buildx du --verbose | grep -c '^Description:.*create_main_cluster' || true)"
docker system df
expect "the deploy succeeds with no warning" "0 0" "$rc $(warnings)"
serves "with a jobs container"
wait_for_check_in
expect "one load-test image is left" "$second" "$(docker images fleet-cmdb-loadtest --format '{{.Tag}}' | xargs)"
expect "the jobs container has neither volume nor setting of it" 0 "$(docker inspect fleet-cmdb-jobs | grep -c -i -e loadtest -e load_test -e load-test || true)"
contains "the answer has the real number of web processes" '"web_processes":2' "$(in_test curl -s --unix-socket "$socket" -d "$report" http://localhost/load-test/check-in)"
docker restart fleet-cmdb > /dev/null
for _ in $(seq 1 60); do docker exec fleet-cmdb curl -fsS -o /dev/null http://localhost:3000/up 2>/dev/null && break; sleep 2; done
expect "its socket works again after the app restarts" 200 "$(over_socket -d "$report" http://localhost/load-test/check-in)"

echo "== the app starts whatever the socket's folder is like"
docker rm -f "$test" fleet-cmdb-jobs > /dev/null
start_app() { # start_app NAME DOCKER OPTIONS...: the app as deploy.sh runs it, but for its socket's folder
  local name="$1"
  shift
  docker rm -f fleet-cmdb > /dev/null 2>&1 || true
  docker run -d --init --name fleet-cmdb -p "$DEPLOY_HTTPS_PORT:3443" --network fleet-db --cap-drop ALL --security-opt no-new-privileges \
    -v fleet-cmdb_storage:/rails/storage --env-file "$RUNNER_TEMP/load-test-app.env" -e SOLID_QUEUE_IN_PUMA=1 -e FLEET_LOAD_TEST=true \
    -e "LOAD_TEST_SOCKET=$socket" "$@" "fleet-cmdb:$second" > /dev/null
  for _ in $(seq 1 60); do docker exec fleet-cmdb curl -fsS -o /dev/null http://localhost:3000/up 2>/dev/null && break; sleep 2; done
  serves "$name"
}
volume() { docker volume rm -f load-test-ci > /dev/null; docker volume create "$@" load-test-ci > /dev/null; }
sleep 31 # the last check-in is then too old
without_socket() {
  contains "$1: the log says why" "[load test] no check-in socket, so load testing does not work until the next deploy: $2" "$(docker logs fleet-cmdb 2>&1)"
  contains "$1: the tab says not answering" "Load testing is not answering. It was last heard from" "$(tab)"
}
start_app "missing"
without_socket "missing" Errno::ENOENT
volume
start_app "owned by root" -v load-test-ci:/run/load-test/app
without_socket "owned by root" Errno::EACCES
docker rm -f fleet-cmdb > /dev/null
volume -o type=tmpfs -o device=tmpfs -o o=size=1m,nr_inodes=1,uid=1000,gid=1000,mode=0755
start_app "with no room for an entry" -v load-test-ci:/run/load-test/app
without_socket "with no room for an entry" Errno::ENOSPC
docker rm -f fleet-cmdb > /dev/null
volume -o type=tmpfs -o device=tmpfs -o o=size=1m,uid=1000,gid=1000,mode=0755
# In memory, so its data lasts while a container holds it.
docker run -d --name fills-the-volume --network none -v load-test-ci:/v --user 1000:1000 --entrypoint sh "fleet-cmdb:$second" \
  -c 'head -c 2000000 /dev/zero > /v/data; sleep 600' > /dev/null
sleep 2
start_app "full of data" -v load-test-ci:/run/load-test/app
expect "full of data: the folder is full" 100% "$(docker exec fleet-cmdb df --output=pcent /run/load-test/app | tail -n 1 | xargs)"
expect "full of data: the socket works all the same" 200 "$(docker exec fleet-cmdb curl -s -o /dev/null -w '%{http_code}' --unix-socket "$socket" -d "$report" http://localhost/load-test/check-in)"
docker rm -f fleet-cmdb fills-the-volume > /dev/null
docker volume rm -f load-test-ci > /dev/null

echo "== a deploy whose load testing fails"
# A step of the app that would run again now fails: the load test's image is built on the finished app image, so none does.
sed -i 's/^FROM base AS build$/&\nRUN exit 1/' "$deploy_dir/build-$second/server/Dockerfile"
expect "the load test's image needs no step of the app's" 0 "$(docker build -q --target loadtest --build-arg "APP=fleet-cmdb:$second" \
  --build-context api=docs/api --build-context trust=agent/trust --build-context release-keys=agent/release-keys "$deploy_dir/build-$second/server" > /dev/null 2>&1; echo $?)"
ship "$second"
# A volume that something else uses cannot be made new.
docker volume create fleet-cmdb_loadtest_app > /dev/null
docker run -d --name holds-the-volume --network none -v fleet-cmdb_loadtest_app:/v --entrypoint sleep "fleet-cmdb:$second" 600 > /dev/null
deploy "$second" false true
expect "succeeds" 0 "$rc"
contains "and warns of the volume" "load testing will not answer, because its volume fleet-cmdb_loadtest_app could not be made" "$out"
expect "and builds nothing for load testing" 0 "$(grep -c 'load testing: build' <<< "$out" || true)"
serves "after it"
expect "no container of it runs" "" "$(docker ps -aq --filter "name=^$test\$")"
sleep 20 # over 30 seconds since the check-in above
contains "the tab says not answering" "Load testing is not answering." "$(tab)"
docker rm -f holds-the-volume > /dev/null
# shellcheck disable=SC2016 # matched as written
sed -i 's/^FROM $APP AS loadtest$/&\nRUN echo "no such package" >\&2; exit 1/' "$deploy_dir/build-$second/server/Dockerfile"
deploy "$second" false true
expect "so does one whose load-test image cannot be built" 0 "$rc"
contains "it warns" "load testing will not answer, because its image could not be built" "$out"
serves "after that"
expect "no container of it runs either" "" "$(docker ps -aq --filter "name=^$test\$")"

echo "== turned off"
deploy "$first" false false
expect "the deploy succeeds with no warning" "0 0" "$rc $(warnings)"
serves "with load testing off"
expect "no container, volume or image of it is left" "" \
  "$(docker ps -a --format '{{.Names}}' | grep loadtest || true)$(docker volume ls -q | grep loadtest || true)$(docker images --format '{{.Repository}}' | grep loadtest || true)"
expect "the app has nothing of it" 0 "$(docker inspect fleet-cmdb | grep -c -i -e loadtest -e load_test -e load-test || true)"
contains "the tab says how to turn it on" "Load testing is turned off Turn it onIn GitHub, set the variable FLEET_LOAD_TEST to true." "$(tab)"

rm -rf "$deploy_dir" "$RUNNER_TEMP/load-test-app.env" "$RUNNER_TEMP/load-test-deploy.log"
if [ "$failed" -ne 0 ]; then docker logs --tail 60 fleet-cmdb; exit 1; fi
