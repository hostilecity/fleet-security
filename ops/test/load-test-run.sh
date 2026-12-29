#!/usr/bin/env bash
# Load tests on a real Docker (FR-S.8, AC-5.2, AC-5.4), started and stopped as an operator does: whatever ends one, nothing of
# it is left, and the tab says why. Deploy CI runs it after load-test-deploy.sh, on the app and PostgreSQL it already has.
set -euo pipefail

# shellcheck source=ops/test/load-test-common.sh
. "$(dirname "${BASH_SOURCE[0]}")/load-test-common.sh"

operator() { docker exec -i -e "LOAD_TEST_DO=$1" fleet-cmdb bin/rails runner - < ops/test/load-test-operator.rb 2> /dev/null; }
real() { docker exec postgres psql -U postgres -d cmdb_production -Atc "$1"; }
simulated() { in_test psql -h /data/load-test/sockets -U cmdb -d cmdb_production -Atc "$1"; }
last() { real "SELECT $1 FROM load_test_runs ORDER BY id DESC LIMIT 1"; }
# until_true SECONDS WHAT COMMAND...: waits for it, and fails the check when it does not come.
until_true() {
  local seconds="$1" what="$2" from=$SECONDS
  shift 2
  while ! "$@" > /dev/null 2>&1; do
    if ((SECONDS - from > seconds)); then
      echo "FAIL $what: not within $seconds seconds. $(real "SELECT state, end_reason, hosts_done FROM load_test_runs ORDER BY id DESC LIMIT 1"); $(docker logs --tail 40 "$test" 2>&1 | tail -n 12)"
      failed=1
      return 0
    fi
    sleep 0.5
  done
  echo "ok   $what (after $((SECONDS - from)) s)"
}
is() { [ "$(last state)" = "$1" ]; }
has_hosts() { [ "$(last hosts_done)" -ge "$1" ]; }
start() { # start HOSTS DATA [ARRIVAL]: as the operator does
  contains "a test of $1 $2 hosts starts" "Setting up" "$(operator "start $1 $2 60 ${3:-gradual}")"
}
# The supervisor's process on the runner: Docker's own init is beside it.
# The first of the two started the other, its watchdog.
supervisor() { docker top "$test" -o pid,args | awk '/load-test-supervisor/ && !/docker-init/ { print $1 }' | sort -n | head -n 1; }
# The deploy's container, made again with further options.
again() {
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$test" | grep -E '^(APP_REVISION|FLEET_(DASHBOARD|AGENT)_HOST|LOAD_TEST_)' > "$RUNNER_TEMP/load-test.env"
  docker rm -f "$test" > /dev/null
  docker run -d --init --name "$test" --network none --restart unless-stopped --cap-drop ALL --security-opt no-new-privileges --user 1000:1000 --memory 4096m --shm-size 512m \
    -v fleet-cmdb_loadtest_app:/run/load-test/app:ro -v fleet-cmdb_loadtest_copy:/run/load-test/copy --env-file "$RUNNER_TEMP/load-test.env" "$@" \
    "fleet-cmdb-loadtest:$first" > /dev/null
  wait_for_check_in
  sleep 6
}
# shellcheck disable=SC2016 # expanded in the container
processes() { in_test sh -c 'for p in /proc/[0-9]*; do [ "${p#/proc/}" = "$$" ] || cat "$p/comm"; done' 2> /dev/null | sort | uniq -c | xargs; }
hosts_before="$(real "SELECT count(*) FROM hosts")"
runs="$(real "SELECT count(*) FROM load_test_runs")"
audited() { real "SELECT count(*) FROM audit_entries WHERE action LIKE 'load_test.%'"; }
entries="$(audited)"
# ended REASON WHAT: the test is over for that reason, and nothing of it is left anywhere but its row and two audit entries.
ended() {
  until_true 40 "$2: it is over" is finished
  runs=$((runs + 1)) entries=$((entries + 2))
  expect "$2: because" "$1" "$(last end_reason)"
  expect "$2: its folder is gone, with everything in it" "" "$(in_test ls -A /data)"
  expect "$2: its dashboard's socket is gone" "" "$(in_test ls -A /run/load-test/copy)"
  expect "$2: no shared memory is left" "" "$(in_test ls -A /dev/shm)"
  expect "$2: only the supervisor and its watchdog run" "1 docker-init 2 ruby" "$(processes | sed 's/ 1 sh$//')"
  expect "$2: the real database has its row, two audit entries, and none of its hosts" "$runs $entries $hosts_before 0" \
    "$(real "SELECT count(*) FROM load_test_runs") $(audited) $(real "SELECT count(*) FROM hosts") $(real "SELECT count(*) FROM hosts WHERE name LIKE 'sim-%'")"
}

# probe FILE: asks the real server for /health (76 queries) every 100 ms, a new connection each time, until the file is gone.
probe() {
  python3 - "$1" "$AGENT" "$DEPLOY_HTTPS_PORT" << 'PY'
import http.client, os, socket, ssl, sys, time
flag, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
context = ssl._create_unverified_context()
times = {"/health": [], "/up": []}
while os.path.exists(flag):
    for path in times:
        started = time.monotonic()
        connection = http.client.HTTPSConnection("127.0.0.1", port, context=context, timeout=30)
        connection.request("GET", path, headers={"Host": host})
        connection.getresponse().read()
        connection.close()
        times[path].append((time.monotonic() - started) * 1000)
        time.sleep(0.05)
for path, ms in times.items():
    ms.sort()
    at = lambda share: ms[min(int(len(ms) * share), len(ms) - 1)]
    print(f"  {path}: {len(ms)} requests, half within {at(0.5):.0f} ms, 95% within {at(0.95):.0f}, 99% within {at(0.99):.0f}, slowest {ms[-1]:.0f}")
PY
}

echo "== start 300 realistic hosts, see them, stop"
ship "$first"
deploy "$first" false true
expect "the deploy succeeds with no warning" "0 0" "$rc $(warnings)"
wait_for_check_in
df -h --output=size,avail / | xargs echo "disk:"
probing="$RUNNER_TEMP/probing"
touch "$probing"
probe "$probing" > "$RUNNER_TEMP/probe-before" & probe_pid=$!
sleep 30
rm "$probing"
wait "$probe_pid"
hosts="${LOAD_TEST_MEASURE_HOSTS:-300}"
began=$SECONDS
start "$hosts" realistic
touch "$probing"
probe "$probing" > "$RUNNER_TEMP/probe-during" & probe_pid=$!
until_true 60 "the page says that it is being set up" is setting_up
until_true 600 "every host is made" is running
rm "$probing"
wait "$probe_pid"
echo "set-up of $hosts realistic hosts: $((SECONDS - began)) s, $(in_test du -sh /data/load-test | cut -f1) of disk"
echo "the real server's answers before, and during the set-up:"
cat "$RUNNER_TEMP/probe-before" "$RUNNER_TEMP/probe-during"
contains "the container's log says what the set-up spent its time on" "set-up: $hosts of $hosts hosts made" "$(docker logs "$test" 2>&1 | grep "set-up:" | tail -n 1)"
expect "they are all there, half of them Ubuntu" "$hosts $((hosts / 2))" \
  "$(simulated "SELECT count(*) FROM hosts WHERE name LIKE 'sim-%'") $(simulated "SELECT count(*) FROM host_inventories WHERE stable #>> '{os,id}' = 'ubuntu'")"
expect "with about 4,450 findings each" yes "$(simulated "SELECT CASE WHEN count(*) BETWEEN $hosts * 4400 AND $hosts * 4500 THEN 'yes' ELSE count(*)::text END FROM vulnerability_findings")"
expect "PostgreSQL writes as safely as the real one again" "on on on" "$(simulated "SHOW fsync") $(simulated "SHOW full_page_writes") $(simulated "SHOW synchronous_commit")"

echo "-- their agents bring them online (AC-5.1)"
all_online() { [ "$(last hosts_online)" = "$hosts" ]; }
until_true 120 "every host is online" all_online
contains "the page says so" "All $hosts hosts are online" "$(operator page)"
sleep 120
expect "two minutes later none was lost, and every request was answered in time" "$hosts $hosts f f" "$(last hosts_online) $(last lowest_online) $(last fell_behind) $(last own_limit)"
echo "requests a second due and answered, 95% within (ms): $(last requests_due) $(last requests_answered) $(last response_ms); memory $(docker stats --no-stream --format '{{.MemUsage}}' "$test"); load $(cut -d' ' -f1-3 /proc/loadavg)"
expect "as many requests as real hosts would send" yes "$(last "CASE WHEN requests_due BETWEEN hosts * 0.017 AND hosts * 0.028 THEN 'yes' ELSE requests_due::text END")"
sent() { simulated "SELECT count(*) > 0 FROM $1_report_receipts WHERE received_at > now() - interval '3 minutes'"; }
expect "they sent reports" t "$(sent inventory)"

echo "== the simulated fleet in its own dashboard (AC-5.3), signed in as an operator"
site="https://$DASHBOARD:$DEPLOY_HTTPS_PORT"
cookie="$(operator cookie)"
fleet() { curl -sk --path-as-is --max-time 20 --resolve "$DASHBOARD:$DEPLOY_HTTPS_PORT:127.0.0.1" -b "$cookie" "$@"; }
fleet_code() { fleet -o /dev/null -w '%{http_code}' "$@"; }
opens() { [ "$(fleet_code "$site/load-test/fleet/")" = 200 ]; }
until_true 60 "it opens" opens
contains "with the simulated hosts" "sim-0000001.example.lan" "$(fleet "$site/load-test/fleet/")"
expect "signed out, it asks for a sign-in" "302 $site/sign_in" "$(curl -sk --resolve "$DASHBOARD:$DEPLOY_HTTPS_PORT:127.0.0.1" -o /dev/null -w '%{http_code} %{redirect_url}' "$site/load-test/fleet/")"
expect "nothing but a GET is passed on" "404 404 404" "$(fleet_code -X POST "$site/load-test/fleet/hosts") $(fleet_code -X DELETE "$site/load-test/fleet/hosts/1") $(fleet_code -X PATCH "$site/load-test/fleet/settings")"
expect "no way out of it" "404 404 404" "$(fleet_code "$site/load-test/fleet/../fleet/../settings") $(fleet_code "$site/load-test/fleet/%2e%2e/settings") $(fleet_code "$site/load-test/fleet/..%2fsettings")"
contains "a page that changes things is not available" "Not available in the simulated fleet" "$(fleet "$site/load-test/fleet/settings")"
expect "the copy listens on its loopback only, for the agents" "127.0.0.1:3443" "$(in_test sh -c 'cat /proc/net/tcp /proc/net/tcp6' | awk '$4 == "0A" { print $2 }' | sed 's/^0100007F:0D73$/127.0.0.1:3443/' | sort -u | xargs)"
contains "the simulated dashboard shows them online" "$hosts Online" "$(fleet "$site/load-test/fleet/" | sed -e 's/<[^>]*>/ /g' | xargs -0 | tr -s ' \n' ' ')"
echo "-- in a browser"
# shellcheck disable=SC2016 # expanded in the container
puma='for p in /proc/[0-9]*; do if grep -qa "^puma" "$p/cmdline"; then kill "-$0" "${p#/proc/}"; fi; done'
in_browser() { # in_browser usual|hostile
  AGE="docker exec postgres psql -U postgres -d cmdb_production -qc \"UPDATE operator_sessions SET last_seen_at = now() AT TIME ZONE 'utc' - interval '1 hour'\"" \
    SEEN="docker exec postgres psql -U postgres -d cmdb_production -Atc \"SELECT round(extract(epoch FROM (now() AT TIME ZONE 'utc') - max(last_seen_at)) / 60) FROM operator_sessions\"" \
    URL="$site" COOKIE="$cookie" FREEZE="docker exec $test sh -c '$puma' STOP" THAW="docker exec $test sh -c '$puma' CONT" \
    END="docker exec -i -e LOAD_TEST_DO=stop fleet-cmdb bin/rails runner - < ops/test/load-test-operator.rb > /dev/null 2>&1" timeout 400 node ops/test/load-test-browser.mjs "$1" || failed=1
}
in_browser usual # which stops the test at its end
ended operator "stopped on request"
contains "the summary says what was seen: the copy was held up by this check for a while" "This server did not keep up with $hosts hosts They stayed online, but not every request was answered in time." "$(operator page-of-last | sed 's/hostsThey/hosts They/')"

echo "== a copy that has been taken over"
start 50 light
until_true 120 "it runs" is running
until_true 60 "its dashboard opens" opens
script="$(fleet "$site/load-test/fleet/" | grep -o '/assets/load_test_refresh-[0-9a-f]*\.js')"
docker cp ops/test/load-test-hostile.rb "$test:/tmp/hostile.rb"
docker exec -d "$test" ruby /tmp/hostile.rb /run/load-test/copy/copy.sock "$script"
hostile() { fleet "$site/load-test/fleet/" | grep -q '<h1>hostile</h1>'; } # its heading passes; what else does, the browser says
until_true 20 "it answers in the place of the dashboard" hostile
sent="$(fleet -H 'Authorization: Bearer none' -H 'X-Something: else' "$site/load-test/fleet/headers" | tr -d '\r' | sed -n '/<pre>/,/<\/pre>/p' | sed -e 's/.*<pre>//' -e 's/<\/pre>.*//' | grep -v '^$' | cut -d: -f1 | xargs)"
expect "it gets the path and three headers, and no cookie" "GET /load-test/fleet/headers HTTP/1.0 Host Accept User-Agent" "$sent"
got="$(fleet -D - -o /dev/null "$site/load-test/fleet/" | tr -d '\r')"
expect "none of its headers comes back" "" "$(grep -i -e stolen -e unsafe-inline -e allowall -e access-control <<< "$got" || true)"
expect "the real server's policy is there, once" "1 1 1" "$(grep -ci "^content-security-policy: default-src 'none'; script-src $site$script;" <<< "$got") $(grep -ci '^content-security-policy' <<< "$got") $(grep -ci '^x-frame-options: DENY$' <<< "$got")"
contains "its page for a host that is not there is not shown" "There is no such page in the simulated fleet" "$(fleet "$site/load-test/fleet/missing")"
contains "a page of 100,000 small elements is not shown" "This page is too long to show with so many hosts" "$(fleet "$site/load-test/fleet/many")"
for page in huge endless; do expect "too long to show: $page" 413 "$(fleet_code "$site/load-test/fleet/$page")"; done
for page in script.js away out leaves; do expect "not passed on: $page" 503 "$(fleet_code "$site/load-test/fleet/$page")"; done
for page in trickle silent; do
  took="$(fleet -o /dev/null -w '%{http_code} %{time_total}' "$site/load-test/fleet/$page")"
  expect "given up after 5 seconds: $page" "503 5" "${took%.*}"
done
echo "-- in a browser"
in_browser hostile
in_test sh -c 'rm /run/load-test/copy/copy.sock && ln -s /run/load-test/app/app.sock /run/load-test/copy/copy.sock'
expect "a link in the socket's place is not followed" 503 "$(fleet_code "$site/load-test/fleet/")"
contains "the operator stops it" "Stopping" "$(operator stop)"
ended operator "a copy taken over"
contains "the tab lists it" "Previous tests" "$(operator page)"

echo "== hosts that stay offline"
start 50 light offline
until_true 120 "it runs" is running
until_true 60 "its dashboard opens" opens
sleep 10
expect "no agents and no jobs run" "" "$(docker top "$test" -o pid,args | grep -E 'load-test-agents|solid-queue|bin/jobs' || true)"
expect "every host is offline" "50 0" "$(simulated "SELECT count(*), count(*) FILTER (WHERE liveness_status = 'online') FROM host_liveness JOIN hosts ON hosts.id = host_id WHERE name LIKE 'sim-%'" | tr '|' ' ')"
contains "the page says so" "50 simulated hosts They stay offline." "$(operator page | sed 's/hostsThey/hosts They/')"
operator stop > /dev/null
ended operator "one with hosts that stay offline"
contains "so does the summary, and nothing of a limit" "50 of 50 hosts made" "$(operator page-of-last)"

echo "== 1,000 hosts all at once"
start 1000 light together
until_true 300 "every host is made" is running
thousand_online() { [ "$(last hosts_online)" = 1000 ]; }
until_true 180 "every host is online" thousand_online
caught_up() { [ -n "$(last caught_up_seconds)" ]; }
until_true 300 "the server catches up" caught_up
echo "seconds to catch up, requests a second due and answered, 95% within (ms): $(last caught_up_seconds) $(last requests_due) $(last requests_answered) $(last response_ms); memory $(docker stats --no-stream --format '{{.MemUsage}}' "$test")"
contains "the page says how long it took" "Time to catch up" "$(operator page)"
changes_evaluated() { [ "$(simulated "SELECT count(*) > 0 FROM cis_result_changes WHERE from_result = 'fail' AND to_result = 'pass' AND occurred_at > '$(last running_at)'")" = t ]; }
until_true 240 "changed reports are stored, and evaluated" changes_evaluated
expect "they sent reports of each kind" "t t t" "$(sent inventory) $(sent config) $(sent package)"
operator stop > /dev/null
ended operator "all at once"

echo "== stopped in the middle of the set-up"
start 300 realistic
until_true 120 "it has made some hosts" has_hosts 20
operator stop > /dev/null
ended operator "stopped during the set-up"

echo "== the supervisor is killed in the middle of the set-up"
start 300 realistic
until_true 120 "it has made some hosts" has_hosts 20
sudo kill -9 "$(supervisor)"
ended interrupted "the supervisor killed"
contains "its log says how far the set-up was" "of 300 hosts made" "$(docker logs "$test" 2>&1 | grep "set-up:" | tail -n 1)"

echo "== the test's PostgreSQL is killed"
start 300 light
until_true 120 "it has made some hosts" has_hosts 1
# shellcheck disable=SC2016 # expanded in the container
in_test sh -c 'kill -9 "$(head -n 1 /data/load-test/postgresql/postmaster.pid)"'
ended process "its PostgreSQL killed"

echo "== a deploy during a test"
start 300 realistic
until_true 120 "it has made some hosts" has_hosts 20
deploy "$first" false true
expect "the deploy succeeds with no warning" "0 0" "$rc $(warnings)"
serves "after it"
ended deploy "a deploy"

echo "== the time limit"
start 50 light
until_true 120 "it runs" is running
real "UPDATE load_test_runs SET minutes = 1 WHERE state = 'running'" > /dev/null
until_true 75 "it ends" is finished
ended time "the time limit"
expect "after its minute" yes "$(last "CASE WHEN extract(epoch FROM ended_at - running_at) BETWEEN 57 AND 66 THEN 'yes' ELSE (ended_at - running_at)::text END")"

echo "== the app restarts during a test"
start 50 light
until_true 120 "it runs" is running
docker restart fleet-cmdb > /dev/null
for _ in $(seq 1 60); do docker exec fleet-cmdb curl -fsS -o /dev/null http://localhost:3000/up 2> /dev/null && break; sleep 1; done
sleep 35 # longer than it may go without an answer
expect "it goes on" "running 50" "$(last state) $(simulated "SELECT count(*) FROM hosts")"
echo "-- and when the app stays away"
docker stop fleet-cmdb > /dev/null
until_true 45 "the test ends without being told" in_test sh -c '! [ -e /data/load-test ]'
docker start fleet-cmdb > /dev/null
ended unanswered "the app away for over 30 seconds"

echo "== the automatic stop: the real server becomes slow"
start 50 light
until_true 120 "it runs" is running
docker pause fleet-cmdb > /dev/null # it takes connections and does not answer, as a server with no processor time left
until_true 20 "the test ends without being told" in_test sh -c '! [ -e /data/load-test ]'
docker unpause fleet-cmdb > /dev/null
ended slow "the real server slow"
contains "the page says so" "Stopped automatically: your real server was slowing down. At " "$(operator page-of-last | sed 's/down\.At/down. At/')"

echo "== a check that never returns"
# Stand-ins for du, which measures the disk, and for timeout, which would end it: each hangs while its file in /tmp is there.
docker cp "$test:/usr/bin/timeout" "$RUNNER_TEMP/real-timeout"
for tool in du timeout; do printf '#!/bin/sh\nif [ -e /tmp/hang-%s ]; then exec sleep 100000; fi\nexec %s "$@"\n' "$tool" "$([ "$tool" = du ] && echo /real/du || echo /real/timeout)" > "$RUNNER_TEMP/$tool"; done
docker cp "$test:/usr/bin/du" "$RUNNER_TEMP/real-du"
chmod 755 "$RUNNER_TEMP/du" "$RUNNER_TEMP/timeout" "$RUNNER_TEMP/real-du" "$RUNNER_TEMP/real-timeout"
again -v "$RUNNER_TEMP/du:/usr/bin/du:ro" -v "$RUNNER_TEMP/timeout:/usr/bin/timeout:ro" -v "$RUNNER_TEMP/real-du:/real/du:ro" -v "$RUNNER_TEMP/real-timeout:/real/timeout:ro"
gone() { in_test sh -c '! [ -e /data/load-test ]'; }
echo "-- du hangs: its own time limit ends it, and the test"
start 300 realistic
until_true 120 "it has made some hosts" has_hosts 20
in_test touch /tmp/hang-du
until_true 40 "the test ends" gone
in_test rm /tmp/hang-du
ended disk_slow "du hung"
echo "-- nothing ends the check, during the set-up: the watchdog ends the supervisor"
start 300 realistic
until_true 120 "it has made some hosts" has_hosts 20
in_test touch /tmp/hang-timeout
until_true 45 "the test ends" gone
in_test rm /tmp/hang-timeout
ended interrupted "a check hung during the set-up"
echo "-- the same in a running test, when the operator presses Stop"
start 50 light
until_true 120 "it runs" is running
in_test touch /tmp/hang-timeout
operator stop > /dev/null
until_true 45 "the test ends" gone
in_test rm /tmp/hang-timeout
ended operator "a check hung before Stop"

echo "== the disk fills up until the test's PostgreSQL stops for good"
# A disk of its own as /data, 15 GB on paper, so that filling it does not fill the runner's. The container is otherwise the
# deploy's: its options are read back from it.
truncate -s 15G "$RUNNER_TEMP/disk.img" && mkfs.ext4 -q -m 0 "$RUNNER_TEMP/disk.img"
mkdir -p "$RUNNER_TEMP/disk" && sudo mount -o loop "$RUNNER_TEMP/disk.img" "$RUNNER_TEMP/disk" && sudo rmdir "$RUNNER_TEMP/disk/lost+found" && sudo chown 1000:1000 "$RUNNER_TEMP/disk"
again -v "$RUNNER_TEMP/disk:/data"
start 300 realistic
until_true 120 "it has made some hosts" has_hosts 20
held="$(supervisor)"
sudo kill -STOP "$held" # so that it cannot step in first, and for less than the 30 seconds after which its watchdog would
# Nearly all of the disk is taken at once, without writing to it, and only the rest is written.
room="$(df -B1 --output=avail "$RUNNER_TEMP/disk" | tail -n 1)"
sudo fallocate -l "$((room - 200000000))" "$RUNNER_TEMP/disk/filler"
sudo dd if=/dev/zero of="$RUNNER_TEMP/disk/filler" bs=1M oflag=append conv=notrunc status=none || true
postgres_stopped() { in_test grep -q 'No space left on device' /data/load-test/log && ! in_test sh -c 'cat /proc/[0-9]*/stat 2> /dev/null' | grep -qE '^[0-9]+ \(postgres\) [^Z]'; }
until_true 60 "its PostgreSQL has stopped" postgres_stopped
# For the log only: its own last words may not have fitted on the disk.
in_test grep -a -m 3 -e PANIC -e 'No space' /data/load-test/log || true
sudo kill -CONT "$held"
until_true 40 "the test is over" is finished
expect "because" disk "$(last end_reason)"
docker logs -t --tail 12 "$test" 2>&1 | cut -c12-170
sudo rm "$RUNNER_TEMP/disk/filler"
ended disk "the disk full"
docker rm -f "$test" > /dev/null
sudo umount "$RUNNER_TEMP/disk"
rm -rf "$RUNNER_TEMP/disk.img" "$RUNNER_TEMP/disk"

echo "== turned off"
deploy "$first" false false
expect "the deploy succeeds with no warning" "0 0" "$rc $(warnings)"
expect "no container, volume or image of it is left" "" \
  "$(docker ps -a --format '{{.Names}}' | grep loadtest || true)$(docker volume ls -q | grep loadtest || true)$(docker images --format '{{.Repository}}' | grep loadtest || true)"

rm -rf "$deploy_dir" "$RUNNER_TEMP/load-test-app.env" "$RUNNER_TEMP/load-test-deploy.log" "$RUNNER_TEMP"/probe-* "$RUNNER_TEMP/load-test.env" "$RUNNER_TEMP"/{real-,}{du,timeout}
if [ "$failed" -ne 0 ]; then docker logs --tail 60 fleet-cmdb; exit 1; fi
