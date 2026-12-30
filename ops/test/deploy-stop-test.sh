#!/usr/bin/env bash
# What a deploy and a restart do to a job that is running (#677), with the real deploy.sh: background jobs run inside the
# app container, no job may be marked failed, and one that did not end runs again in the new process. Deploy CI runs it
# once deploy.sh has deployed the app. It needs DASHBOARD, AGENT, TLS_DIR, DEPLOY_HTTPS_PORT, RUNNER_TEMP and GITHUB_SHA.
#
# It also prints how long the app did not answer, for whoever changes how the app is stopped or started.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
# shellcheck source=ops/test/load-test-common.sh
. ops/test/load-test-common.sh

queue() { docker exec postgres psql -U postgres -d cmdb_production_queue -Atc "$1"; }
# Solid Queue's own job for a recurring command: it runs as long as it is told to.
job="class_name = 'SolidQueue::RecurringJob' AND arguments LIKE '%sleep 600%'"
running() { queue "SELECT count(*) FROM solid_queue_claimed_executions c JOIN solid_queue_jobs j ON j.id = c.job_id JOIN solid_queue_processes p ON p.id = c.process_id WHERE $job AND p.created_at > '$1'"; }
wait_for_job() { for _ in $(seq 1 30); do [ "$(running "$1")" = 0 ] || return 0; sleep 1; done; }
now() { queue "SELECT now() AT TIME ZONE 'utc'"; }

# An upload to the app that stops after its first bytes and stays open. Prints how it ended.
stalled_upload() {
  python3 - "$AGENT" "$DEPLOY_HTTPS_PORT" "$TLS_DIR/ca.pem" << 'PY'
import socket, ssl, sys, time
host, port, ca = sys.argv[1:]
upload = ssl.create_default_context(cafile=ca).wrap_socket(socket.create_connection(("127.0.0.1", int(port))), server_hostname=host)
upload.sendall(f"POST /api/v1/heartbeat HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{{".encode())
upload.settimeout(300)
start = time.time()
try:
    answer = upload.recv(100).split(b"\r\n")[0].decode() or "closed"
except OSError as error:
    answer = type(error).__name__
print(f"     the stalled upload ended after {time.time() - start:.0f} s: {answer}")
PY
}

# Asks for /up five times a second until the file is gone, then prints the longest time without an answer.
watch_outage() {
  local at last='' longest=0
  while [ -e "$RUNNER_TEMP/watch-outage" ]; do
    if [ "$(code --max-time 1 "$url/up" || true)" = 200 ]; then
      at="$(date +%s%3N)"
      if [ -n "$last" ] && ((at - last > longest)); then longest=$((at - last)); fi
      last="$at"
    fi
    sleep 0.2
  done
  echo "     without an answer for $((longest / 1000)).$((longest % 1000 / 100)) s"
  echo "$longest" > "$RUNNER_TEMP/outage"
}

# during WHAT COMMAND...: runs the command, which replaces or restarts the app, and checks what became of the job.
during() {
  local what="$1" before watcher follower
  shift
  touch "$RUNNER_TEMP/watch-outage"
  watch_outage & watcher=$!
  # The old container's log, which goes with it.
  docker logs -f --tail 50 fleet-cmdb > "$RUNNER_TEMP/old-app.log" 2>&1 & follower=$!
  sleep 1
  before="$(now)"
  "$@"
  for _ in $(seq 1 60); do [ "$(code --max-time 1 "$url/up" || true)" = 200 ] && break; sleep 1; done
  sleep 1
  rm -f "$RUNNER_TEMP/watch-outage"
  wait "$watcher"
  # No request or job may hold the stop for longer than about 16 s, and the new app starts in a few.
  expect "$what: the app was not stopped by Docker's limit" yes "$([ "$(cat "$RUNNER_TEMP/outage")" -lt 25000 ] && echo yes || echo no)"
  kill "$follower" 2> /dev/null || true # it ends with the old container
  wait "$follower" || true
  if [ "$(cat "$RUNNER_TEMP/outage")" -ge 25000 ]; then echo "the old app's log:"; tail -n 100 "$RUNNER_TEMP/old-app.log"; fi
  [ -n "$(queue "SELECT 1 FROM solid_queue_jobs WHERE $job LIMIT 1")" ] || return 0
  wait_for_job "$before"
  # Solid Queue finds a dead process by its last sign of life, 5 minutes old, and marks its jobs failed: those 5 minutes
  # pass here at once.
  docker exec fleet-cmdb bin/rails runner '
    SolidQueue::Process.where(created_at: ...Time.zone.parse(ARGV.first)).update_all(last_heartbeat_at: 10.minutes.ago)
    SolidQueue::Process.prune' "$before UTC"
  expect "$what: no job is marked failed" "" \
    "$(queue "SELECT j.class_name || ' ' || (f.error::json->>'exception_class') FROM solid_queue_failed_executions f JOIN solid_queue_jobs j ON j.id = f.job_id")"
  expect "$what: the job that was running runs again" 1 "$(running "$before")"
  expect "$what: /health says that no job failed" ok \
    "$(docker exec fleet-cmdb curl -s http://localhost:3000/health | sed -n 's/.*"failed_jobs":"\([a-z]*\)".*/\1/p')"
  queue "DELETE FROM solid_queue_jobs WHERE $job OR id IN (SELECT job_id FROM solid_queue_failed_executions)" > /dev/null
}
start_job() {
  docker exec fleet-cmdb bin/rails runner 'SolidQueue::RecurringJob.perform_later("sleep 600")'
  wait_for_job 2000-01-01
  expect "a job is running" 1 "$(running 2000-01-01)"
}
# shellcheck disable=SC2317 # called through during
deploys() {
  deploy "$first" false false
  expect "the deploy succeeds with no warning" "0 0" "$rc $(grep -c 'warning: ' <<< "$out" || true)"
}

ship "$first"
queue "DELETE FROM solid_queue_jobs WHERE id IN (SELECT job_id FROM solid_queue_failed_executions)" > /dev/null

echo "== a deploy with no job running"
during "an idle deploy" deploys
expect "docker stop and docker restart give the app the deploy's 30 s too" 30 "$(docker inspect -f '{{.Config.StopTimeout}}' fleet-cmdb)"

echo "== a deploy while a job runs"
start_job
during "a deploy" deploys

echo "== a deploy while a job runs and an upload has stalled, which holds up Puma's stop"
start_job
stalled_upload & upload=$!
sleep 2
during "with a stalled upload" deploys
wait "$upload"

echo "== docker restart, as the guides say it, with both"
start_job
stalled_upload & upload=$!
sleep 2
during "a restart" docker restart fleet-cmdb
wait "$upload"

if [ "$failed" -ne 0 ]; then docker logs --tail 100 fleet-cmdb; fi
exit "$failed"
