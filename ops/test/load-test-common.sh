# shellcheck shell=bash disable=SC2034 # what the scripts that source this file use
# What load-test-deploy.sh and load-test-run.sh share: deploying with the real deploy.sh, and the app and the load test's
# container as Deploy CI has them. It needs DASHBOARD, AGENT (hostnames), TLS_DIR, DEPLOY_HTTPS_PORT, RUNNER_TEMP and
# GITHUB_SHA.

failed=0
expect() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$2', got '$3'"; failed=1; fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "ok   $1"; else echo "FAIL $1: '$2' not in: $3"; failed=1; fi; }
test=fleet-cmdb-loadtest
socket=/run/load-test/app/app.sock
deploy_dir="$RUNNER_TEMP/deploy-load-test"
mkdir -p "$deploy_dir"
(umask 077 && docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' fleet-cmdb | grep . | grep -v -e '^SOLID_QUEUE_IN_PUMA=' -e LOAD_TEST > "$RUNNER_TEMP/load-test-app.env")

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
first="$GITHUB_SHA" second="${GITHUB_SHA%?}x"
