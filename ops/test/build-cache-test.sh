#!/usr/bin/env bash
# Tests the clean-up at the end of ops/deploy/deploy.sh (#530) against a stub `docker`: what it removes, and that one that
# fails, hangs or is unknown to an older Docker is a warning on a deploy that passes. Deploy CI runs it, and then tries
# the clean-up itself on a real Docker. It needs bash, flock and timeout.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
failed=0
expect() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$2', got '$3'"; failed=1; fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "ok   $1"; else echo "FAIL $1: '$2' not in: $3"; failed=1; fi; }

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/bin" "$root/home" "$root/deploy" "$root/state"
real_timeout="$(command -v timeout)"
export HOME="$root/home" STUB_STATE="$root/state" REAL_TIMEOUT="$real_timeout" PATH="$root/bin:$PATH" DEPLOY_HTTPS_PORT=9445
printf '#!/bin/sh\n' > "$root/bin/ss"
cat > "$root/bin/docker" << 'EOF'
#!/usr/bin/env bash
s="$STUB_STATE"
echo "$*" >> "$s/calls"
case "$1 ${2:-}" in
  "container inspect") exit 1 ;; # no app container yet
  "builder prune") mode="$(cat "$s/builder")" ;;
  "image prune") mode="$(cat "$s/image")" ;;
  *) mode=ok ;;
esac
case "$1 ${2:-}" in "builder prune" | "image prune" | rmi* | "run -d")
  echo "$1: $(flock -n "$HOME/.local/state/fleet-cmdb/backup.lock" true && echo free || echo held)" >> "$s/lock" ;;
esac
[ "$1" != images ] || echo old
case "$*" in exec*SolidQueue::Process*) echo "job workers: 3" ;; esac # the job workers
case "$mode" in
  fail) printf 'Error response from daemon:\nno space left on device\n' >&2; exit 1 ;;
  unknown) echo "docker: 'builder' is not a docker command." >&2; exit 1 ;;
  hang) sleep 60 ;; # a child that keeps the output open, as Docker's build plugin is
esac
exit 0
EOF
# The script's time limit, noted and made short.
cat > "$root/bin/timeout" << 'EOF'
#!/usr/bin/env bash
echo "timeout $*" >> "$STUB_STATE/calls"
exec "$REAL_TIMEOUT" -k 1 1 "${@:4}"
EOF
chmod +x "$root/bin/docker" "$root/bin/ss" "$root/bin/timeout"

# deploy BUILDER IMAGE: runs deploy.sh with these answers to the two prunes, setting out and rc.
deploy() {
  : > "$STUB_STATE/calls"
  : > "$STUB_STATE/lock"
  echo "$1" > "$STUB_STATE/builder"
  echo "$2" > "$STUB_STATE/image"
  echo PGHOST=postgres > "$root/deploy/fleet-cmdb.env"
  out="$(bash "$repo/ops/deploy/deploy.sh" "$root/deploy" abc fleet-db false 2>&1)" && rc=0 || rc=$?
}
warnings() { grep -c '^::warning::' <<< "$out" || true; }

echo "== a deploy that cleans up"
deploy ok ok
expect "it succeeds with no warning" "0 0" "$rc $(warnings)"
expect "and removes old images, then the build cache unused for 3 days, each in at most 5 minutes" \
  "timeout -k 10 300 docker image prune -f|image prune -f|timeout -k 10 300 docker builder prune -f --filter until=72h|builder prune -f --filter until=72h" \
  "$(tail -n 4 "$STUB_STATE/calls" | paste -sd '|')"
expect "no other prune, and nothing on volumes but making the app's and removing the load test's" \
  "volume create fleet-cmdb_storage|volume rm -f fleet-cmdb_loadtest_app|volume rm -f fleet-cmdb_loadtest_copy" \
  "$(grep -e volume -e 'system prune' -e 'container prune' "$STUB_STATE/calls" | grep -v -e '^run ' -e '^timeout ' | paste -sd '|')"
expect "the backup lock covers the app's start and its old images, not the load test's old images and the clean-up" "run: held|rmi: held|rmi: free|image: free|builder: free" \
  "$(paste -sd '|' "$STUB_STATE/lock")"

echo "== a clean-up that fails"
deploy fail ok
expect "the deploy succeeds with a warning" "0 1" "$rc $(warnings)"
contains "that says what and why, on one line" "removing unused build cache failed or took over 5 minutes: Error response from daemon: no space left on device." "$out"
deploy unknown ok
expect "an older Docker without it is a warning too" "0 1" "$rc $(warnings)"
deploy ok fail
expect "and so are the old images" "0 1" "$rc $(warnings)"
contains "after which the build cache is still cleaned" "builder prune" "$(tail -n 1 "$STUB_STATE/calls")"

echo "== a clean-up that hangs"
started=$SECONDS
deploy hang ok
expect "the deploy succeeds with a warning" "0 1" "$rc $(warnings)"
expect "without waiting for it" yes "$([ $((SECONDS - started)) -lt 20 ] && echo yes || echo no)"

exit "$failed"
