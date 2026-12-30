#!/usr/bin/env bash
# Tests ops/compose/fleet (FR-6.15, ADR 0049) against a stub `docker`: the questions, the files and their modes, what a
# second or an interrupted run does, and each refusal that needs no container. It proves nothing about Compose, the images
# or the database: ops/test/compose-install.sh runs the real thing. Deploy CI runs both. Needs root (chown) and flock.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 2; }

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
failed=0
expect() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$2', got '$3'"; failed=1; fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "ok   $1"; else echo "FAIL $1: '$2' not in: $3"; failed=1; fi; }

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
export STUB="$root/stub" PATH="$root/bin:$PATH"
mkdir -p "$root/bin"
cat > "$root/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$STUB/calls"
case "$*" in
  *"--env-file"*) [ "$DOCKER_HOST${DOCKER_CONTEXT:-}" = unix:///var/run/docker.sock ] || exit 9 ;;&
  "compose version --short") cat "$STUB/version" ;;
  info*) cat "$STUB/security" ;;
  "container inspect fleet-cmdb") [ -e "$STUB/old-server" ] ;;
  "volume inspect "*) [ -e "$STUB/volume" ] ;;
  "image inspect -f {{.Config.User}} "*) cat "$STUB/user" ;;
  "image inspect "*) ! [ -e "$STUB/no-image" ] ;;
  *" run "*certificate-check) if [ -e "$STUB/check" ]; then bash "$STUB/check" "$PWD"; exit; fi; [ ! -e "$STUB/bad-certificate" ] || { echo "certificate: bad" >&2; exit 1; } ;;
  *" run "*key-check*) [ ! -e "$STUB/other-key" ] || [[ "$*" = *NEW_KEY=* ]] || { echo "encryption key: it is not the one" >&2; exit 1; }
    echo '{"level":"info"}'
    case "$*" in
      *NEW_KEY=ask) cat "$STUB/cost"
        # What a person does in another window while the question stands.
        if [ -e "$STUB/put-back" ]; then rm -f secrets/encryption_key; install -o 72310 -g 72310 -m 0400 "$STUB/put-back" secrets/encryption_key; fi ;;
      *NEW_KEY=1) [ ! -e "$STUB/key-error" ] || exit 1; rm -f "$STUB/other-key"; echo "encryption key: taken as the new one. Second factors removed: 3" ;;
      *) cat "$STUB/key" ;;
    esac ;;
  *" run "*database-check) cat > /dev/null; [ ! -e "$STUB/no-database" ] || exit 2; cat "$STUB/report" ;;
  *"operators:allow"*) [ ! -e "$STUB/listed" ] || { echo "Not allowed: Email has already been taken" >&2; exit 1; } ;;
  *"operators:list"*) cat "$STUB/listed" ;;
  *" exec "*psql*) cat >> "$STUB/sql"; [ ! -e "$STUB/no-guard" ] || [[ "$*" != *cmdb_production ]] ;;
  *" stop app jobs") ! [ -e "$STUB/no-stop" ] ;;
  *" up "*) echo "$FLEET_SMTP_PASSWORD_FILE" > "$STUB/smtp"; printf '%s %s %s\n' "$FLEET_BIND_ADDRESS" "$FLEET_DB_HOST:$FLEET_DB_PORT" "$FLEET_DB_SSLMODE" >> "$STUB/up"; touch "$STUB/volume"; echo "$FLEET_SECRETS_CHANGED" >> "$STUB/labels" ;;
esac
STUB
cat > "$root/bin/getent" <<'STUB'
#!/usr/bin/env bash
grep -m 1 -e "^[^:]*:x:$2:" "$STUB/passwd"
STUB
chmod +x "$root/bin/docker" "$root/bin/getent"
export DOCKER_HOST=tcp://192.0.2.1:2375 DOCKER_CONTEXT=elsewhere # fleet uses this machine's Docker all the same
app_uid=72310 postgres_uid=72311

# shellcheck disable=SC1003 # the last quotes add one single quote
password=' *Secr3t #tail "&\'"'"'% example'
digest="sha256:$(printf 'a%.0s' {1..64})"
google='google-client-value-1'
fresh() { # a new directory in "dir", and a Docker with nothing in it
  rm -rf "$STUB" "$root/dir"
  mkdir -p "$STUB" "$root/dir/release-keys"
  echo 2.40.3 > "$STUB/version"; echo name=seccomp > "$STUB/security"; echo "data: no" > "$STUB/report"
  : > "$STUB/calls"; : > "$STUB/sql"; : > "$STUB/up"; echo root:x:0: > "$STUB/passwd"; echo $app_uid:$app_uid > "$STUB/user"
  echo "encryption key: it belongs to this database" > "$STUB/key"
  dir="$root/dir"
  cp "$repo"/ops/compose/{compose.yaml,fleet,fleet.env.example,setup-database.sql,check-database.sql} "$repo/ops/postgres/audit-guard.sql" "$dir/"
  cp "$repo"/agent/release-keys/*.pub "$dir/release-keys/"
  printf '%s\n' "FLEET_SERVER_IMAGE=$digest" "FLEET_POSTGRES_IMAGE=postgres@$digest" > "$dir/images.env"
  printf -- '-----BEGIN CERTIFICATE-----\n' > "$root/given.pem"
  printf -- '-----BEGIN PRIVATE KEY-----\n' > "$root/given.key"
}
run() { out="$("$dir/fleet" "$@" 2>&1)" && rc=0 || rc=$?; } # standard input: the caller's
answers=(fleet.example.com agent.fleet.example.com 10.99.0.10 "" 1-a.apps.googleusercontent.com "" "$google" "$root/given.pem" "$root/given.key" admin@example.com)
init() { run init < <(printf '%s\n' "$@"); }
ready() { fresh; init "${answers[@]}"; [ "$rc" = 0 ] || { echo "FAIL init: $out"; exit 1; }; }
tree() { (cd "$dir" && find . -type f ! -name .lock -exec sha256sum {} + | sort -k 2; stat -c '%n %a %u %Y' "$dir"/secrets/* "$dir/fleet.env"); }
started() { grep -c -e ' up ' "$STUB/calls" || true; }
# refuses WHAT TEXT: the directory as it is now does not start, says TEXT, and nothing was started
refuses() { : > "$STUB/calls"; run up < /dev/null; expect "refused: $1" "1 0" "$rc $(started)"; contains "  and says why" "$2" "$out"; }
put() { sed -i "s|^$1=.*|$1=$2|" "$dir/fleet.env"; }

echo "== init"
ready
expect "every secret is there, for its container's user only" \
  "database_ca.pem 400 $app_uid database_password 400 $app_uid encryption_key 400 $app_uid google_client_secret 400 $app_uid postgres_superuser_password 400 $postgres_uid secret_key_base 400 $app_uid smtp_password 400 $app_uid tls_certificate.pem 400 $app_uid tls_key.pem 400 $app_uid" \
  "$(cd "$dir/secrets" && stat -c '%n %a %u' ./* | sed 's|^\./||' | xargs)"
expect "nobody else can look into the directory" "700 0" "$(stat -c '%a %u' "$dir/secrets")"
expect "the keys are 64 random bytes and 32, in hex" "128 64 64 64" \
  "$(cd "$dir/secrets" && wc -c < secret_key_base) $(cd "$dir/secrets" && wc -c < encryption_key) $(cd "$dir/secrets" && wc -c < database_password) $(cd "$dir/secrets" && wc -c < postgres_superuser_password)"
expect "no two are the same" 4 "$(cat "$dir"/secrets/{encryption_key,database_password,postgres_superuser_password,secret_key_base} | fold -w 64 | sort -u | wc -l | xargs -I{} expr {} - 1)"
expect "nothing was started" 0 "$(started)"
expect "the release key is filled in" "FLEET_RELEASE_KEY_CURRENT=$(sed -n 2p "$repo/agent/release-keys/current.pub")" "$(grep '^FLEET_RELEASE_KEY_CURRENT=' "$dir/fleet.env")"
contains "it says what to copy away" "Copy $dir/secrets to a safe place" "$out"
before="$(tree)"
sleep 1.1
run init < /dev/null
expect "a second run asks nothing and changes nothing" "0 $before" "$rc $(tree)"

echo "== init, interrupted after each answer, goes on where it was"
fresh
for n in "${!answers[@]}"; do
  init "${answers[@]:n:1}" # one answer, then the end of the input
  if [ "$n" -lt $((${#answers[@]} - 1)) ]; then expect "stopped after answer $((n + 1))" 1 "$rc"; fi
  [ -e "$dir/secrets/encryption_key" ] && [ -z "${kept:-}" ] && kept="$(cat "$dir"/secrets/{encryption_key,secret_key_base,database_password})"
done
expect "done, with the keys made first" "0 $kept" "$rc $(cat "$dir"/secrets/{encryption_key,secret_key_base,database_password})"

echo "== up"
ready
: > "$STUB/calls"
run up < /dev/null
expect "it starts" 0 "$rc"
expect "PostgreSQL first, then the app, then the jobs" "postgres app jobs" "$(grep ' up ' "$STUB/calls" | awk '{print $NF}' | xargs)"
expect "on the address asked for, with the included database" "10.99.0.10 postgres:5432 prefer" "$(sort -u "$STUB/up")"
expect "the first administrator is let in" 1 "$(grep -c 'operators:allow EMAIL=admin@example.com' "$STUB/calls")"
run up < /dev/null
expect "once: a second start does not let them in again" "0 1" "$rc $(grep -c operators:allow "$STUB/calls")"
: > "$root/leaks"
for file in "$dir"/secrets/*; do
  [ -s "$file" ] || continue
  if grep -q -F -f <(grep -v -e '-----' "$file" || cat "$file") "$STUB/calls" <(printf '%s' "$out"); then echo "$file" >> "$root/leaks"; fi
done
expect "no secret in a docker command line or in the output" "" "$(cat "$root/leaks")"
expect "the database's password goes to psql on standard input" 2 "$(grep -c -F "$(cat "$dir/secrets/database_password")" "$STUB/sql")"
touch "$STUB/no-guard"
run up < /dev/null
expect "a guard that cannot be installed is a failure" 1 "$rc"
contains "  and says that the server runs" "the server runs, but the audit log's guard could not be installed" "$out"

label() { sed -n '$p' "$STUB/labels"; }
ready; run up < /dev/null; first="$(label)"; run up < /dev/null
expect "the label that restarts the containers stays while secrets/ does" "$first" "$(label)"
touch -d 2001-01-01 "$root/given.pem"; install -p -o $app_uid -g $app_uid -m 0400 "$root/given.pem" "$dir/secrets/tls_certificate.pem"
run up < /dev/null
expect "and changes with a certificate that is older than the rest" different "$([ "$(label)" = "$first" ] || echo different)"

echo "== the mail server's password, which is optional"
ready; run up < /dev/null
expect "without one the server is given none" "0 " "$rc $(cat "$STUB/smtp")"
rm "$dir/secrets/smtp_password"; run up < /dev/null
expect "a server from before it: the file is made, empty" "0 0 400 $app_uid" "$rc $(stat -c '%s %a %u' "$dir/secrets/smtp_password")"
before="$(label)"; echo FLEET_SMTP_USERNAME=fleet >> "$dir/fleet.env"; refuses "a user name without a password" "secrets/smtp_password is empty"
printf '%s' "$password" | sed 's/example/x/' > "$dir/secrets/smtp_password"; run up < /dev/null
expect "with both it is read from the file, whatever its signs" "0 /run/secrets/smtp_password" "$rc $(cat "$STUB/smtp")"
expect "  and the containers are restarted" different "$([ "$(label)" = "$before" ] || echo different)"
expect "  and it is on no command line and not in the output" 0 "$(grep -c -F 'Secr3t' "$STUB/calls" <(printf '%s' "$out") | awk -F: '{ n += $NF } END { print n }')"
sed -i /FLEET_SMTP_USERNAME/d "$dir/fleet.env"; refuses "a password without a user name" "there is no FLEET_SMTP_USERNAME"
echo > "$dir/secrets/smtp_password"; refuses "a password that is an empty line" "secrets/smtp_password is empty"
ready; chmod 0444 "$dir/secrets/smtp_password"; refuses "a mail password that others can read" "not readable by its container alone"

echo "== admin"
ready; run up < /dev/null
run admin second@example.com
contains "another person" "second@example.com may sign in" "$out"
echo "second@example.com  never signed in" > "$STUB/listed"
run admin Second@example.com
contains "again" "Second@example.com could sign in already" "$out"
run admin cond@example.com
expect "the end of another person's address is not that person" 1 "$rc"
run admin third@example.com
expect "a person the server refuses is a failure" 1 "$rc"
run admin
expect "no address is a failure" 1 "$rc"

echo "== refusals (ADR 0049, section 12), with nothing started"
for address in 0.0.0.0 :: 192.0.2.10 8.8.8.8 172.32.0.1 172.15.0.1 100.128.0.1 100.63.0.1 192.169.0.1 169.254.1.1 010.0.0.1 10.0.0.256 fe80::1 2001:db8::1 ::ffff:10.0.0.1 ::1 fd00:1234::1 fd00::1::2 localhost; do
  ready; put FLEET_BIND_ADDRESS "$address"; : > "$STUB/calls"; run up < /dev/null
  expect "listening on $address" "1 0" "$rc $(started)"
done
for address in 10.0.0.1 127.0.0.1 172.16.0.1 172.31.255.254 192.168.1.1 100.64.0.1 100.127.0.1; do
  ready; put FLEET_BIND_ADDRESS "$address"; run up < /dev/null
  expect "listening on $address is allowed" 0 "$rc"
done
ready; put FLEET_BIND_ADDRESS fd00:1234::1; refuses "IPv6" "Only IPv4 works for now"
ready; put FLEET_AGENT_HOST fleet.example.com; refuses "one name for both" "must differ"
ready; put FLEET_AGENT_HOST ""; refuses "no agent hostname" "run ./fleet init"
ready; echo FLEET_DASHBOARD_URL=http://fleet.example.com >> "$dir/fleet.env"; refuses "plain HTTP" "must start with https://"
for line in SECRET_KEY_BASE=x DATABASE_PASSWORD=x GOOGLE_CLIENT_SECRET=x FLEET_ENCRYPTION_KEY=x FLEET_TLS_KEY_BASE64=x FLEET_ADVISORY_FEED_TOKEN=x FLEET_SMTP_PASSWORD=x FLEET_SMTP_PASSWORD_FILE=x DATABASE_URL=x DIRECT_DATABASE_URL=x; do
  ready; echo "$line" >> "$dir/fleet.env"; refuses "$line in fleet.env" "Secrets are the files in secrets/"
done
ready; echo PGSSLMODE=disable >> "$dir/fleet.env"; refuses "the database's TLS turned off" "cannot be set"
ready; echo SECRET_KEY_BASE_DUMMY=1 >> "$dir/fleet.env"; refuses "the server's own checks turned off" "does not belong"
# shellcheck disable=SC2016 # as written
for line in 'A=a b' 'A="a"' 'A=$HOME' 'a=b' 'export A=b' 'FLEET_DATABASE=external'; do
  ready; echo "$line" >> "$dir/fleet.env"; refuses "the line $line" "fleet.env:"
done
for image in fleet:latest "fleet@sha256:abc" ghcr.io/hostilecity/fleet-security-server:1.0.0; do
  ready; sed -i "s|^FLEET_SERVER_IMAGE=.*|FLEET_SERVER_IMAGE=$image|" "$dir/images.env"; refuses "the image $image" "by its digest"
done
ready; touch "$STUB/no-image"; refuses "an image that is not here" "is not on this one"
ready; touch "$STUB/old-server"; refuses "a machine that GitHub Actions deploys to" "Use another machine"
for uid in $app_uid $postgres_uid; do
  ready; echo "someone:x:$uid:" >> "$STUB/passwd"; refuses "a machine where an account has the containers' number $uid" "the account someone, which could read the server's secrets"
done
ready; echo 1000:1000 > "$STUB/user"; refuses "an image that runs as an ordinary account's number" "runs as user 1000:1000, not as $app_uid"
ready; echo name=rootless > "$STUB/security"; refuses "rootless Docker" "not supported"
ready; echo 2.20.0 > "$STUB/version"; refuses "an old Compose" "too old"
ready; touch "$STUB/bad-certificate"; refuses "a certificate that fails its check" "nothing was started"
for name in secret_key_base encryption_key database_password postgres_superuser_password google_client_secret tls_certificate.pem tls_key.pem; do
  ready; rm "$dir/secrets/$name"; refuses "without $name" "missing: secrets/$name"
  ready; chmod 0444 "$dir/secrets/$name"; refuses "$name that others can read" "not readable by its container alone"
done
ready; chmod 0755 "$dir/secrets"; refuses "a secrets directory that others can look into" "others can look into"
ready; chown 1001 "$dir/secrets/encryption_key"; refuses "a secret of another user" "not readable by its container alone"
ready; printf EXAMPLE-encryption-key-that-is-long-enough > "$dir/secrets/encryption_key"; refuses "an example secret" "holds an example"
ready; printf change-me-change-me > "$dir/secrets/google_client_secret"; refuses "a secret never filled in" "holds an example"
ready; printf short > "$dir/secrets/secret_key_base"; refuses "a short key" "shorter than 32"
ready; : > "$dir/secrets/google_client_secret"; refuses "an empty secret" "is empty"
ready; echo > "$dir/secrets/google_client_secret"; refuses "a secret that is an empty line" "is empty"
ready; touch "$STUB/other-key"; run up < /dev/null
expect "another encryption key than the data's: the server is not started" "1 0" "$rc $(grep -c ' up .*app$' "$STUB/calls" || true)"
contains "  and says what to do" "put the right copy of secrets/ back" "$out"

echo "== an encryption key that is lost for good"
# in_terminal ANSWER: up --new-encryption-key, in a terminal, where a person types ANSWER
in_terminal() { : > "$STUB/calls"; out="$(script -qec "'$dir/fleet' up --new-encryption-key" /dev/null <<< "$1")" && rc=0 || rc=$?; }
removed() { grep -c 'key-check NEW_KEY=1' "$STUB/calls" || true; }
key_there() { [ -e "$dir/secrets/encryption_key" ] && echo yes || echo no; }
lost="lost with the key: the second factor of 3 operators. Will be removed
lost with the key: the address, and a webhook's signing secret, of 2 alert destinations. No alert reaches them
encryption key: not the right one. Secrets it reads: 0, secrets it cannot read: 7"
ready; echo "encryption key: it belongs to this database" > "$STUB/cost"; in_terminal remove
expect "the key is the right one: nothing is removed, whatever is typed" "1 0 0" "$rc $(removed) $(grep -c ' stop ' "$STUB/calls" || true)"
contains "  and says so" "is the right key, so nothing was removed" "$out"
ready; echo "encryption key: it belongs to this database. Alert destinations it cannot read: 2. Delete each" > "$STUB/cost"; in_terminal remove
expect "nor when alert destinations of a key given up before are left" "1 0" "$rc $(removed)"
ready; touch "$STUB/other-key"; echo "$lost" > "$STUB/cost"; : > "$STUB/calls"; run up --new-encryption-key <<< remove
expect "without a terminal nothing is asked and nothing removed" "1 0" "$rc $(removed)"
contains "  and says why" "run it in a terminal" "$out"
rm "$dir/secrets/encryption_key"
for typed in "" yes Remove; do
  in_terminal "$typed"
  expect "the answer '$typed' removes nothing, and the key made for it is taken back" "1 0 no" "$rc $(removed) $(key_there)"
done
contains "  it says what would go, and for how many" "  - the second factor of 3 operators. Will be removed" "$out"
contains "  alert destinations too" "  - the address, and a webhook's signing secret, of 2 alert destinations." "$out"
in_terminal remove
expect "the answer 'remove': a new key is made and taken" "0 1 64" "$rc $(removed) $(wc -c < "$dir/secrets/encryption_key")"
expect "  after the server with the old key was stopped" "stop NEW_KEY=1 up" "$(sed -n -e 's/.* stop app jobs$/stop/p' -e 's/.*key-check NEW_KEY=1$/NEW_KEY=1/p' -e 's/.* up .* app$/up/p' "$STUB/calls" | xargs)"
rm "$dir/secrets/encryption_key"; touch "$STUB/key-error"; in_terminal remove
expect "if taking it fails half-way the key stays, since the database may know it" "1 yes" "$rc $(key_there)"
contains "  it says that the server is stopped, and how to go on" "the server is stopped, and stays stopped when the machine restarts. To start it: ./fleet up --new-encryption-key goes on" "$out"
expect "  and not that nothing was changed" 0 "$(grep -c "not started or changed" <<< "$out" || true)"
rm "$STUB/key-error"; touch "$STUB/no-stop"; in_terminal remove
expect "if stopping the server fails nothing is removed" "1 0" "$rc $(removed)"
contains "  it says how to start it" "To start it: " "$out"
rm "$STUB/no-stop"
echo "encryption key: not the right one. Secrets it reads: 1, secrets it cannot read: 2" > "$STUB/cost"; in_terminal no
contains "secrets of two keys: it says how many it reads and how many it does not" "this one reads 1 of them and cannot read 2." "$out"
echo "$lost" > "$STUB/cost"
printf 'the-old-key-from-its-only-copy-0123456789' > "$STUB/put-back"
for typed in no remove; do
  rm -f "$dir/secrets/encryption_key"; in_terminal "$typed"
  expect "a key put back during the question is kept, and nothing is removed, with the answer '$typed'" "1 0 the-old-key-from-its-only-copy-0123456789" "$rc $(removed) $(cat "$dir/secrets/encryption_key" || true)"
  contains "  and says so" "secrets/encryption_key was changed meanwhile" "$out"
done
rm "$STUB/put-back"

echo "== more refusals"
ready; run up < /dev/null; rm "$dir/secrets/encryption_key"; refuses "a lost key over existing data" "Put your copy of secrets/ back"
init
expect "and init makes no new one" "1 no" "$rc $([ -e "$dir/secrets/encryption_key" ] && echo yes || echo no)"
contains "  and says why" "there is a database from before" "$out"
fresh; touch "$STUB/volume"; init "${answers[@]}"
expect "init makes no keys over a database from before" "1 no" "$rc $([ -e "$dir/secrets/encryption_key" ] && echo yes || echo no)"
ready; echo "problem: the role cmdb is a superuser" > "$STUB/report"; run up < /dev/null
expect "a superuser's role: the server is not started" "1 0" "$rc $(grep -c ' up .*app$' "$STUB/calls" || true)"
echo "== a certificate that cannot be used, in init"
printf -- '-----BEGIN PRIVATE KEY-----\nanother\n' > "$root/other.key"
fresh; init "${answers[@]:0:8}" # stopped after the certificate, before its key
touch "$STUB/bad-certificate"; init "$root/given.key" admin@example.com
expect "the check fails: init stops" 1 "$rc"
contains "  and says how to go on" "Run ./fleet init again: it asks for another" "$out"
init # nothing to say: the person leaves again
expect "leaving loses nothing" "1 yes" "$rc $([ -e "$dir/secrets/tls_key.pem" ] && [ -e "$dir/secrets/tls_certificate.pem" ] && echo yes)"
rm "$STUB/bad-certificate"
cp "$dir/secrets/encryption_key" "$root/key-before"
cat > "$STUB/check" <<'CHECK'
#!/usr/bin/env bash
grep -q another "$1/secrets/tls_key.pem" # only the other key belongs to the certificate
CHECK
init "$root/given.pem" "$root/given.key" "$root/given.pem" "$root/other.key" admin@example.com
expect "the next run asks for both again, until they pass, and goes on" 1 "$rc"
init "$root/given.pem" "$root/other.key" admin@example.com
expect "and replaces nothing else" "0 same another" "$rc $(cmp -s "$dir/secrets/encryption_key" "$root/key-before" && echo same) $(tail -n 1 "$dir/secrets/tls_key.pem")"
ready; exec 8>> "$dir/.lock"; flock 8; refuses "a second fleet at the same time" "another ./fleet is running"; exec 8>&-

echo "== an external database"
printf -- '-----BEGIN CERTIFICATE-----\nca\n' > "$root/ca.pem"
external=("${answers[@]:0:5}" external db-01.example.lan 5433 "$google" "$root/ca.pem" "$password" "${answers[@]:7}")
fresh; init "${external[@]}"
expect "init" 0 "$rc"
expect "the password is kept as typed, whatever its signs" "$password" "$(cat "$dir/secrets/database_password")"
init "${external[@]:0:5}" external; fresh; init "${external[@]:0:5}" external "$password"
expect "an answer in the wrong place is not shown, in case it is a password" "1 0" "$rc $(grep -c -F Secr3t <<< "$out" || true)"
fresh; init "${external[@]:0:9}" "$password" "$password"
expect "nor in the place of a file" "1 0" "$rc $(grep -c -F Secr3t <<< "$out" || true)"
fresh; init "${external[@]}"
run up < /dev/null
expect "it starts without PostgreSQL, with verified TLS" "0 10.99.0.10 db-01.example.lan:5433 verify-full" "$rc $(sort -u "$STUB/up")"
expect "no superuser's password is made, and no superuser is used" "no 0" "$([ -e "$dir/secrets/postgres_superuser_password" ] && echo yes || echo no) $(grep -c psql "$STUB/calls" || true)"
contains "it says that the guard is still to do" "a step for your database's administrator" "$out"
fresh; echo "data: yes" > "$STUB/report"; init "${external[@]}"
expect "init makes no keys over its data" "1 no" "$rc $([ -e "$dir/secrets/encryption_key" ] && echo yes || echo no)"
fresh; init "${external[@]}"; touch "$STUB/no-database"; run up < /dev/null
expect "a database that does not accept the server: nothing is started" "1 0" "$rc $(started)"

exit "$failed"
