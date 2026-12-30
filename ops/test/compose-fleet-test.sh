#!/usr/bin/env bash
# Tests ops/compose/fleet (FR-6.15, ADR 0049) against a stub `docker`: the questions, the files and their modes, what a
# second or an interrupted run does, and each refusal that needs no container. It proves nothing about Compose, the images
# or the database: ops/test/compose-install.sh and compose-authority.sh run the real thing. Deploy CI runs all three. The internal
# authority's program, server/bin/tls-authority, is the real one here too, run by this machine's ruby. Needs root (chown), flock,
# ruby and openssl, and faketime for a clock that was ahead.
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 2; }

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
failed=0
expect() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$2', got '$3'"; failed=1; fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "ok   $1"; else echo "FAIL $1: '$2' not in: $3"; failed=1; fi; }

root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
export STUB="$root/stub" REPO="$repo" PATH="$root/bin:$PATH"
mkdir -p "$root/bin"
cat > "$root/bin/docker" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$STUB/calls"
case "$*" in
  *"--env-file"*) [ "$DOCKER_HOST${DOCKER_CONTEXT:-}" = unix:///var/run/docker.sock ] || exit 9 ;;&
  "compose version --short") cat "$STUB/version" ;;
  info*) cat "$STUB/security" ;;
  *" authority ./bin/tls-authority "*) # the real program, with the container's /out
    [ ! -e "$STUB/no-signing" ] || [[ "$*" != *" issue "* ]] || { echo "authority: broken" >&2; exit 1; }
    args=("${@##*/out}"); while [ "${args[0]}" != ./bin/tls-authority ]; do args=("${args[@]:1}"); done
    set -a; . ./fleet.env; set +a
    exec ruby "$REPO/server/bin/tls-authority" "${args[1]}" ${args[2]+"$PWD/authority/.new"} ;;
  *" ps -q app") if [ -s "$STUB/labels" ]; then echo app; fi ;;
  "container inspect -f "*) tail -n 1 "$STUB/labels" ;;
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
answers=(fleet.example.com agent.fleet.example.com 10.99.0.10 "" 1-a.apps.googleusercontent.com "" "$google" $'given\n'"$root/given.pem" "$root/given.key" admin@example.com)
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

echo "== an internal authority (ADR 0049, section 4)"
internal=("${answers[@]:0:7}" internal admin@example.com)
cat > "$root/real-check" <<'CHECK'
#!/usr/bin/env bash
# server/bin/tls-check itself, on the files in secrets/
set -a; . ./fleet.env; set +a
FLEET_TLS_CERT_BASE64="$(base64 -w0 secrets/tls_certificate.pem)" FLEET_TLS_KEY_BASE64="$(base64 -w0 secrets/tls_key.pem)" exec ruby "$REPO/server/bin/tls-check"
CHECK
inside() { fresh; cp "$root/real-check" "$STUB/check"; init "${internal[@]}"; [ "$rc" = 0 ] || { echo "FAIL init with an authority: $out"; exit 1; }; }
certificate="secrets/tls_certificate.pem"
signed_by() { openssl verify -purpose sslserver -CAfile "$dir/$1" "$dir/$certificate" > /dev/null 2>&1 && echo yes || echo no; }
# What the container would do with the files as they are now: the entrypoint, then bin/tls-check. Docker may start it at any time.
# shellcheck disable=SC1091 # made by the test
startable() { (set -a; . "$dir/fleet.env"; set +a; cd "$repo/server" && FLEET_TLS_CERT_FILE="$dir/$certificate" FLEET_TLS_KEY_FILE="$dir/secrets/tls_key.pem" bin/docker-entrypoint bin/tls-check > /dev/null 2>&1) && echo starts || echo down; }
pair() { [ "$(openssl x509 -in "$dir/$certificate" -noout -pubkey)" = "$(openssl pkey -in "$dir/secrets/tls_key.pem" -pubout 2> /dev/null)" ] && echo pair || echo torn; }
serial() { openssl x509 -in "$dir/$certificate" -noout -serial; }
authorities() { grep -c BEGIN "$dir/ca.pem" || true; }
restarts() { grep -c ' up .*app$' "$STUB/calls" || true; }
# lasts DAYS [AUTHORITY]: the certificate in use is one of the authority that ends in DAYS
lasts() {
  local ca="$dir/authority/${2:-current}"
  openssl req -new -key "$dir/secrets/tls_key.pem" -subj /CN=x -out "$root/csr" 2> /dev/null
  printf 'subjectAltName=DNS:fleet.example.com,DNS:agent.fleet.example.com\nextendedKeyUsage=serverAuth\n' > "$root/ext"
  openssl x509 -req -in "$root/csr" -CA "$ca/ca.pem" -CAkey "$ca/ca.key" -days "$1" -extfile "$root/ext" -out "$root/aged.pem" 2> /dev/null
  install -o $app_uid -g $app_uid -m 0400 "$root/aged.pem" "$dir/$certificate"
}
in_a_terminal() { local line="'$dir/fleet'"; line+="$(printf " '%s'" "${@:2}")"; out="$(script -qec "$line" /dev/null <<< "$1")" && rc=0 || rc=$?; }

inside
expect "init makes one when asked, and a certificate that it signed" "yes pair 1" "$(signed_by ca.pem) $(pair) $(authorities)"
expect "its key is for root alone, and the directory too" "400 0 700 0" "$(stat -c '%a %u' "$dir/authority/current/ca.key" "$dir/authority" | xargs)"
expect "ca.pem can be read and copied by anyone" 644 "$(stat -c %a "$dir/ca.pem")"
contains "init shows its fingerprint" "$(openssl x509 -in "$dir/ca.pem" -noout -fingerprint -sha256 | cut -d= -f2)" "$out"
contains "  and what to compare on each machine" "$(sha256sum "$dir/ca.pem" | cut -d' ' -f1)" "$out"
contains "  and says to move the key away" "Move it off this machine" "$out"
expect "no key in a docker command line or in the output" 0 "$(grep -c -F -f <(grep -hv -e '-----' "$dir/authority/current/ca.key" "$dir/secrets/tls_key.pem") "$STUB/calls" <(printf '%s' "$out") | awk -F: '{ n += $NF } END { print n }')"
whole() { tree; cat "$dir/ca.pem" "$dir/authority/current/ca.key"; }
before="$(whole)"
run init < /dev/null
expect "a second init changes nothing" "0 " "$rc $(diff <(echo "$before") <(whole))"
run cert init < /dev/null
expect "nor does cert init" "0 " "$rc $(diff <(echo "$before") <(whole))"
before="$(cat "$dir/ca.pem" "$dir/authority/current/ca.key" "$dir"/secrets/*)"; run up < /dev/null
expect "it starts with it" "0 same" "$rc $([ "$before" = "$(cat "$dir/ca.pem" "$dir/authority/current/ca.key" "$dir"/secrets/*)" ] && echo same)"
contains "  and says from when it is renewed" "From $(date -u -d "$(openssl x509 -in "$dir/$certificate" -noout -enddate | cut -d= -f2) - 60 days" +%F) on" "$out"
put FLEET_AGENT_HOST other.fleet.example.com
refuses "other hostnames than the authority's" "New hostnames need a new authority: ./fleet cert replace"
run cert init < /dev/null
expect "and cert init does not overwrite it" "1 1" "$rc $(authorities)"
fresh; init "${internal[@]:0:7}" neither
expect "another answer than given or internal is refused" 1 "$rc"
fresh; echo mine > "$dir/ca.pem"; init "${internal[@]}"
expect "a ca.pem of somebody else is kept" "1 mine" "$rc $(cat "$dir/ca.pem")"

echo "== renewing"
inside; run up < /dev/null; lasts 62; first="$(serial)"; run up < /dev/null
expect "62 days before its end nothing is renewed" "0 $first" "$rc $(serial)"
lasts 59; first="$(serial)"; : > "$STUB/calls"; run up < /dev/null
expect "59 days before, up renews it, with a new key, and restarts the server" "0 yes pair renewed 1" "$rc $(signed_by ca.pem) $(pair) $([ "$(serial)" = "$first" ] || echo renewed) $(restarts)"
expect "  for 397 days" "$(date -u -d '+397 days -1 hour' +%F)" "$(date -u -d "$(openssl x509 -in "$dir/$certificate" -noout -enddate | cut -d= -f2)" +%F)"
first="$(serial)"; : > "$STUB/calls"; run cert renew < /dev/null
expect "cert renew has nothing to do then, and is silent, for cron" "0 $first 0 " "$rc $(serial) $(restarts) $out"
run cert renew --now < /dev/null
expect "  unless told to" "0 renewed 1" "$rc $([ "$(serial)" = "$first" ] || echo renewed) $(restarts)"
lasts 59; mkdir "$root/usb" 2> /dev/null || true; mv "$dir/authority/current/ca.key" "$root/usb/key"; first="$(serial)"; : > "$STUB/calls"; run up < /dev/null
expect "without the authority's key a valid certificate stays, and the server starts" "0 $first 1" "$rc $(serial) $(restarts)"
contains "  and up says so, with the days left" "in 58 days, and could not be renewed: the authority's key is not at authority/current/ca.key" "$out"
run cert renew < /dev/null
expect "  cert renew fails, for the timer that runs it" "1 $first" "$rc $(serial)"
(cd "$root" && "$dir/fleet" cert renew --authority-key usb/key < /dev/null > "$root/out" 2>&1) && rc=0 || rc=$?
expect "  and renews with the key from elsewhere, which stays there" "0 renewed no yes" "$rc $([ "$(serial)" = "$first" ] || echo renewed) $([ -e "$dir/authority/current/ca.key" ] && echo yes || echo no) $([ -e "$root/usb/key" ] && echo yes)"
run up < /dev/null
contains "up says that the key is elsewhere, long before it is needed" "with the authority's key, which is not on this machine" "$out"
install -m 0400 "$root/usb/key" "$dir/authority/current/ca.key"; lasts -1; rm "$dir/authority/current/ca.key"; first="$(serial)"
refuses "an expired certificate that cannot be renewed" "could not be renewed: the authority's key is not at"
install -m 0400 "$root/usb/key" "$dir/authority/current/ca.key"; run up < /dev/null
expect "with the key back, up renews even that" "0 yes" "$rc $(signed_by ca.pem)"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$root/usb/other" 2> /dev/null
lasts 59; first="$(serial)"; install -m 0400 "$root/usb/other" "$dir/authority/current/ca.key"; run up < /dev/null
expect "another key than the authority's signs nothing, and stops nothing" "0 $first" "$rc $(serial)"
contains "  and up says so" "does not belong to the authority's certificate" "$out"
install -m 0400 "$root/usb/key" "$dir/authority/current/ca.key"; touch "$STUB/no-signing"; run up < /dev/null
expect "nor does a renewal that fails for another reason" "0 $first" "$rc $(serial)"
rm "$STUB/no-signing"; chmod 0444 "$dir/authority/current/ca.key"; refuses "an authority's key that others can read" "must be a file that only root can read"
chmod 0400 "$dir/authority/current/ca.key"; chmod 0755 "$dir/authority"; refuses "an authority/ that others can look into" "others can look into authority/"
inside; run up < /dev/null; lasts 59; first="$(serial)"; exec 8>> "$dir/.lock"; flock 8; run cert renew < /dev/null
expect "not while another fleet runs" "1 $first" "$rc $(serial)"
exec 8>&-

inside; run up < /dev/null; first="$(serial)"
cat > "$root/bin/mktemp" <<STUB
#!/usr/bin/env bash
if [ -e "\$STUB/full" ] && [[ "\$*" = secrets/* ]]; then
  echo x >> "\$STUB/files"
  [ "\$(wc -l < "\$STUB/files")" -lt "\$(cat "\$STUB/full")" ] || { file="\$($(command -v mktemp) "\$@")"; rm "\$file"; ln -s /dev/full "\$file"; echo "\$file"; exit; }
fi
exec $(command -v mktemp) "\$@"
STUB
chmod +x "$root/bin/mktemp"
for n in 1 2 3; do
  echo "$n" > "$STUB/full"; : > "$STUB/files"; run cert renew --now < /dev/null
  expect "a disk that is full at file $n of the new pair: the old one stays, whole" "1 $first pair starts" "$rc $(serial) $(pair) $(startable)"
done
rm "$STUB/full"; run up < /dev/null
expect "  and with space again, up takes the new one" "0 renewed pair" "$rc $([ "$(serial)" = "$first" ] || echo renewed) $(pair)"
rm "$root/bin/mktemp"

echo "== a clock that is wrong"
cat > "$root/bin/timedatectl" <<'STUB'
#!/usr/bin/env bash
case "$*" in *NTPSynchronized*) cat "$STUB/synchronised" ;; *) echo yes ;; esac
STUB
chmod +x "$root/bin/timedatectl"
fresh; echo no > "$STUB/synchronised"; init "${internal[@]}"
expect "not synchronised yet: no authority is made" "1 no" "$rc $([ -e "$dir/authority/current" ] && echo yes || echo no)"
echo yes > "$STUB/synchronised"; cp "$root/real-check" "$STUB/check"; init internal admin@example.com
expect "  and init goes on once it is" 0 "$rc"
lasts 59; first="$(serial)"; echo no > "$STUB/synchronised"; run up < /dev/null
expect "  nor is a valid certificate renewed, and the server starts" "0 $first" "$rc $(serial)"
contains "  and up says why" "clock is not synchronised yet" "$out"
rm "$root/bin/timedatectl"

if faketime="$(command -v faketime)"; then
  # An authority and its certificate, both made while the clock was three days ahead.
  # shellcheck disable=SC1091 # made by the test
  ahead() { rm -rf "$root/ahead"; mkdir "$root/ahead"; (set -a; . "$dir/fleet.env"; set +a; "$faketime" '+3 days' ruby "$repo/server/bin/tls-authority" make "$root/ahead" && cat "$root/ahead/ca.pem" "$root/ahead/ca.key" | "$faketime" '+3 days' ruby "$repo/server/bin/tls-authority" issue "$root/ahead"); }
  inside; ahead; cp "$root"/ahead/ca.* "$dir/authority/current/"; for part in certificate key; do cat "$root/ahead/tls_$part.pem" > "$dir/secrets/tls_$part.pem"; done
  refuses "an authority made while the clock was ahead" "Then make another, bring its ca.pem to every machine, and go over to it: ./fleet cert replace, then ./fleet cert switch"
  run cert renew --now < /dev/null; contains "  cert renew says the same" "./fleet cert replace, then ./fleet cert switch" "$out"
  run cert replace < /dev/null; expect "  the advice works: cert replace" 0 "$rc"
  in_a_terminal switch cert switch; run up < /dev/null; expect "  cert switch, and it starts" "0 yes" "$rc $(signed_by ca.pem)"
  inside; run cert replace < /dev/null; ahead; cp "$root"/ahead/ca.* "$dir/authority/next/"; in_a_terminal switch cert switch
  contains "a next one made so is not gone over to" "rm -r authority/next, then ./fleet cert replace" "$out"
else
  echo "no faketime here: authorities made while the clock was ahead are left out"; [ -z "${CI:-}" ] || failed=1
fi

echo "== the advice that is printed works"
advised() { (cd "$dir" && bash -euc "$1" > /dev/null 2>&1); } # COMMANDS, as root in the directory
inside; run up < /dev/null; run cert replace < /dev/null; before="$(cat "$dir/ca.pem")"; mv "$dir/authority/next/ca.key" "$root/usb/next"
in_a_terminal switch cert switch
contains "the next authority's key is elsewhere: it says how to give it" "./fleet cert switch --authority-key FILE" "$out"
contains "  and what to do when it is lost" "rm -r authority/next, then ./fleet cert replace. Its ca.pem then has to go to every machine again" "$out"
cp -a "$dir" "$root/no-next-key"
in_a_terminal switch cert switch --authority-key "$root/usb/next"
expect "  with it, the switch is made" "0 yes" "$rc $(signed_by ca.pem)"
rm -rf "$dir"; mv "$root/no-next-key" "$dir"; advised "rm -r authority/next"; run cert replace < /dev/null; advised_rc="$rc"; in_a_terminal switch cert switch
expect "  without it, another one is made and gone over to" "0 0 yes changed" "$advised_rc $rc $(signed_by ca.pem) $([ "$before" = "$(cat "$dir/ca.pem")" ] || echo changed)"
ready; run up < /dev/null; run cert init < /dev/null; rm "$dir/authority/next/ca.key"; in_a_terminal switch cert switch
contains "the same beside a given certificate names cert init" "rm -r authority/next ca.pem, then ./fleet cert init" "$out"
advised "rm -r authority/next ca.pem"; run cert init < /dev/null; advised_rc="$rc"; cp "$root/real-check" "$STUB/check"; in_a_terminal switch cert switch
expect "  which works" "0 0 yes" "$advised_rc $rc $(signed_by ca.pem)"

lost() { inside; run up < /dev/null; if [ "$#" -gt 0 ]; then lasts "$1"; fi; cp -a "$dir/authority" "$root/kept-authority"; rm -rf "$dir/authority"; }
rm -rf "$root/kept-authority"; lost 3; run up < /dev/null
expect "a server without its authority/ starts with 3 days left" 0 "$rc"
contains "  and says that the certificate cannot be renewed" "THIS CERTIFICATE CANNOT BE RENEWED, AND ENDS IN 2 DAYS" "$out"
for action in show reload renew; do run cert "$action" < /dev/null; contains "  so does cert $action" "THIS CERTIFICATE CANNOT BE RENEWED" "$out"; done
command="$(grep -o 'install -d -m 0700 .* authority/current/ca.pem' <<< "$out" | head -n 1)"; advised "$command"
cp "$root/kept-authority/current/ca.key" "$root/usb/key"; run cert renew --authority-key "$root/usb/key" < /dev/null
expect "  the command it gives and the key are enough to renew" "0 yes 396" "$rc $(signed_by ca.pem) $((($(date -d "$(openssl x509 -in "$dir/$certificate" -noout -enddate | cut -d= -f2)" +%s) - $(date +%s)) / 86400))"
rm -rf "$root/kept-authority"; lost; rm "$dir/ca.pem"; run up < /dev/null
contains "it says so long before the end too" "THIS CERTIFICATE CANNOT BE RENEWED. " "$out"
cp -a "$root/kept-authority" "$dir/authority"; run up < /dev/null
expect "  and no more once authority/ is back" "0 0" "$rc $(grep -c 'CANNOT BE' <<< "$out" || true)"
rm -rf "$dir/authority" "$dir/ca.pem"; run cert init < /dev/null; advised_rc="$rc"
contains "all of it lost: cert init makes another, which joins what the agents have" "add ca.pem to that file, and do not replace it" "$out"
run up < /dev/null; contains "  up then names cert switch" "go over to the next one: ./fleet cert switch" "$out"
in_a_terminal switch cert switch; expect "  which works" "0 0 yes" "$advised_rc $rc $(signed_by ca.pem)"
rm -rf "$root/kept-authority"
inside; run up < /dev/null; chmod 0666 "$root/usb/key"; cp "$dir/authority/current/ca.key" "$root/usb/key"; run cert renew --now --authority-key "$root/usb/key" < /dev/null
expect "a key elsewhere that everyone can read works" 0 "$rc"
contains "  with a warning" "others on this machine can read $root/usb/key" "$out"
in_the_guide() { awk -v text="$1" '/^ *```/ { if (inside && index(block, text)) { printf "%s", block; exit } inside = !inside; block = ""; next } inside { sub(/^ +/, ""); block = block $0 "\n" }' "$repo/docs/operations/self-host.md" | sed -e 's/^sudo //' -e "s|/media/usb|$root/usb|g" -e "s|/opt/fleet-security|$dir|g"; }
inside; run up < /dev/null; first="$(serial)"; advised "$(in_the_guide 'tar -cf')"; expect "the guide's copy is for root alone" "600 0" "$(stat -c '%a %u' "$root/usb/fleet-security.tar")"
rm -rf "$dir/fleet.env" "$dir/secrets" "$dir/authority" "$dir/ca.pem"; rm -rf "$STUB/volume"; advised "$(in_the_guide 'tar --numeric-owner -xpf')"; run up < /dev/null
expect "  and is enough on an empty server: the same certificate" "0 $first yes" "$rc $(serial) $(signed_by ca.pem)"
lasts 59; run up < /dev/null; expect "  which is renewed as before" "0 yes other" "$rc $(signed_by ca.pem) $([ "$(serial)" = "$first" ] || echo other)"

# An authority that ends in 20 days, and its certificate with it.
inside; run up < /dev/null
openssl req -x509 -new -key "$dir/authority/current/ca.key" -subj "$(openssl x509 -in "$dir/ca.pem" -noout -subject -nameopt compat | sed 's/^subject= *//')" -days 20 \
  -addext "nameConstraints=critical,permitted;DNS:fleet.example.com,permitted;DNS:agent.fleet.example.com" -out "$root/short.pem" 2> /dev/null
cp "$root/short.pem" "$dir/authority/current/ca.pem"; lasts 20; run up < /dev/null
contains "at the authority's own end, up says that only another helps" "its authority ends on that day too. Replace it now: ./fleet cert replace" "$out"
run cert renew < /dev/null; expect "  and the weekly job fails" 1 "$rc"
run cert replace < /dev/null; in_a_terminal switch cert switch; expect "  the advice works" "0 yes" "$rc $(signed_by ca.pem)"
ready; cat > "$STUB/check" <<'CHECK'
echo "certificate: fleet.example.com, valid until soon"; echo "days left: 12"
CHECK
run up < /dev/null; contains "a given certificate near its end: up says so, and what to do" "THE CERTIFICATE YOU GAVE ENDS IN 12 DAYS" "$out"

echo "== a given certificate is never replaced"
ready; run up < /dev/null; given="$(cat "$dir/$certificate")"
run cert init < /dev/null
expect "cert init makes the authority beside it" "0 1 given" "$rc $(authorities) $([ "$(cat "$dir/$certificate")" = "$given" ] && echo given)"
run up < /dev/null
expect "up keeps it" "0 given" "$rc $([ "$(cat "$dir/$certificate")" = "$given" ] && echo given)"
run cert renew --now < /dev/null
expect "and cert renew refuses" "1 given" "$rc $([ "$(cat "$dir/$certificate")" = "$given" ] && echo given)"
cp "$root/real-check" "$STUB/check"; in_a_terminal switch cert switch
expect "cert switch goes over to the authority" "0 yes pair" "$rc $(signed_by ca.pem) $(pair)"
install -o $app_uid -g $app_uid -m 0400 "$root/given.pem" "$dir/$certificate"; rm "$STUB/check"; : > "$STUB/calls"; run cert reload < /dev/null
expect "cert reload restarts the server with files that were replaced, and only the server" "0 1 0" "$rc $(restarts) $(grep -c ' up .*jobs$' "$STUB/calls" || true)"
: > "$STUB/calls"; touch "$STUB/bad-certificate"; run cert reload < /dev/null
expect "  not with a bad one" "1 0" "$rc $(restarts)"
rm "$STUB/bad-certificate"; touch "$STUB/other-key"; run cert reload < /dev/null
expect "  nor with another encryption key" "1 0" "$rc $(restarts)"
rm "$STUB/other-key"; run up < /dev/null
expect "up leaves the given one, though there is an authority" "0 $(cat "$root/given.pem")" "$rc $(cat "$dir/$certificate")"

echo "== replacing the authority"
inside; run up < /dev/null; first="$(serial)"; cp "$dir/ca.pem" "$root/old-ca.pem"
in_a_terminal switch cert switch
expect "there is nothing to go over to" "1 $first" "$rc $(serial)"
: > "$STUB/calls"; run cert replace < /dev/null
expect "the new one is made beside the old one: ca.pem holds both, and the server is left alone" "0 2 $first 0" "$rc $(authorities) $(serial) $(restarts)"
expect "  the old one's part is unchanged" "$(cat "$root/old-ca.pem")" "$(head -n "$(wc -l < "$root/old-ca.pem")" "$dir/ca.pem")"
both="$(cat "$dir/ca.pem")"; run cert replace < /dev/null
expect "again: the same two" "0 same" "$rc $([ "$both" = "$(cat "$dir/ca.pem")" ] && echo same)"
lasts 59; run up < /dev/null
expect "the old one still renews meanwhile" "0 2 $first-not" "$rc $(authorities) $([ "$(serial)" = "$first" ] || echo "$first-not")"
first="$(serial)"
run cert switch <<< switch
expect "cert switch asks in a terminal only" "1 $first" "$rc $(serial)"
for typed in "" yes Switch; do in_a_terminal "$typed" cert switch; expect "the answer '$typed' changes nothing" "1 2 $first" "$rc $(authorities) $(serial)"; done
cp -a "$dir" "$root/before-switch"; cp -a "$STUB" "$root/stub-before-switch"
in_a_terminal switch cert switch
expect "the answer 'switch': a certificate of the new one, and ca.pem holds that alone" "0 yes pair 1 no" "$rc $(signed_by ca.pem) $(pair) $(authorities) $(openssl verify -CAfile "$root/old-ca.pem" "$dir/$certificate" > /dev/null 2>&1 && echo yes || echo no)"
expect "  and the old key is gone" "current" "$(find "$dir/authority" -mindepth 1 -maxdepth 1 -printf '%f ' | xargs)"

inside; run up < /dev/null; put FLEET_AGENT_HOST other.fleet.example.com; run cert replace < /dev/null
expect "another hostname: a second authority, for the new names" "0 2" "$rc $(authorities)"
in_a_terminal switch cert switch
contains "  cert switch says that every agent must enroll again" "fleet-agent install --reenroll --server https://other.fleet.example.com --ca-file ca.pem" "$out"
run up < /dev/null
expect "  and after the switch it starts with them" "0 yes 1" "$rc $(signed_by ca.pem) $(openssl x509 -in "$dir/$certificate" -noout -ext subjectAltName | grep -c other.fleet.example.com)"

echo "== cut off at any step, by a kill that nothing can catch"
for name in mv rm; do
  cat > "$root/bin/$name" <<STUB
#!/usr/bin/env bash
if [ -e "\$STUB/kill-at" ]; then
  echo x >> "\$STUB/steps"
  if [ "\$(wc -l < "\$STUB/steps")" = "\$(cat "\$STUB/kill-at")" ]; then kill -9 "\$PPID"; exit 1; fi
fi
exec $(command -v "$name") "\$@"
STUB
  chmod +x "$root/bin/$name"
done
steps() { grep -c x "$STUB/steps" 2> /dev/null || true; }
# cut_off WHAT COMMAND...: runs COMMAND, killed before its first, second, ... step, until it gets through. After each, up must
# start a server whose certificate and key belong together and are signed by what ca.pem holds.
cut_off() {
  local what="$1" n=0 bad=''
  while true; do
    n=$((n + 1))
    [ "$n" -lt 40 ] || { bad=endless; break; }
    rm -rf "$dir" "$STUB"; cp -a "$root/cut-dir" "$dir"; cp -a "$root/cut-stub" "$STUB"
    echo "$n" > "$STUB/kill-at"; : > "$STUB/steps"
    "${@:2}"
    if [ "$(steps)" -lt "$n" ]; then break; fi # it got through
    [ "$(startable)" = starts ] || bad+=" $n(cannot start before fleet runs again)"
    rm "$STUB/kill-at"; run up < /dev/null
    [ "$rc $(signed_by ca.pem) $(pair) $(find "$dir" -name '.new*' -o -name .issued -o -name .old -o -name issued | wc -l)" = "0 yes pair 0" ] || bad+=" $n($rc $(signed_by ca.pem) $(pair) $(find "$dir/authority" -mindepth 1 -maxdepth 1 -printf '%f '))"
    [ "$(tail -n 1 "$STUB/labels")" = "$(cd "$dir" && stat -c '%n %i %y %z' secrets/* | sha256sum | cut -c1-16)" ] || bad+=" $n(old files served)"
  done
  expect "$what: whole after each of its $((n - 1)) steps" "" "$bad"
}
rm -rf "$root/cut-dir" "$root/cut-stub"; cp -a "$root/before-switch" "$root/cut-dir"; cp -a "$root/stub-before-switch" "$root/cut-stub"
cut_off "a switch" in_a_terminal switch cert switch
cut_off "a renewal" run cert renew --now
rm -rf "$root/cut-dir/authority/next"
cut_off "a replacement" run cert replace
fresh; init "${internal[@]:0:7}"; cp "$root/real-check" "$STUB/check"; rm -rf "$root/cut-dir" "$root/cut-stub"; cp -a "$dir" "$root/cut-dir"; cp -a "$STUB" "$root/cut-stub"
n=0 bad=''
while true; do
  n=$((n + 1)); [ "$n" -lt 40 ] || { bad=endless; break; }
  rm -rf "$dir" "$STUB"; cp -a "$root/cut-dir" "$dir"; cp -a "$root/cut-stub" "$STUB"
  : > "$STUB/steps"; echo "$n" > "$STUB/kill-at"; init internal admin@example.com
  [ "$(steps)" -ge "$n" ] || break
  rm "$STUB/kill-at"; rest=(admin@example.com) # what was answered is not asked again
  if ! [ -e "$dir/authority/current" ]; then rest=(internal "${rest[@]}"); fi
  init "${rest[@]}"
  [ "$rc $(signed_by ca.pem) $(pair)" = "0 yes pair" ] || bad+=" $n($rc $out)"
done
expect "init with an authority: goes on after each of its $((n - 1)) steps" "" "$bad"
rm "$root/bin/mv" "$root/bin/rm"

exit "$failed"
