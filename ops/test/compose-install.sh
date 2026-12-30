#!/usr/bin/env bash
# Installs Fleet Security with ops/compose on a machine that has nothing but Docker (FR-6.15, ADR 0049), for real: the
# server's image, Compose, PostgreSQL, HTTPS, with a certificate that is given (compose-authority.sh: one from the internal
# authority). First with the included PostgreSQL, then with an external one over TLS.
# Deploy CI runs it, on a machine of its own that is thrown away: it removes the installation's volumes, restarts Docker,
# and adds two private addresses.
#
# It follows docs/operations/self-host.md: the commands of its installation steps, its renewal, its firewall rule and its
# audit guard are taken from that file and run as they stand there, with this test's paths and addresses put in.
#
#   sudo bash ops/test/compose-install.sh
set -euo pipefail
if [ "$(id -u)" != 0 ] || [ $# -ne 0 ]; then echo "usage, as root: compose-install.sh" >&2; exit 2; fi
if [ -n "$(docker ps -aq)$(docker volume ls -q)" ]; then echo "this machine has containers or volumes: use an empty one" >&2; exit 2; fi

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)" address=10.99.0.10 database_address=10.99.0.11
dashboard=fleet.example.com agent=agent.fleet.example.com
failed=0
expect() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$2', got '$3'"; failed=1; fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "ok   $1"; else echo "FAIL $1: '$2' not in: $3"; failed=1; fi; }
# guide TEXT: the commands of the guide's code block that holds TEXT, without the indentation of a list
guide() {
  awk -v text="$1" '/^ *```/ { if (inside && index(block, text)) printf "%s", block; inside = !inside; block = ""; next } inside { sub(/^  /, ""); block = block $0 "\n" }' \
    "$repo/docs/operations/self-host.md" | grep . || { echo "FAIL the guide has no block with '$1'" >&2; exit 1; }
}
stop() { echo "FAIL $1"; docker ps -a; for name in app jobs postgres; do echo "--- $name"; docker logs --tail 80 "fleet-security-$name-1" 2>&1 || true; done; exit 1; }

ip link add fleet0 type dummy && ip link set fleet0 up
ip addr add "$address/32" dev fleet0 && ip addr add "$database_address/32" dev fleet0

echo "== certificates, from a throwaway authority"
cd "$work"
authority() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=$1" -keyout "$1.key" -out "$1.pem" 2> /dev/null; }
certificate() { # NAME SAN [DAYS]
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$1" -keyout "$1.key" -out "$1.csr" 2> /dev/null
  printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "$2" > ext
  openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days "${3:-2}" -extfile ext -out "$1.pem" 2> /dev/null
}
authority ca; authority other-ca
certificate good "DNS:$dashboard,DNS:$agent"
certificate renewed "DNS:$dashboard,DNS:$agent"
certificate agent-only "DNS:$agent"
certificate dashboard-only "DNS:$dashboard"
certificate expired "DNS:$dashboard,DNS:$agent" -1
certificate database "IP:$database_address"
certificate database-other-name "IP:10.99.0.99"

echo "== the guide's step 1"
dir=/opt/fleet-security
step="$(guide package.sh | grep -v -e '^git clone' -e '^cd ')"
(cd "$repo" && bash -euc "$step")
image="$(sed -n 's/^FLEET_SERVER_IMAGE=//p' "$dir/images.env")"
google="GOCSPX-$(openssl rand -hex 12)" # a random stand-in: sign-in with Google itself is not tested
run() { out="$("$dir/fleet" "$@" 2>&1)" && rc=0 || rc=$?; }
# What the user USER of this machine can read of a container's secrets, by the ways that file rights do not close: each
# process's settings, and its view of the files.
read_by() { # USER CONTAINER
  local pid
  for pid in $(docker top "$2" -eo pid | tail -n +2); do
    setpriv --reuid "$1" --regid "$1" --clear-groups cat "/proc/$pid/environ" 2> /dev/null | tr '\0' '\n' || true
    setpriv --reuid "$1" --regid "$1" --clear-groups sh -c "cat /proc/$pid/root/run/secrets/*" 2> /dev/null || true
  done > "$work/read"
  leaks "$work/read" | xargs
}
init() { run init < <(printf '%s\n' "$@"); }
answers() { printf '%s\n' "$dashboard" "$agent" "$address" "" 1-ci.apps.googleusercontent.com "" "$google" given "$work/$1.pem" "$work/$1.key" admin@example.com; }
containers() { docker ps -aq --filter label=com.docker.compose.project=fleet-security | wc -l; }
# refused WHAT TEXT: ./fleet up stops, says why, and leaves no container behind
refused() { run up < /dev/null; expect "refused: $1" "1 0" "$rc $(containers)"; contains "  and says why" "$2" "$out"; }
put() { sed -i "s|^$1=.*|$1=$2|" "$dir/fleet.env"; }
give() { install -o 72310 -g 72310 -m 0400 "$1.pem" "$dir/secrets/tls_certificate.pem"; install -o 72310 -g 72310 -m 0400 "${2:-$1}.key" "$dir/secrets/tls_key.pem"; }
psql() { docker exec fleet-security-postgres-1 psql -X -U postgres -At "$@"; }

echo "== init, the guide's step 2"
started="$SECONDS"
out="$(bash -euc "$(guide 'fleet init')" 2>&1 < <(answers expired))" && rc=0 || rc=$?
expect "init refuses an expired certificate" 1 "$rc"
contains "  and says why" "it expired on" "$out"
init "$work/good.pem" "$work/good.key" admin@example.com
echo "$out"
expect "and goes on with a good one, asking for nothing else" "0 0" "$rc $(containers)"

# A second directory, answered before the first one's server ever ran: it has keys of its own.
bash "$repo/ops/compose/package.sh" "$work/second" "$image" > /dev/null
"$work/second/fleet" init > /dev/null < <(answers good)

echo "== refusals before anything runs (ADR 0049, section 12)"
cp -a "$dir" "$work/good-dir"
again() { rm -rf "$dir"; cp -a "$work/good-dir" "$dir"; }
put FLEET_BIND_ADDRESS 203.0.113.10; refused "a public address" "is not a private address"; again
put FLEET_BIND_ADDRESS fd00:1234::10; refused "IPv6" "Only IPv4 works for now"; again
useradd --uid 72310 --no-create-home intruder; refused "an account with the containers' number" "the account intruder, which could read"; userdel intruder
put FLEET_BIND_ADDRESS 0.0.0.0; refused "all addresses" "is not a private address"; again
echo "FLEET_DASHBOARD_URL=http://$dashboard" >> "$dir/fleet.env"; refused "plain HTTP" "must start with https://"; again
put FLEET_AGENT_HOST "$dashboard"; refused "one name for both" "must differ"; again
give expired; refused "an expired certificate" "it expired on"; again
give dashboard-only; refused "a certificate without the agents' name" "not FLEET_AGENT_HOST"; again
give agent-only; refused "a certificate without the dashboard's name" "not FLEET_DASHBOARD_HOST"; again
give good renewed; refused "another certificate's key" "is not the private key"; again
rm "$dir/secrets/encryption_key"; refused "a missing secret" "missing: secrets/encryption_key"; again
printf 'EXAMPLE-encryption-key-that-is-long-enough' > "$dir/secrets/encryption_key"; refused "an example secret" "holds an example"; again
chmod 0444 "$dir/secrets/secret_key_base"; refused "a secret others can read" "not readable by its container alone"; again
echo SECRET_KEY_BASE=x >> "$dir/fleet.env"; refused "a secret among the settings" "Secrets are the files in secrets/"; again
sed -i 's|^FLEET_POSTGRES_IMAGE=.*|FLEET_POSTGRES_IMAGE=postgres:17|' "$dir/images.env"; refused "an image without a digest" "by its digest"; again
docker create --name fleet-cmdb "$image" > /dev/null; refused "a server that GitHub Actions deploys" "Use another machine"; docker rm fleet-cmdb > /dev/null

# A mail server for alerts, which asks for a sign-in: nothing connects to it here.
printf '%s\n' FLEET_SMTP_HOST=mail.example.com FLEET_SMTP_FROM=fleet@example.com FLEET_SMTP_USERNAME=fleet >> "$dir/fleet.env"
printf 'Pa5s: *%s' "$(openssl rand -hex 12)" > "$dir/secrets/smtp_password"

echo "== up, the guide's step 3"
export DOCKER_HOST=tcp://192.0.2.1:2375 # not this machine's: fleet takes no notice
out="$(cd "$dir" && bash -euc "$(guide 'fleet up' | head -n 1)" 2>&1 < /dev/null)" && rc=0 || rc=$?
unset DOCKER_HOST
echo "$out"
[ "$rc" = 0 ] || stop "up"
echo "from init to a running server: $((SECONDS - started)) s, without building the image"

code() { curl -s -o /dev/null -w '%{http_code}' --max-time 20 --cacert "$work/ca.pem" --resolve "$dashboard:443:$address" --resolve "$agent:443:$address" "$@"; }
check_hostnames() {
  expect "the sign-in page answers on the dashboard's name, with its certificate verified" 200 "$(code "https://$dashboard/sign_in")"
  expect "the agent API answers on the agents' name" 401 "$(code -X POST -H 'Content-Type: application/json' -d '{}' "https://$agent/api/v1/heartbeat")"
  expect "no agent API on the dashboard's name" 404 "$(code -X POST "https://$dashboard/api/v1/heartbeat")"
  expect "no agent API there with a forged X-Forwarded-Host" 404 "$(code -X POST -H "X-Forwarded-Host: $agent" "https://$dashboard/api/v1/heartbeat")"
  expect "no dashboard on the agents' name" 404 "$(code "https://$agent/sign_in")"
}
check_hostnames
health() { docker exec fleet-security-app-1 curl -s http://localhost:3000/health; }
check() { health | sed -n "s/.*\"$1\":\"\([a-z_]*\)\".*/\1/p"; }
expect "the audit log's guard is installed" ok "$(check audit_guard)"
for _ in $(seq 1 50); do [ "$(check job_liveness)" = ok ] && break; sleep 3; done
expect "the jobs container runs background jobs" ok "$(check job_liveness)"
echo "/health: $(health)"

echo "== the first administrator"
allowlist() { psql -d cmdb_production -c "SELECT string_agg(email, ',' ORDER BY email) FROM operator_allowlist_entries"; }
expect "is let in" admin@example.com "$(allowlist)"
run admin second@example.com
expect "and lets others in" "0 admin@example.com,second@example.com" "$rc $(allowlist)"
disallow="$(guide operators:disallow | sed 's/mistyped@/admin@/')"
bash -euc "$disallow" > /dev/null
expect "the guide's command removes a mistyped one" second@example.com "$(allowlist)"
ids="$(docker ps -q --no-trunc | sort)"
run up < /dev/null
expect "a second start changes no container and brings nobody back" "0 second@example.com $ids" "$rc $(allowlist) $(docker ps -q --no-trunc | sort)"

echo "== isolation"
names=(fleet-security-app-1 fleet-security-jobs-1 fleet-security-postgres-1)
expect "these containers and no others" "${names[*]}" "$(docker ps -a --format '{{.Names}}' | sort | xargs)"
expect "one published port, on the private address" "$address:443->3443/tcp" "$(docker ps --format '{{.Ports}}' | grep -o '[^ ,]*->[^ ,]*' | xargs)"
expect "nothing of it listens elsewhere" "$address:443" "$(ss -Hltnp | grep docker-proxy | awk '{print $4}' | xargs)"
expect "the database has no way out" true "$(docker network inspect -f '{{.Internal}}' fleet-security_database)"
expect "and is on that network only" fleet-security_database "$(docker inspect -f '{{range $name, $_ := .NetworkSettings.Networks}}{{$name}} {{end}}' fleet-security-postgres-1 | xargs)"
for name in "${names[@]}"; do
  expect "$name: no Docker socket, not privileged, no capability, no privilege gain" "0 false 0000000000000000 1" \
    "$(docker inspect -f '{{json .Mounts}}{{json .HostConfig.Binds}}' "$name" | grep -c docker.sock || true) $(docker inspect -f '{{.HostConfig.Privileged}}' "$name") $(docker exec "$name" sed -n 's/^CapEff:[[:space:]]*//p' /proc/1/status) $(docker exec "$name" sed -n 's/^NoNewPrivs:[[:space:]]*//p' /proc/1/status)"
done
secrets_in() { docker exec "$1" ls /run/secrets | xargs; }
expect "the jobs have no certificate and no key" "database_ca database_password encryption_key google_client_secret secret_key_base smtp_password" "$(secrets_in fleet-security-jobs-1)"
expect "the server reads the mail server's password from its file" true \
  "$(docker exec fleet-security-app-1 bin/docker-entrypoint bin/rails runner 'puts Rails.configuration.x.alerts.smtp.password == File.read("/run/secrets/smtp_password")' | tail -n 1)"
expect "the superuser's password reaches the database only" "postgres_superuser_password" "$(secrets_in fleet-security-postgres-1)"
expect "nor has the app it" 0 "$(secrets_in fleet-security-app-1 | grep -c superuser || true)"
expect "the jobs' memory is limited" "1610612736 1610612736" "$(docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}}' fleet-security-jobs-1)"
expect "the app's role is not a superuser" "f f t" "$(psql -d postgres -F ' ' -c "SELECT rolsuper, rolcreaterole, rolcreatedb FROM pg_roles WHERE rolname = 'cmdb'")"

expect "the app and the jobs have 30 s to stop" "30 30" "$(docker inspect -f '{{.Config.StopTimeout}}' fleet-security-app-1 fleet-security-jobs-1 | xargs)"
expect "a container's log cannot fill the disk" "map[max-file:5 max-size:20m]" "$(docker inspect -f '{{.HostConfig.LogConfig.Config}}' "${names[@]}" | sort -u)"

# leaks FILE...: every line of every secret file, and each file in base64, is nowhere in them
leaks() {
  local file
  for file in "$dir"/secrets/{secret_key_base,encryption_key,google_client_secret,smtp_password,database_password,postgres_superuser_password,tls_key.pem}; do
    [ -s "$file" ] || continue # an empty one would match every line
    { grep -v -e '-----' "$file" || true; base64 -w0 "$file"; echo; } > "$work/patterns"
    if grep -q -F -f "$work/patterns" "$@"; then basename "$file"; fi
  done
}
look() { # into inspected and logged: all that Docker shows about the installation
  docker ps -aq | xargs docker inspect > "$work/inspected"
  for name in $(docker ps -a --format '{{.Names}}'); do docker logs "$name" 2>&1; done > "$work/logged"
}
look
expect "(the search finds what is there)" "1 1 yes" "$(grep -c -m 1 -F "$dashboard" "$work/inspected") $(grep -c -m 1 'Puma starting' "$work/logged") $(cp "$dir/secrets/encryption_key" "$work/control" && [ -n "$(leaks "$work/control")" ] && echo yes)"
expect "no secret in docker inspect" "" "$(leaks "$work/inspected")"
expect "no secret in a log" "" "$(leaks "$work/logged")"

echo "== the machine's other accounts"
expect "(whoever has the app's number reads its secrets, so this test would see it)" yes "$([[ "$(read_by 72310 fleet-security-app-1)" = *encryption_key* ]] && echo yes || echo no)"
expect "(and the database's)" postgres_superuser_password "$(read_by 72311 fleet-security-postgres-1)"
for name in "${names[@]}"; do
  for uid in 1000 999 1001 65534; do expect "$name: user $uid reads none" "" "$(read_by "$uid" "$name")"; done
done
expect "nor from the directory" "" "$(for uid in 1000 999; do setpriv --reuid "$uid" --regid "$uid" --clear-groups cat "$dir"/secrets/* 2> /dev/null || true; done)"

echo "== the guide's firewall rule, with a client on another network"
ip netns add client && ip link add c0 type veth peer name c1 netns client
ip addr add 10.98.0.1/24 dev c0 && ip link set c0 up && ip route add 10.97.0.0/24 dev c0
ip netns exec client sh -c 'ip addr add 10.98.0.2/24 dev c1 && ip addr add 10.97.0.2/24 dev c1 && ip link set c1 up && ip route add default via 10.98.0.1'
from() { ip netns exec client curl -s -o /dev/null -w '%{http_code}' --max-time 5 --interface "$1" --cacert "$work/ca.pem" --resolve "$agent:443:$address" "https://$agent/up" || true; }
expect "before it, both networks reach the server" "200 200" "$(from 10.98.0.2) $(from 10.97.0.2)"
ip netns exec client curl -s -o /dev/null --max-time 5 --cacert "$work/ca.pem" --resolve "$agent:443:$address" "https://$agent/sign_in"
rule="$(guide DOCKER-USER | sed -e 's/-i eth0/-i c0/' -e 's|10.20.0.0/16|10.98.0.0/24|')"
bash -euc "$rule"
expect "after it, the allowed one only" "200 000" "$(from 10.98.0.2) $(from 10.97.0.2)"
bash -euc "${rule/-I DOCKER-USER/-D DOCKER-USER}"

echo "== a renewed certificate"
serial() { openssl s_client -connect "$address:443" -servername "$agent" < /dev/null 2> /dev/null | openssl x509 -noout -serial; }
renew="$(guide 'new.pem' | sed "s|/root/new|$work/renewed|")"
touch -d 2001-01-01 renewed.pem renewed.key
out="$(cd "$dir" && bash -euc "$renew" 2>&1 < /dev/null)" && rc=0 || rc=$?
expect "./fleet cert reload serves it" "0 $(openssl x509 -noout -serial -in renewed.pem)" "$rc $(serial)"

echo "== the machine restarts"
systemctl restart docker
for _ in $(seq 1 60); do [ "$(code "https://$dashboard/sign_in")" = 200 ] && break; sleep 3; done
check_hostnames

echo "== refusals over existing data"
mv "$dir/secrets/encryption_key" "$work/kept"
run up < /dev/null
expect "a lost encryption key stops up" 1 "$rc"
contains "  and says why" "Put your copy of secrets/ back" "$out"
run init < /dev/null
expect "and init makes no new one" "1 no" "$rc $([ -e "$dir/secrets/encryption_key" ] && echo yes || echo no)"
mv "$work/kept" "$dir/secrets/encryption_key"
app_id() { docker inspect -f '{{.Id}} {{.State.StartedAt}}' fleet-security-app-1; }
running="$(app_id)"
cp -p "$dir/secrets/encryption_key" "$work/kept"
openssl rand -hex 32 > "$dir/secrets/encryption_key"
run up < /dev/null
expect "another encryption key stops up, and the running server stays as it is" "1 $running" "$rc $(app_id)"
contains "  and says why" "it is not the one that this database's encrypted values were made with" "$out"
cp -p "$work/kept" "$dir/secrets/encryption_key"
out="$("$work/second/fleet" up 2>&1 < /dev/null)" && rc=0 || rc=$?
expect "the second directory does not take over" "1 $running" "$rc $(app_id)"
contains "  and says why" "Is secrets/database_password the one this database was made with?" "$out"
cp -p "$dir"/secrets/{database_password,postgres_superuser_password} "$work/second/secrets/"
out="$("$work/second/fleet" up 2>&1 < /dev/null)" && rc=0 || rc=$?
expect "nor with the first one's database passwords" "1 $running" "$rc $(app_id)"
contains "  and says why" "it is not the one that this database's encrypted values were made with" "$out"
psql -d postgres -qc "ALTER ROLE cmdb SUPERUSER"
run up < /dev/null
expect "a superuser's role stops up" 1 "$rc"
contains "  and says why" "the role cmdb is a superuser" "$out"
psql -d postgres -qc "ALTER ROLE cmdb NOSUPERUSER"
run up < /dev/null
expect "with both put right it starts" 0 "$rc"
rails() { docker exec fleet-security-app-1 bin/docker-entrypoint bin/rails "$@"; }
rails runner 'SecondFactor.create!(operator: Operator.create!(google_uid: "ci", email: "second@example.com"), secret: SecondFactors::Totp.generate_secret, enrolled_at: Time.current)' > /dev/null
rails runner 'AlertDestination.create!(name: "CI", address: "hooks.example.com:443", url: "https://hooks.example.com/", secret: "fleet_whs_ci")' > /dev/null
factors() { rails runner 'print "factors: ", SecondFactor.count' | sed -n 's/.*factors: //p'; }
in_terminal() { out="$(script -qec "'$dir/fleet' up --new-encryption-key" /dev/null <<< "$1")" && rc=0 || rc=$?; }
running="$(app_id)"
in_terminal remove
expect "the right key is not given up, whatever is typed" "1 1 $running" "$rc $(factors) $(app_id)"
contains "  and says so" "is the right key, so nothing was removed" "$out"
rm "$dir/secrets/encryption_key"
run up --new-encryption-key <<< remove
expect "nor a lost one without a terminal" "1 1" "$rc $(factors)"
in_terminal no
expect "nor when the person does not agree: the server runs on, with no new key" "1 1 $running no" "$rc $(factors) $(app_id) $([ -e "$dir/secrets/encryption_key" ] && echo yes || echo no)"
contains "  it says for how many" "the second factor of 1 operator. Will be removed" "$out"
contains "  and for alerts" "the address, and a webhook's signing secret, of 1 alert destination." "$out"
mv "$work/kept" "$dir/secrets/encryption_key" # another person's second factor, made with another key: two keys in one database
docker exec -e FLEET_ENCRYPTION_KEY_FILE= -e FLEET_ENCRYPTION_KEY="$(openssl rand -hex 32)" fleet-security-app-1 bin/docker-entrypoint bin/rails runner \
  'SecondFactor.create!(operator: Operator.create!(google_uid: "ci-2", email: "third@example.com"), secret: SecondFactors::Totp.generate_secret, enrolled_at: Time.current)' > /dev/null
run up < /dev/null
expect "a key that reads only some of the second factors stops up, though its check value is stored" "1 2 $running" "$rc $(factors) $(app_id)"
contains "  it says how many" "it reads 3 of the stored secrets and cannot read 1" "$out"
rm "$dir/secrets/encryption_key"
in_terminal remove
expect "when they do: a new key, and no second factor that nothing can read" "0 0" "$rc $(factors)"
expect "  with both in the audit log" "second_factor.reset,second_factor.reset,second_factor.encryption_key_replaced" "$(psql -d cmdb_production -c "SELECT string_agg(action, ',' ORDER BY id) FROM audit_entries WHERE action LIKE 'second_factor.%'")"
run up < /dev/null
expect "which is then the right one" 0 "$rc"
contains "  and says that the alert destination is to be made again" "Alert destinations it cannot read: 1" "$out"
echo "memory in use, idle:"; docker stats --no-stream --format '{{.Name}} {{.MemUsage}}'

echo "== an external PostgreSQL"
docker compose -p fleet-security down -v > /dev/null 2>&1
rm -rf "$dir" "$work/second"
postgres_image="$(sed -n 's/^FLEET_POSTGRES_IMAGE=//p' "$work/good-dir/images.env")"
bash "$repo/ops/compose/package.sh" "$dir" "$image" > /dev/null
install -d -o 999 -g 999 -m 0700 "$work/pg"
install -o 999 -g 999 -m 0600 database.pem database.key "$work/pg/"
chmod 0755 "$work"
external_password="*Secr3t: %@{\"'\\ \$x é€ $(openssl rand -hex 8) #end" # signs that mean something to YAML, a shell or SQL
superuser_password="$(openssl rand -hex 16)"
# On the machine's own network, so it is not one of Compose's: as a server elsewhere, reached by its address.
docker run -d --name external --network host -e POSTGRES_PASSWORD="$superuser_password" -v "$work/pg:/tls:ro" "$postgres_image" \
  -c listen_addresses="$database_address" -c ssl_cert_file=/tls/database.pem -c ssl_key_file=/tls/database.key > /dev/null
for _ in $(seq 1 60); do docker exec external pg_isready -q -h "$database_address" && break; sleep 1; done
outside() { docker exec -i external psql -X -q -U postgres -At -v ON_ERROR_STOP=1 "$@"; }
tls() { outside -c "ALTER SYSTEM SET ssl = $1" && outside -c "SELECT pg_reload_conf()" > /dev/null && sleep 2; }
tls on
outside -v password="$external_password" <<SQL
CREATE ROLE cmdb LOGIN SUPERUSER PASSWORD :'password';
CREATE DATABASE cmdb_production OWNER cmdb;
CREATE DATABASE cmdb_production_cache OWNER cmdb;
CREATE DATABASE cmdb_production_queue OWNER cmdb;
SQL
init "$dashboard" "$agent" "$address" "" 1-ci.apps.googleusercontent.com external "$database_address" "" "$google" "$work/other-ca.pem" "$external_password" \
  given "$work/good.pem" "$work/good.key" admin@example.com
expect "init refuses a database whose certificate another authority signed" "1 no" "$rc $([ -e "$dir/secrets/encryption_key" ] && echo yes || echo no)"
contains "  and says why" "certificate verify failed" "$out"
expect "  without the password" 0 "$(grep -c -F Secr3t <<< "$out" || true)"
rm "$dir/secrets/database_ca.pem"
init "$work/ca.pem" given "$work/good.pem" "$work/good.key" admin@example.com
expect "and goes on with the right one" 0 "$rc"
refused "a superuser's role" "the role cmdb is a superuser"
contains "a missing database" "cmdb_production_cable does not exist" "$out"
outside -c "ALTER ROLE cmdb NOSUPERUSER" -c "CREATE DATABASE cmdb_production_cable OWNER cmdb"
expect "the password is kept as it was typed" "$external_password" "$(cat "$dir/secrets/database_password")"
install -o 999 -g 999 -m 0600 database-other-name.pem "$work/pg/database.pem"; install -o 999 -g 999 -m 0600 database-other-name.key "$work/pg/database.key"; tls on
refused "a database with another name's certificate, from the right authority" "does not match host name"
install -o 999 -g 999 -m 0600 database.pem database.key "$work/pg/"; tls on
printf 'Wr0ng: *#"' > "$work/wrong"; cp -p "$dir/secrets/database_password" "$work/kept"; cat "$work/wrong" > "$dir/secrets/database_password"
refused "a wrong password" "password authentication failed"
expect "  without showing it" 0 "$(grep -c -F Wr0ng <<< "$out" || true)"
cp -p "$work/kept" "$dir/secrets/database_password"
tls off
refused "a database without TLS" "server does not support SSL"
tls on
echo FLEET_DB_SSLMODE=require >> "$dir/fleet.env"; refused "TLS without verification" "cannot be set"; sed -i '$d' "$dir/fleet.env"
run up < /dev/null
echo "$out"
[ "$rc" = 0 ] || stop "up with an external database"
check_hostnames
expect "no PostgreSQL of its own" "fleet-security-app-1 fleet-security-jobs-1" "$(docker ps -a --format '{{.Names}}' --filter label=com.docker.compose.project=fleet-security | sort | xargs)"
expect "every connection of the server is encrypted" "t" "$(outside -c "SELECT string_agg(DISTINCT s.ssl::text, ',') FROM pg_stat_ssl s JOIN pg_stat_activity a USING (pid) WHERE a.usename = 'cmdb'" | cut -c1)"
expect "without the guard, health says so" warning "$(check audit_guard)"
guard="$(guide audit-guard-precheck | sed "s/db-01.example.lan/$database_address/")"
out="$(cd "$dir" && PGPASSWORD="$superuser_password" bash -euc "$guard" 2>&1)" && rc=0 || rc=$?
echo "$out"
expect "the guide's commands install it" "0 ok" "$rc $(check audit_guard)"
contains "  after the first file found nothing" "no sign that cmdb is or was a superuser" "$out"
look
expect "no secret in docker inspect" "" "$(leaks "$work/inspected")"
expect "no secret in a log" "" "$(leaks "$work/logged")"
rm "$dir"/secrets/{encryption_key,secret_key_base}
run init < /dev/null
expect "init makes no new keys over the external database's data" "1 no" "$rc $([ -e "$dir/secrets/encryption_key" ] && echo yes || echo no)"
contains "  and says why" "has been set up by a server before" "$out"

exit "$failed"
