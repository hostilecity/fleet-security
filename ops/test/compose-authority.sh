#!/usr/bin/env bash
# The internal certificate authority of a Compose installation (FR-6.15, ADR 0049 section 4), for real: the server's image,
# Compose, HTTPS, and an agent on a Debian 13 VM that knows nothing of the server but ca.pem. The agent is a published
# release, unchanged. Deploy CI runs this on a machine of its own that is thrown away: it adds a private address and a cron
# file, and removes nothing.
#
# The commands of docs/operations/self-host.md, "An authority of its own", are taken from that file and run as they stand
# there, with this test's paths put in.
#
#   sudo bash ops/test/compose-authority.sh AGENT IMAGE OUT
#
# AGENT is the release's binary, IMAGE Debian's genericcloud image, both checked by the workflow. OUT gets the VM's console.
set -euo pipefail
if [ "$(id -u)" != 0 ] || [ $# -ne 3 ] || ! [ -s "$1" ] || ! [ -s "$2" ]; then echo "usage, as root: compose-authority.sh AGENT IMAGE OUT" >&2; exit 2; fi
if [ -n "$(docker ps -aq)$(docker volume ls -q)" ]; then echo "this machine has containers or volumes: use an empty one" >&2; exit 2; fi

agent_binary="$(readlink -f "$1")" image="$(readlink -f "$2")"
mkdir -p "$3" && console="$(readlink -f "$3")/console.log"
repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)" dir=/opt/fleet-security address=10.99.0.10 dashboard=fleet.example.com agent=agent.fleet.example.com
failed=0
expect() { if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1: expected '$2', got '$3'"; failed=1; fi; }
contains() { if [[ "$3" == *"$2"* ]]; then echo "ok   $1"; else echo "FAIL $1: '$2' not in: $3"; failed=1; fi; }
stop() {
  echo "FAIL $1"; docker ps -a; docker logs --tail 80 fleet-security-app-1 2>&1 || true
  tail -n 40 "$console" 2> /dev/null || true
  vm 'journalctl -u fleet-agent -n 40 --no-pager' 2> /dev/null || true
  exit 1
}
# guide TEXT: the commands of the guide's code block that holds TEXT, without the indentation of a list
guide() {
  awk -v text="$1" '/^ *```/ { if (inside && index(block, text)) { printf "%s", block; exit } inside = !inside; block = ""; next } inside { sub(/^ +/, ""); block = block $0 "\n" }' \
    "$repo/docs/operations/self-host.md" | grep . || { echo "FAIL the guide has no block with '$1'" >&2; exit 1; }
}
# shellcheck disable=SC2317 # the trap calls it
cleanup() {
  chmod a+r "$console" 2> /dev/null || true # for the workflow, which keeps it after a failure
  if [ -s "$work/qemu.pid" ]; then kill "$(cat "$work/qemu.pid")" 2> /dev/null || true; fi
  if [ -s "$work/impostor.pid" ]; then kill "$(cat "$work/impostor.pid")" 2> /dev/null || true; fi
}
trap cleanup EXIT

run() { out="$("$dir/fleet" "$@" 2>&1)" && rc=0 || rc=$?; }
in_guide() { out="$(cd "$dir" && bash -euc "$1" 2>&1 < /dev/null)" && rc=0 || rc=$?; } # COMMANDS
in_terminal() { out="$(script -qec "$2" /dev/null <<< "$1")" && rc=0 || rc=$?; }      # ANSWER COMMAND
key="$dir/authority/current/ca.key" certificate="$dir/secrets/tls_certificate.pem"
served() { openssl s_client -connect "$address:443" -servername "$agent" < /dev/null 2> /dev/null | openssl x509 -noout -serial; }
made() { openssl x509 -in "$certificate" -noout -serial; }
verified() { curl -s -o /dev/null -w '%{http_code}' --max-time 20 --cacert "$1" --resolve "$dashboard:443:$address" "https://$dashboard/sign_in" || true; }
started() { docker inspect -f '{{.Id}} {{.State.StartedAt}}' "fleet-security-$1-1"; }
rails() { docker exec fleet-security-app-1 bin/docker-entrypoint bin/rails "$@"; }
psql() { docker exec fleet-security-postgres-1 psql -X -U postgres -At -d cmdb_production "$@"; }
# signed NAME SAN DAYS [KEY]: a certificate that whoever has the authority's key could make, as NAME.pem and NAME.key
signed() {
  if [ -n "${4:-}" ]; then cp "$4" "$work/$1.key"; else openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$work/$1.key" 2> /dev/null; fi
  openssl req -new -key "$work/$1.key" -subj /CN=x -out "$work/csr" 2> /dev/null
  printf 'subjectAltName=%s\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' "$2" > "$work/ext"
  openssl x509 -req -in "$work/csr" -CA "$dir/authority/current/ca.pem" -CAkey "$authority_key" -days "$3" -extfile "$work/ext" -out "$work/$1.pem" 2> /dev/null
}
# lasts DAYS: the server's certificate is one of its authority that ends in DAYS
lasts() {
  signed aged "DNS:$dashboard,DNS:$agent" "$1" "$dir/secrets/tls_key.pem"
  install -o 72310 -g 72310 -m 0400 "$work/aged.pem" "$certificate"
}
authority_key="$key"

ip link add fleet0 type dummy && ip link set fleet0 up && ip addr add "$address/32" dev fleet0

echo "== init with an internal authority"
bash "$repo/ops/compose/package.sh" "$dir"
# While fleet works, all that anyone could see of it: every command line, and every container's settings and log.
watch_everything() {
  while ! [ -e "$work/enough" ]; do
    cat /proc/[0-9]*/cmdline 2> /dev/null | tr '\0' '\n' || true
    for id in $(docker ps -aq --filter label=com.docker.compose.service=authority); do docker inspect "$id"; docker logs "$id"; echo "saw an authority container"; done 2>&1 || true
  done > "$1"
}
watching() { # FILE COMMAND...
  rm -f "$work/enough"; watch_everything "$1" & watcher=$!
  "${@:2}"
  touch "$work/enough"; wait "$watcher"
}
# shellcheck disable=SC2317 # through watching
init() { run init < <(printf '%s\n' "$dashboard" "$agent" "$address" "" 1-ci.apps.googleusercontent.com "" "GOCSPX-$(openssl rand -hex 12)" internal admin@example.com); }
watching "$work/seen-1" init
echo "$out"
[ "$rc" = 0 ] || stop init
contains "it shows the authority's fingerprint" "$(openssl x509 -in "$dir/ca.pem" -noout -fingerprint -sha256 | cut -d= -f2)" "$out"
constraint="$(openssl x509 -in "$dir/ca.pem" -noout -ext nameConstraints)"
contains "the limit is a critical part of the authority's certificate" "Name Constraints: critical" "$constraint"
expect "  and names the two hostnames" "DNS:$dashboard DNS:$agent" "$(grep -o 'DNS:.*' <<< "$constraint" | xargs)"
run up < /dev/null
echo "$out"
[ "$rc" = 0 ] || stop up
expect "ca.pem is enough to reach the server" "200" "$(verified "$dir/ca.pem")"
expect "  and without it nobody trusts it" "000" "$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 --resolve "$dashboard:443:$address" "https://$dashboard/sign_in" || true)"

echo "== the authority's key"
old_serial="$(made)"
watching "$work/seen-2" run cert renew --now < /dev/null
expect "a renewal on demand is served at once" "0 $(made) other" "$rc $(served) $([ "$(made)" != "$old_serial" ] && echo other)"
expect "(the watch saw the container that signs)" "yes yes" "$(grep -q 'saw an authority' "$work/seen-1" && echo yes) $(grep -q 'saw an authority' "$work/seen-2" && echo yes)"
for name in fleet-security-app-1 fleet-security-jobs-1 fleet-security-postgres-1; do docker inspect "$name"; docker logs "$name" 2>&1; done > "$work/seen-3"
grep -hv -e '-----' "$key" "$dir/secrets/tls_key.pem" > "$work/patterns"
expect "it is in no command line, setting or log, and nor is the server's" "0 0 0" "$(for n in 1 2 3; do grep -c -F -f "$work/patterns" "$work/seen-$n" || true; done | xargs)"
expect "(the search finds what is there)" yes "$(grep -q -F -f "$work/patterns" "$key" && echo yes)"
for name in fleet-security-app-1 fleet-security-jobs-1 fleet-security-postgres-1; do
  expect "$name: root in it finds no key of an authority" "" "$(docker exec -u 0 "$name" find / -xdev -name 'ca.key' 2> /dev/null | xargs; docker inspect -f '{{json .Mounts}}' "$name" | grep -o 'authority[^"]*' || true)"
  uid="$(docker exec "$name" id -u)"
  expect "  and its user cannot read it on the machine either" "refused" "$(setpriv --reuid "$uid" --regid "$uid" --clear-groups cat "$key" > /dev/null 2>&1 && echo read || echo refused)"
done
expect "no container of the authority is left" "" "$(docker ps -aq --filter label=com.docker.compose.service=authority)"

echo "== a Debian 13 VM"
ssh-keygen -q -t ed25519 -N '' -C "throwaway" -f "$work/id"
ssh_options=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -o ConnectTimeout=5 -i "$work/id")
vm() { ssh "${ssh_options[@]}" -p 2222 tester@127.0.0.1 "sudo bash -c $(printf '%q' "$1")"; }
give() { scp -q "${ssh_options[@]}" -P 2222 "$1" "tester@127.0.0.1:/tmp/$2" && vm "install -m ${3:-0644} /tmp/$2 /root/$2"; }
in_vm() { out="$(vm "$1" 2>&1)" && rc=0 || rc=$?; }
cat > "$work/user-data" <<DATA
#cloud-config
hostname: vm-01
ssh_pwauth: false
users:
  - name: tester
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    shell: /bin/bash
    lock_passwd: true
    ssh_authorized_keys: ["$(cat "$work/id.pub")"]
write_files:
  - path: /etc/hosts
    content: |
      127.0.0.1 localhost
      127.0.1.1 vm-01.example.lan vm-01
      $address $dashboard $agent other.example.com
DATA
printf 'instance-id: vm-01\nlocal-hostname: vm-01\n' > "$work/meta-data"
genisoimage -quiet -output "$work/seed.iso" -volid cidata -joliet -rock "$work/user-data" "$work/meta-data"
qemu-img create -q -f qcow2 -F qcow2 -b "$image" "$work/disk.qcow2" 8G
if [ -w /dev/kvm ]; then acceleration=kvm cpu=host; else acceleration=tcg cpu=max; echo "no /dev/kvm: this is slow"; fi
qemu-system-x86_64 -machine "q35,accel=$acceleration" -cpu "$cpu" -m 1024 -smp 2 -drive "file=$work/disk.qcow2,if=virtio,format=qcow2" \
  -drive "file=$work/seed.iso,if=virtio,format=raw,readonly=on" -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22" -device virtio-net-pci,netdev=net0 \
  -display none -serial "file:$console" -daemonize -pidfile "$work/qemu.pid"
for _ in $(seq 1 120); do vm true 2> /dev/null && break; sleep 3; done
# shellcheck disable=SC2016 # expanded in the VM
vm 'cloud-init status --wait > /dev/null; . /etc/os-release; echo "$PRETTY_NAME"' || stop "the VM does not answer"
give "$agent_binary" fleet-agent 0755
give "$dir/ca.pem" ca.pem
echo "agent: $(vm '/root/fleet-agent --version')"
expect "the guide's command says there what init said here" "$(sha256sum "$dir/ca.pem" | cut -d' ' -f1)" "$(vm "cd /root && $(guide 'sha256sum ca.pem')" | cut -d' ' -f1)"

echo "== what the agent refuses"
untrusted="presented a certificate this VM does not trust"
in_vm "/root/fleet-agent install --server https://$agent --token-stdin <<< EXAMPLE-token"
expect "the server without ca.pem" 3 "$rc"
contains "  because nobody it knows signed the certificate" "UnknownIssuer" "$out"
# Someone with the authority's key, at the server's own address, on another port.
impostor() { # NAME
  if [ -s "$work/impostor.pid" ]; then kill "$(cat "$work/impostor.pid")" 2> /dev/null || true; sleep 1; fi
  openssl s_server -accept "$address:8443" -cert "$work/$1.pem" -key "$work/$1.key" -www > /dev/null 2>&1 &
  echo $! > "$work/impostor.pid"; sleep 1
}
signed outside DNS:other.example.com 5; signed by-address "IP:$address" 5; signed inside "DNS:$agent" 5
impostor outside
in_vm "/root/fleet-agent install --server https://other.example.com:8443 --ca-file /root/ca.pem --token-stdin <<< EXAMPLE-token"
expect "a certificate of the authority for another name" 3 "$rc"
contains "  because of the authority's limit" "NameConstraintViolation" "$out"
expect "  and so does curl" 000 "$(curl -s -o /dev/null -w '%{http_code}' --cacert "$dir/ca.pem" --resolve "other.example.com:8443:$address" https://other.example.com:8443/ || true)"
impostor by-address
in_vm "/root/fleet-agent install --server https://$address:8443 --ca-file /root/ca.pem --token-stdin <<< EXAMPLE-token"
expect "a certificate of the authority for an address" 3 "$rc"
contains "  because of the authority's limit" "NameConstraintViolation" "$out"
impostor inside
in_vm "/root/fleet-agent install --server https://$agent:8443 --ca-file /root/ca.pem --token-stdin <<< EXAMPLE-token"
expect "(one inside the limit gets past this check, so it is the limit that refused)" 0 "$(grep -c "$untrusted" <<< "$out" || true)"
kill "$(cat "$work/impostor.pid")"; rm "$work/impostor.pid"
expect "nothing was installed by any of this" no "$(vm '[ -e /etc/fleet-agent/config.toml ] && echo yes || echo no')"

echo "== the agent enrolls with ca.pem alone"
token="$(rails hosts:create DISPLAY_NAME=vm-01 VM_HOSTNAME=vm-01.example.lan | grep -A 1 '^Enrollment token' | tail -n 1)"
printf '%s\n' "$token" > "$work/token"; give "$work/token" token 0600
in_vm "cd /root && $(guide 'fleet-agent install --server') --token-stdin < /root/token"
echo "$out"
[ "$rc" = 0 ] || stop "the agent did not enroll"
vm "printf '%s\n' '' '[heartbeat]' 'interval_seconds = 10' 'min_seconds = 10' 'max_seconds = 60' >> /etc/fleet-agent/config.toml && systemctl restart fleet-agent"
# heartbeat WHAT: one that the server took after this moment
heartbeat() {
  local now
  now="$(psql -c 'SELECT now()')"
  for _ in $(seq 1 60); do
    [ "$(psql -c "SELECT count(*) FROM host_liveness JOIN hosts ON hosts.id = host_id WHERE name = 'vm-01' AND last_seen_at > '$now'")" = 1 ] && break
    sleep 2
  done
  expect "$1" "active online later" "$(psql -F ' ' -c "SELECT enrollment_state, liveness_status, CASE WHEN last_seen_at > '$now' THEN 'later' ELSE 'silent' END FROM host_liveness JOIN hosts ON hosts.id = host_id WHERE name = 'vm-01'")"
}
heartbeat "and sends a heartbeat"
expect "the VM's own trust is as it was" 0 "$(vm 'grep -c -F -f <(sed -n 2p /root/ca.pem) /etc/ssl/certs/ca-certificates.crt || true')"

echo "== the certificate comes to its end"
jobs_before="$(started jobs)"
lasts 62; aged="$(made)"; run cert reload < /dev/null
expect "cert reload serves what is in secrets/, and leaves the jobs alone" "0 $aged $jobs_before" "$rc $(served) $(started jobs)"
in_guide "$(guide 'cron.d')"
job="$(sed -n 's/^17 4 \* \* 1 root //p' /etc/cron.d/fleet-certificate)"
timer() { out="$(env -i PATH=/usr/bin:/bin bash -c "$job" 2>&1 < /dev/null)" && rc=0 || rc=$?; } # as cron runs it
app_before="$(started app)"; timer
expect "62 days before, the guide's weekly job does nothing" "0 $aged $app_before" "$rc $(served) $(started app)"
lasts 59; aged="$(made)"; timer
echo "$out"
expect "59 days before, it renews" "0 $(made) other" "$rc $(served) $([ "$(made)" != "$aged" ] && echo other)"
heartbeat "the agent goes on, with nothing new on its machine"
mkdir -p /media/usb
in_guide "$(guide 'tar -cf')"
expect "the guide's copy of what to keep is made, for root alone" "0 600" "$rc $(stat -c %a /media/usb/fleet-security.tar)"
in_guide "$(guide 'sudo mv authority')"
authority_key=/media/usb/ca.key
expect "the guide's command moves the key away" "0 no yes" "$rc $([ -e "$key" ] && echo yes || echo no) $([ -s /media/usb/ca.key ] && echo yes)"
lasts 59; aged="$(made)"; run up < /dev/null
expect "without the key, up starts the server with the certificate that is still valid" "0 $aged" "$rc $(served)"
contains "  and says that it could not be renewed, and by when" "in 58 days, and could not be renewed" "$out"
timer
expect "  the weekly job fails, so that somebody hears of it" "1 $aged" "$rc $(served)"
in_guide "$(guide 'cert renew --authority-key')"
expect "the guide's command renews it with the key from elsewhere" "0 $(made) other no" "$rc $(served) $([ "$(made)" != "$aged" ] && echo other) $([ -e "$key" ] && echo yes || echo no)"
running="$(started app)"; current="$(served)"
cp -p "$certificate" "$work/good.pem"; lasts -1; run up < /dev/null
expect "an expired one, without the key: up refuses, and what runs is left alone" "1 $running $current" "$rc $(started app) $(served)"
contains "  and says why" "could not be renewed" "$out"
cp -p "$work/good.pem" "$certificate"

echo "== another authority"
run up < /dev/null
cp "$dir/ca.pem" "$work/first-ca.pem"; current="$(served)"; running="$(started app)"
in_guide "$(guide 'cert replace')"
echo "$out"
expect "it is made beside the first, and nothing else changes" "0 2 $current $running" "$rc $(grep -c BEGIN "$dir/ca.pem") $(served) $(started app)"
give "$dir/ca.pem" ca.pem
in_vm "set -e; cd /root; $(guide 'fleet-agent install --ca-file')"
expect "the guide's command gives the agent both" "0 2" "$rc $(vm 'grep -c BEGIN /etc/fleet-agent/ca.pem')"
heartbeat "  and it goes on with the first"
in_terminal no "$dir/fleet cert switch"
expect "a person who does not agree changes nothing" "1 $current" "$rc $(served)"
mv "$dir/authority/next/ca.key" /media/usb/next.key
in_terminal switch "$dir/fleet cert switch"
expect "without the new authority's key nothing changes, and it says how to give it" "1 $current 1" "$rc $(served) $(grep -c -e 'cert switch --authority-key FILE' <<< "$out")"
in_terminal switch "$dir/fleet cert switch --authority-key /media/usb/next.key"
echo "$out"
expect "one who does: the server has a certificate of the new one" "0 $(made) other 200 000" "$rc $(served) $([ "$(made)" != "$current" ] && echo other) $(verified "$dir/ca.pem") $(verified "$work/first-ca.pem")"
heartbeat "the agent goes over with it"
give "$work/first-ca.pem" first-ca.pem
in_vm "cp /etc/fleet-agent/ca.pem /root/both.pem; fleet-agent install --ca-file /root/first-ca.pem"
expect "with the first authority alone it refuses the server" 3 "$rc"
contains "  because the certificate is not of that one" "$untrusted" "$out"
give "$dir/ca.pem" ca.pem
in_vm "set -e; cd /root; $(guide 'fleet-agent install --ca-file')"
expect "and with the new one alone" "0 1" "$rc $(vm 'grep -c BEGIN /etc/fleet-agent/ca.pem')"
heartbeat "  it goes on"
expect "the same host all along" 1 "$(psql -c 'SELECT count(*) FROM hosts')"

echo "== the server is lost, and rebuilt from the guide's copy"
in_guide "$(guide 'tar -cf')"
current="$(served)"
docker compose -p fleet-security stop > /dev/null 2>&1; mv "$dir" "$work/lost"
bash "$repo/ops/compose/package.sh" "$dir" "$(sed -n 's/^FLEET_SERVER_IMAGE=//p' "$work/lost/images.env")" > /dev/null
in_guide "$(guide 'tar --numeric-owner -xpf')"
echo "$out"
expect "the same certificate and authority" "0 $current same" "$rc $(served) $(cmp -s "$dir/ca.pem" "$work/lost/ca.pem" && echo same)"
heartbeat "the agent goes on" # the database's volume is still there
run cert renew --now --authority-key /media/usb/next.key < /dev/null
expect "and it can be renewed" "0 $(made) other" "$rc $(served) $([ "$(made)" != "$current" ] && echo other)"

echo "== Docker restarts the server while the certificate is being replaced"
current="$(served)"
{ openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 2> /dev/null; cat "$dir/secrets/tls_key.pem"; } > "$work/two-keys"
install -o 72310 -g 72310 -m 0400 "$work/two-keys" "$dir/secrets/tls_key.pem"
docker restart fleet-security-app-1 > /dev/null
for _ in $(seq 1 60); do [ "$(verified "$dir/ca.pem")" = 200 ] && break; sleep 2; done
expect "with the new and the old key in the file it starts, with the old certificate" "200 $current" "$(verified "$dir/ca.pem") $(served)"
expect "  (the running server's file has two)" 2 "$(docker exec fleet-security-app-1 grep -c BEGIN /run/secrets/tls_key)"

echo "== the machine restarts"
systemctl restart docker
for _ in $(seq 1 60); do [ "$(verified "$dir/ca.pem")" = 200 ] && break; sleep 3; done
heartbeat "the agent finds the server again"

exit "$failed"
