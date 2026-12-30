# Install the server with Docker Compose

For an organisation that installs Fleet Security on its own machine, without GitHub Actions and without Cloudflare ([ADR 0049](../decisions/0049-self-hosted-install.md)). The owner's own server is deployed another way: [install-server.md](install-server.md).

**This is the first part.** It installs and starts a server. Not here yet: published images (you build the image, step 1), a check-up command, and backup, upgrade and rollback. **Do not keep data you need on it before backups exist.** Until then `/health` answers `503` with `"backup":"failing"`, which is right.

| Name below | What it is |
|---|---|
| `fleet.example.com` | The dashboard's hostname |
| `agent.fleet.example.com` | The hostname the agents connect to |
| `10.20.0.10` | The server's private address. Both names lead to it |

## What you need

- **A Linux machine** on x86-64 with Docker, its Compose plugin 2.24 or later (tested with 2.38), and `git` for step 1. 2 cores and 4 GB of memory are a starting point. Rootless Docker, remapped users and Podman are not supported: they can hide the agents' addresses, which the limits on failed sign-ins need.
- **Two hostnames** that lead to one private IPv4 address of that machine, on your network and VPN only. **IPv6 does not work yet:** the server would see one address for all agents, so one client's failed sign-ins would lock out the rest. `fleet` refuses it.
- **One certificate for both names**, in one of two ways:
  - **Given:** yours, with its chain and its key, as PEM files. From your own authority, or a publicly trusted one. If a proxy or tunnel with its own certificate serves the dashboard, the agents' name is enough: answer `true` when `init` asks.
  - **Internal:** you have none. `init` makes an authority that can sign for this server only, and a certificate from it. Every machine with an agent, and every browser that opens the dashboard, then needs one file ([below](#an-authority-of-its-own)).
- **A Google OAuth client** of type web application, with the redirect address `https://fleet.example.com/auth/google_oauth2/callback`. Sign-in means Google for now, and Google accepts only names under a public domain: `fleet.example.com` works, `fleet.example.lan` does not. The name need not be reachable from the internet.
- **PostgreSQL**, only if you bring your own (below).

**Who can read the secrets on this machine:** root, and whoever may use Docker, which amounts to root. Keep other people out of the `docker` group. The containers run as the user numbers 72310 and 72311. An account with one of these numbers could read the secrets from the running processes, whatever the files' rights are, so `fleet` refuses to start when it finds one. It cannot see an account that is made later, or one that a directory service does not list. Do not give out these two numbers.

## 1. Build the image and the directory

On the server. This step goes away when images are published.

```sh
git clone https://github.com/hostilecity/fleet-security.git
cd fleet-security
sudo bash ops/compose/package.sh /opt/fleet-security
```

It builds the server's image, which takes a few minutes, and fetches PostgreSQL's.

`/opt/fleet-security` then holds all that is needed. `images.env` names both images by their digest, so what runs cannot change unnoticed.

## 2. Answer the questions

```sh
cd /opt/fleet-security
sudo ./fleet init
```

It asks for the names, the address, the sign-in client, the database, the certificate and the first administrator, and checks each answer. It starts nothing. Interrupted, it goes on where it was. Run again, it asks only for what is missing. A certificate that does not pass is asked for again: give another, or stop and come back later.

- **Settings** are in `fleet.env`. Any other setting of [configuration.md](configuration.md) may be added there, unless it is a secret. Two do not work here yet: `FLEET_ALERTS_CA_FILE`, since `compose.yaml` gives the container no such file, and `FLEET_LOAD_TEST`, since it needs a container that this installation does not have.
- **Secrets** are files in `secrets/`. `init` makes the session key, the encryption key and the database passwords. It never replaces one. `smtp_password` stays empty unless you want [alerts by email](#alerts-by-email).

With an internal certificate, `init` ends with more to do before the first agent, and there is [more to copy](#what-to-keep).

**Copy `secrets/` to a safe place away from the server now.** No backup will hold it. Without the encryption key a restored database makes everyone set up their second factor again, and every alert destination has to be made again.

## 3. Start it

```sh
sudo ./fleet up
```

It checks everything again, starts the database, the server and its background jobs, and lets the first administrator in. Open `https://fleet.example.com` and sign in. To let in someone else: `sudo ./fleet admin second@example.com`.

If you mistyped the first administrator's address, **remove it at once:** whoever owns that address can sign in. Then let in the right one with `./fleet admin`.

```sh
sudo docker exec fleet-security-app-1 bin/docker-entrypoint bin/rails operators:disallow EMAIL=mistyped@example.com
```

Then install agents ([install-agent.md](install-agent.md)). **If your authority is not publicly trusted, or is this server's own,** each machine needs its certificate, given to the installer with `--ca-file`. Bring that file there with your own tools, never by a download from this server: the machine cannot know yet that it is the right server. The dashboard's install commands leave the option out for now, so add it, and give `curl` the same file with `--cacert`.

## An authority of its own

Only if you answered `internal`. `fleet` made two things:

| File | What it is | Where it belongs |
|---|---|---|
| `ca.pem` | The authority's certificate. No secret | On every machine with an agent, and in every browser that opens the dashboard directly |
| `authority/current/ca.key` | Its key. **Whoever has it can pose as this server** | In a safe place away from the server. It is needed only to renew the certificate |

The authority can sign for your two hostnames, for names below them, and for nothing else. So a stolen key cannot be used against people who trust `ca.pem` anywhere but here. **If your dashboard has a short name such as `example.com`, "below them" is every name of your organisation.** Take a longer one, or bring a certificate. No running service can read the key.

**Before the first agent,** take `ca.pem` to each machine with your own tools (your provisioning tool, or `scp` from your workstation), and compare it there with what `init` showed. `sudo ./fleet cert show` shows it again.

```sh
sha256sum ca.pem
```

Then install the agent as [install-agent.md](install-agent.md) says, with that file:

```sh
sudo ./fleet-agent install --server https://agent.fleet.example.com --ca-file ca.pem
```

### What to keep

Three things, away from the server: `fleet.env`, `secrets/` and `authority/`. From `authority/`, both `current/ca.pem` and `current/ca.key` are needed: without either of them the certificate cannot be renewed, and the authority has to be replaced on every machine. Copy them **before you move the key away,** and again after you have replaced the authority. This copy opens everything, so keep it in a safe, for example on a USB stick, and make a second one:

```sh
sudo sh -c 'umask 077 && tar -cf /media/usb/fleet-security.tar -C /opt/fleet-security fleet.env secrets authority'
```

Then move the key away:

```sh
sudo mv authority/current/ca.key /media/usb/ca.key
```

**To rebuild the server from it,** do [step 1](#1-build-the-image-and-the-directory) on the new machine, but not `init`. Then:

```sh
sudo tar --numeric-owner -xpf /media/usb/fleet-security.tar -C /opt/fleet-security
sudo ./fleet up
```

The server has the same certificate and authority, so agents and browsers trust it as before. If its address changed, correct `FLEET_BIND_ADDRESS` in `fleet.env` first. This brings back no data: with an empty database, let yourself in with `./fleet admin`, and enroll every machine again.

### Renew it

The certificate lasts 397 days, and can be renewed from 60 days before its end. The agents need nothing new for this. `./fleet up` does it when it is due, and always says when that will be. To renew it without running `up`:

- **With the key elsewhere,** put a date in your calendar and run:

  ```sh
  sudo ./fleet cert renew --authority-key /media/usb/ca.key
  ```
- **With the key left on the server,** a weekly job can do it. It does nothing and says nothing until the certificate is due, then restarts the server, which is away for about half a minute. If it cannot renew it fails, and cron sends its text by mail if mail is set up:

  ```sh
  echo '17 4 * * 1 root /opt/fleet-security/fleet cert renew' | sudo tee /etc/cron.d/fleet-certificate
  ```

If it cannot be renewed, the server keeps running with the present certificate until that ends. After that no agent reaches it, until you renew it.

### Replace it

Do this when the key was lost or may be in other hands, when a hostname changes, or when `fleet` says that the authority is near its end (it lasts 10 years; agents do not notice that end by themselves, and only a new `ca.pem` stops them trusting it).

1. **Make a second authority.** The server keeps its certificate. `ca.pem` now holds both.

   ```sh
   sudo ./fleet cert replace
   ```
2. **Bring the new `ca.pem` to every machine,** and let the agent take it. It keeps its enrollment. **The restart is needed:** the installer alone does not make a running agent read the file again.

   ```sh
   sudo fleet-agent install --ca-file ca.pem
   sudo systemctl restart fleet-agent
   ```
3. **Go over to the new one.** This asks first. **An agent that has no new `ca.pem` loses the server at this moment,** until you do step 2 there. The old key is removed from the server.

   ```sh
   sudo ./fleet cert switch
   ```

   It needs the new authority's key, `authority/next/ca.key`, so leave that there until now. If you moved it away: `sudo ./fleet cert switch --authority-key /media/usb/next.key`.
4. **Bring `ca.pem` to every machine once more, and restart the agent,** as in step 2. It now holds the new authority only. Do it at once if the old key may be in other hands: until both are done, the agent trusts that one too. Then [copy what to keep](#what-to-keep) again, and move the new key away.

If you change your mind before step 3, delete `authority/next`.

**If a hostname changes,** change it in `fleet.env` first. `./fleet up` refuses it until step 3 is done, and the running server keeps its old names until then. Run `sudo ./fleet up` after step 3. **A new name for the agents cuts off every agent at step 3, also those that have the new `ca.pem`:** the server no longer answers to the old name. Each machine has to be enrolled again, with your approval in the dashboard:

```sh
sudo fleet-agent install --reenroll --server https://new-agent-name.example.com --ca-file ca.pem
```

**From a given certificate to an authority of its own:** `sudo ./fleet cert init` makes it and changes nothing else. Go on with step 2. If your agents already trust an authority of yours through a `ca_file`, they need one file with both, so add `ca.pem` to it.

## Keep the agent API private

Both names are served on one address and port, and only the name a client asks for keeps them apart. **Whoever can reach the port can try the agent API.** That is why `fleet` refuses a public address and "all addresses".

- `fleet` cannot see a router or a cloud network that forwards a public address to this one. Check that yourself.
- To reach the dashboard from outside, put a proxy, VPN or tunnel in front that forwards the dashboard's name only. Leave `FLEET_TRUSTED_PROXIES` unset unless [configuration.md](configuration.md#hostnames) says you need it.
- **`ufw` and `firewalld` do not limit a port that Docker publishes.** To let in only your own networks, use Docker's chain, and make the rule permanent the way your distribution does. For the network card `eth0`:

  ```sh
  sudo iptables -I DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 443 --ctdir ORIGINAL ! -s 10.20.0.0/16 -j DROP
  ```

## Your own PostgreSQL

Choose `external` in `init`. The database server needs, before that:

- the role `cmdb`, which is not a superuser and cannot become one, and the databases `cmdb_production`, `cmdb_production_cache`, `cmdb_production_queue` and `cmdb_production_cable`, owned by it:

  ```sql
  CREATE ROLE cmdb LOGIN NOSUPERUSER NOCREATEROLE PASSWORD '…';
  CREATE DATABASE cmdb_production OWNER cmdb;
  CREATE DATABASE cmdb_production_cache OWNER cmdb;
  CREATE DATABASE cmdb_production_queue OWNER cmdb;
  CREATE DATABASE cmdb_production_cable OWNER cmdb;
  ```
- TLS, with a certificate for the name you give. The server always checks it, and that cannot be turned off.

The password may have any signs. After the first `./fleet up`, the database's administrator installs the audit log's guard once, as a superuser, with two files from this directory. The first only looks, and should end with "no sign that cmdb is or was a superuser". With PostgreSQL 17 or later:

```sh
export PGOPTIONS='-c event_triggers=off -c search_path=pg_catalog,pg_temp -c role=none -c client_min_messages=warning'
psql -X -At -v ON_ERROR_STOP=1 -h db-01.example.lan -U postgres -d postgres -f audit-guard-precheck.sql
psql -X -v ON_ERROR_STOP=1 -h db-01.example.lan -U postgres -d cmdb_production -f audit-guard.sql
```

With PostgreSQL 16, leave `-c event_triggers=off` out. Until this is done, `/health` shows `"audit_guard":"warning"`. Why it is needed, and what to do if the first file finds something: [install-server.md](install-server.md#the-audit-logs-guard-once-as-the-postgresql-superuser). With the included PostgreSQL, `./fleet up` does all this itself.

## Afterwards

| To | Do |
|---|---|
| Change a setting | Edit `fleet.env`, then `sudo ./fleet up` |
| Renew the certificate | Below |
| See what runs, or a log | `sudo docker compose -p fleet-security ps`, `sudo docker compose -p fleet-security logs app` |
| Read `/health` | `sudo docker exec fleet-security-app-1 curl -s http://localhost:3000/health` |
| Run a command from another guide | Where it says `docker exec fleet-cmdb bin/rails …`, use `sudo docker exec fleet-security-app-1 bin/docker-entrypoint bin/rails …`. The part in the middle reads the secrets |
| Stop it | `sudo docker compose -p fleet-security stop`. `sudo ./fleet up` starts it again |
| Remove it with all its data | `sudo docker compose -p fleet-security down -v`, then delete the directory |

**Renew a certificate you gave** in `/opt/fleet-security`, with the new files' paths. One of an internal authority: [above](#renew-it).

```sh
sudo install -o 72310 -g 72310 -m 0400 /root/new.pem secrets/tls_certificate.pem
sudo install -o 72310 -g 72310 -m 0400 /root/new.key secrets/tls_key.pem
sudo ./fleet cert reload
```

It checks the files, then restarts the server and nothing else. If another authority signed the new one, every agent needs that authority's file first.

A bad one is refused, and the running server keeps the old one until it restarts, so put a good one there before that. `sudo ./fleet init` then asks for both files again.

## Alerts by email

Only if you want them ([alerts.md](alerts.md#email)). Add the mail server to `fleet.env`:

```text
FLEET_SMTP_HOST=mail.example.com
FLEET_SMTP_FROM=fleet@example.com
FLEET_SMTP_USERNAME=fleet
```

Then type its password into `secrets/smtp_password`, press Enter, and start the server again:

```sh
sudo sh -c 'stty -echo; IFS= read -r password; stty echo; printf %s "$password" > secrets/smtp_password'
sudo ./fleet up
```

A mail server that asks for no sign-in needs neither the user name nor the password. Its certificate must be from a public authority: `FLEET_ALERTS_CA_FILE` does not work here yet.

## When it refuses

`fleet` stops at the first problem and says what to do. The ones that need care:

- **A secret is missing,** or the encryption key is not the one the database's data was made with. Put your copy of `secrets/` back. Only if the key is lost for good: `sudo ./fleet up --new-encryption-key`, in a terminal. It names everything that is lost with the key, the second factors and the alert destinations, with how many, and does nothing until you type `remove`. It refuses when the key is the right one. It is also the way out when the stored secrets were made with two keys, which `./fleet up` tells you with both numbers. It makes a new key if there is none, and records what it did in the audit log. **Until a person has set up a new second factor, their Google account alone is enough to set one up in their name,** so ask everyone to do it at once. **Alert destinations stay in the list, but no alert reaches them:** add each again, change its rules to the new one, and delete the old one. Until then `./fleet up` says how many are left. **A database that you move here** from an installation whose key was changed once can still have alert destinations of the older key. Delete those before you move it: with them, the right key can be refused. When nothing is encrypted yet but the half-done second factor of a session that has ended, any key is taken as the right one, as with an empty database: nothing usable is lost.
- **"The certificate could not be renewed".** The authority's key is not there, is another one, or the clock is not synchronised. `fleet` says which. While the certificate is valid this stops nothing.
- **"This certificate cannot be renewed".** The authority's files are not on this server, as after a rebuild from `secrets/` alone. [Put your copy of `authority/` back](#what-to-keep). If there is none, `fleet` says how to make another authority.
- **"The certificate is not valid yet".** The machine's clock is wrong now, or it was when the certificate was made. Check `date` first. If it is right: `sudo ./fleet cert renew --now`. If `fleet` says it of the authority, that has to be made anew: [replace it](#replace-it).
- **"The authority can sign for … only".** The hostnames in `fleet.env` were changed. [Replace the authority](#replace-it).
- **An account has the number 72310 or 72311.** Give that account another number, or use another machine.
- **"There is a database from before".** An earlier installation left its data in the Docker volume `fleet-security_postgres`. Use that installation's `secrets/`, or remove the volume if you mean to start over.
- **"This machine has a container fleet-cmdb".** GitHub Actions deploys a server to this machine. Use another one.
- **The role `cmdb` is a superuser.** It could then change the audit log. Someone who was a superuser once may have left more behind: [install-server.md](install-server.md#the-audit-logs-guard-once-as-the-postgresql-superuser).
