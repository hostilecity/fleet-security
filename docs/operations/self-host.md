# Install the server with Docker Compose

For an organisation that installs Fleet Security on its own machine, without GitHub Actions and without Cloudflare ([ADR 0049](../decisions/0049-self-hosted-install.md)). The owner's own server is deployed another way: [install-server.md](install-server.md).

**This is the first part.** It installs and starts a server. Not here yet: published images (you build the image, step 1), an authority of its own for the certificate, a check-up command, and backup, upgrade and rollback. **Do not keep data you need on it before backups exist.** Until then `/health` answers `503` with `"backup":"failing"`, which is right.

| Name below | What it is |
|---|---|
| `fleet.example.com` | The dashboard's hostname |
| `agent.fleet.example.com` | The hostname the agents connect to |
| `10.20.0.10` | The server's private address. Both names lead to it |

## What you need

- **A Linux machine** on x86-64 with Docker, its Compose plugin 2.24 or later (tested with 2.38), and `git` for step 1. 2 cores and 4 GB of memory are a starting point. Rootless Docker, remapped users and Podman are not supported: they can hide the agents' addresses, which the limits on failed sign-ins need.
- **Two hostnames** that lead to one private IPv4 address of that machine, on your network and VPN only. **IPv6 does not work yet:** the server would see one address for all agents, so one client's failed sign-ins would lock out the rest. `fleet` refuses it.
- **One certificate for both names**, with its chain and its key, as PEM files. From your own authority, or a publicly trusted one. If a proxy or tunnel with its own certificate serves the dashboard, the agents' name is enough: answer `true` when `init` asks.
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

Then install agents ([install-agent.md](install-agent.md)). **If your authority is not publicly trusted,** each machine needs its certificate, given to the installer with `--ca-file`. Bring that file there with your own tools, never from this server: the machine cannot know yet that it is the right server. The dashboard's install commands leave the option out for now, so add it, and give `curl` the same file with `--cacert`.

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

**Renew the certificate** in `/opt/fleet-security`, with the new files' paths:

```sh
sudo install -o 72310 -g 72310 -m 0400 /root/new.pem secrets/tls_certificate.pem
sudo install -o 72310 -g 72310 -m 0400 /root/new.key secrets/tls_key.pem
sudo ./fleet up
```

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
- **An account has the number 72310 or 72311.** Give that account another number, or use another machine.
- **"There is a database from before".** An earlier installation left its data in the Docker volume `fleet-security_postgres`. Use that installation's `secrets/`, or remove the volume if you mean to start over.
- **"This machine has a container fleet-cmdb".** GitHub Actions deploys a server to this machine. Use another one.
- **The role `cmdb` is a superuser.** It could then change the audit log. Someone who was a superuser once may have left more behind: [install-server.md](install-server.md#the-audit-logs-guard-once-as-the-postgresql-superuser).
