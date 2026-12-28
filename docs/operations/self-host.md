# Install the server with Docker Compose

For an organisation that installs Fleet Security on its own machine, without GitHub Actions and without Cloudflare ([ADR 0049](../decisions/0049-self-hosted-install.md)). The owner's own server is deployed another way: [install-server.md](install-server.md).

**This is the first part.** It installs and starts a server. Not here yet: published images (you build the image, step 1), an authority of its own for the certificate, a check-up command, and backup, upgrade and rollback. **Do not keep data you need on it before backups exist.** Until then `/health` answers `503` with `"backup":"failing"`, which is right.

| Name below | What it is |
|---|---|
| `fleet.example.com` | The dashboard's hostname |
| `agent.fleet.example.com` | The hostname the agents connect to |
| `10.20.0.10` | The server's private address. Both names lead to it |

## What you need

- **A Linux machine** on x86-64 with Docker and its Compose plugin, 2.24 or later (tested with 2.38). 2 cores and 4 GB of memory are a starting point. Rootless Docker, remapped users and Podman are not supported: they can hide the agents' addresses, which the limits on failed sign-ins need.
- **Two hostnames** that lead to one private address of that machine, on your network and VPN only.
- **One certificate for both names**, with its chain and its key, as PEM files. From your own authority, or a publicly trusted one. If a proxy or tunnel with its own certificate serves the dashboard, the agents' name is enough: set `FLEET_DASHBOARD_BEHIND_PROXY=true` in `fleet.env`.
- **A Google OAuth client** of type web application, with the redirect address `https://fleet.example.com/auth/google_oauth2/callback`. Sign-in means Google for now, and Google accepts only names under a public domain: `fleet.example.com` works, `fleet.example.lan` does not. The name need not be reachable from the internet.
- **PostgreSQL**, only if you bring your own (below).

Whoever may use Docker on this machine is root on it, and above every control here. Keep other people's accounts off it.

## 1. Build the image and the directory

On the server, from a checkout of this repository. This step goes away when images are published.

```sh
image="$(docker build -q --target app --build-context api=docs/api --build-context trust=agent/trust --build-context release-keys=agent/release-keys server)"
sudo bash ops/compose/package.sh /opt/fleet-security "$image"
```

`/opt/fleet-security` then holds all that is needed. `images.env` names both images by their digest, so what runs cannot change unnoticed.

## 2. Answer the questions

```sh
cd /opt/fleet-security
sudo ./fleet init
```

It asks for the names, the address, the sign-in client, the database, the certificate and the first administrator, and checks each answer. It starts nothing. Interrupted, it goes on where it was. Run again, it asks only for what is missing.

- **Settings** are in `fleet.env`. Any other setting of [configuration.md](configuration.md) may be added there, unless it is a secret.
- **Secrets** are files in `secrets/`. `init` makes the session key, the encryption key and the database passwords. It never replaces one.

**Copy `secrets/` to a safe place away from the server now.** No backup will hold it. Without the encryption key a restored database makes everyone set up their second factor again.

## 3. Start it

```sh
sudo ./fleet up
```

It checks everything again, starts the database, the server and its background jobs, and lets the first administrator in. Open `https://fleet.example.com` and sign in. To let in someone else: `sudo ./fleet admin second@example.com`.

Then install agents ([install-agent.md](install-agent.md)). **If your authority is not publicly trusted,** each machine needs its certificate, given to the installer with `--ca-file`. Bring that file there with your own tools, never from this server: the machine cannot know yet that it is the right server. The dashboard's install commands leave the option out for now, so add it, and give `curl` the same file with `--cacert`.

## Keep the agent API private

Both names are served on one address and port, and only the name a client asks for keeps them apart. **Whoever can reach the port can try the agent API.** That is why `fleet` refuses a public address and "all addresses".

- `fleet` cannot see a router or a cloud network that forwards a public address to this one. Check that yourself.
- To reach the dashboard from outside, put a proxy, VPN or tunnel in front that forwards the dashboard's name only. Leave `FLEET_TRUSTED_PROXIES` unset unless [configuration.md](configuration.md#hostnames) says you need it.
- **`ufw` and `firewalld` do not limit a port that Docker publishes.** To let in only your own networks, use Docker's chain, and make the rule permanent the way your distribution does. For the network card `eth0`:

  ```sh
  iptables -I DOCKER-USER -i eth0 -p tcp -m conntrack --ctorigdstport 443 --ctdir ORIGINAL ! -s 10.20.0.0/16 -j DROP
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

After the first `./fleet up`, its administrator installs the audit log's guard once, with `audit-guard.sql` from this directory: [install-server.md](install-server.md#the-audit-logs-guard-once-as-the-postgresql-superuser) says how and why. Until then `/health` says that it is missing. With the included PostgreSQL, `./fleet up` does this itself.

## Afterwards

| To | Do |
|---|---|
| Change a setting | Edit `fleet.env`, then `sudo ./fleet up` |
| Renew the certificate | `sudo install -o 1000 -g 1000 -m 0400 new.pem secrets/tls_certificate.pem`, the same for `secrets/tls_key.pem`, then `sudo ./fleet up`. A bad one is refused, and the running server keeps the old one until it restarts: put a good file there before that |
| See what runs, or a log | `docker compose -p fleet-security ps`, `docker compose -p fleet-security logs app` |
| Read `/health` | `docker exec fleet-security-app-1 curl -s http://localhost:3000/health` |
| Run a command from another guide | Where it says `docker exec fleet-cmdb bin/rails …`, use `docker exec fleet-security-app-1 bin/docker-entrypoint bin/rails …`. The part in the middle reads the secrets |
| Stop it | `docker compose -p fleet-security stop`. `sudo ./fleet up` starts it again |
| Remove it with all its data | `docker compose -p fleet-security down -v`, then delete the directory |

## When it refuses

`fleet` stops at the first problem and says what to do. The ones that need care:

- **A secret is missing.** On a server that has run before, put your copy of `secrets/` back. Do not make a new encryption key: every second factor would be useless.
- **"There is a database from before".** An earlier installation left its data in the Docker volume `fleet-security_postgres`. Use that installation's `secrets/`, or remove the volume if you mean to start over.
- **"This machine has a container fleet-cmdb".** GitHub Actions deploys a server to this machine. Use another one.
- **The role `cmdb` is a superuser.** It could then change the audit log. Someone who was a superuser once may have left more behind: [install-server.md](install-server.md#the-audit-logs-guard-once-as-the-postgresql-superuser).
