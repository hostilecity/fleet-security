# SELF-HOST: install the server anywhere with Docker Compose

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md). Decisions and the reasons: [ADR 0049](../../decisions/0049-self-hosted-install.md).

**Approval.** The owner accepted ADR 0049 on 2026-12-28, with public images on `ghcr.io/hostilecity`, Compose as the supported install, and an internal authority. Slice 6 changes pages, so its mockup is approved first.

The current deployment (`cd.yml`, `ops/deploy/`) is not changed by any slice.

## Slice 1: start from nothing

- `ops/compose/`: `compose.yaml`, `fleet.env.example`, `fleet` (bash, checked by shellcheck). The PostgreSQL set-up script creates the role `cmdb` (`NOSUPERUSER NOCREATEROLE CREATEDB`, for the restore drill) and the four `cmdb_production*` databases.
- Compose project `fleet-security`, with its own volumes. The included database is a Compose profile; without it, `app` and `jobs` do not wait for a `postgres` service.
- `FLEET_BIND_ADDRESS` is required: an IPv4 address that is private, loopback or shared (100.64.0.0/10). IPv6 is refused for now (ADR 0049, section 3). Published as `address:443`, to the app's 3443.
- **Secrets:** one file each in `secrets/`, mode 0400, owned by the user of the container that reads it. Compose mounts them. Its file-based secrets ignore `uid` and `mode`, so the host file must be right. The containers do not run as uid 1000 or 999 ("As built"). `bin/docker-entrypoint` reads `NAME_FILE` into `NAME` for a fixed list and stops when both are set. `docker exec` bypasses the entrypoint, so `fleet` runs every `bin/rails` command through it.
- `jobs` gets no TLS file. `app` and `jobs` never get the superuser's password.
- The server requires `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` at boot. `init` asks for the secret without showing it.
- `FLEET_RELEASE_KEY_CURRENT` and `_NEXT` are filled in from `agent/release-keys/` when the archive is built, so agent releases can be imported at once.
- The audit guard runs as a one-off container of the PostgreSQL image, with the connection options `ops/postgres/audit-guard.sql` asks for, after the first migration and after a restore.
- An external database uses `PGHOST`, `PGPORT`, `PGSSLMODE=verify-full` and `PGSSLROOTCERT`. A pooler or replica stays with [scaling.md](../../operations/scaling.md).
- Measure memory with an Ubuntu triage import running, and correct the 2 cores and 4 GB if needed.
- `docs/operations/self-host.md`, linked from the README. `configuration.md` names the settings that differ.

### As built (slice 1)

`ops/compose/` holds `compose.yaml`, `fleet` (`init`, `up`, `admin`), `fleet.env.example`, two SQL files and `package.sh`. Guide: [self-host.md](../../operations/self-host.md). What differs from the text above, or adds to it:

- **`fleet` runs as root,** since it gives each secret to its container's user. `secrets/` is mode 0700 and belongs to root.
- **The containers run as uid 72310 (server) and 72311 (PostgreSQL),** outside the ranges that Debian, Ubuntu and systemd give out. A process on the machine with a container's uid can read that container's settings and files through `/proc`, whatever the rights on `secrets/` (found in the review of #643). With the images' usual 1000 and 999 that would be the machine's first account and a service's. `fleet` refuses a machine where an account or a range in `/etc/subuid` has either number. **What remains:** root, whoever may use Docker, and an account that gets the number later or that a directory service does not list. The server's image takes the number as a build argument, `APP_UID`. Its default stays 1000, for today's deployment and its volumes, so slice 4 publishes an image built with 72310. `fleet` refuses one with another.
- **The release archive's directory is made by `package.sh`** from a checkout, with an image built on the machine. Slice 4 builds it instead. `images.env` holds both images by digest, and `fleet` refuses any other form.
- **`fleet up` sets up the included database itself,** with `setup-database.sql`, and not the PostgreSQL image's own set-up folder: that runs once only, so an interrupted first start would stay half done. The app's password goes to `psql` on standard input. An existing role keeps its password, so a second directory with other secrets is refused and does not take the database over.
- **The audit guard runs in the PostgreSQL container,** over its socket, and not in a container of its own. So no other container ever gets the superuser's password. It runs at each `up`, after the app and the jobs.
- **PostgreSQL runs as its own user from the start,** so it needs no capability. Its network leads nowhere.
- **One database check for both kinds,** `check-database.sql`, as the app's role: superuser or able to become one, missing databases, and whether a server has set it up before.
- **Another encryption key over existing data is refused,** by `bin/rails encryption:check` in a container of its own, before the server is started or changed. The database keeps an HMAC under a key derived for this alone, in Rails' own `ar_internal_metadata`, so no migration is needed and every dump carries it. The key must also read every stored secret: the second factors, the half-finished set-ups of sessions that have not ended, and the alert destinations' addresses and signing secrets (`EncryptionKeyCheck::ENCRYPTED`, one list, whose spec fails when an encrypted column is missing from it). If it reads all, a missing or different value is written. If it reads only some, they were made with two keys, and nothing is started or written. Only `fleet` asks: the boot does not. `up --new-encryption-key` is the way out when the key is lost for good. It needs a terminal, refuses when the key is right, names everything that is lost, with how many, and waits for a typed word. Then it stops the server, since that still has the old key, removes every second factor and half-finished set-up, and writes an audit entry for each person and one for the key (`second_factor.encryption_key_replaced`). Alert destinations stay with their names and rules, but cannot be read: a person makes them again, moves their rules, and deletes the old ones. They alone do not stop a later `up`, which says how many are left.
- **A database password arrives byte for byte:** `database.yml` passes it on in base64, since YAML gives a meaning to some signs and shows the text in its errors.
- **The certificate check is `bin/tls-check`** in the server's image, in a container without a network. It adds two checks that the boot does not make: valid today, and the dashboard's name. The boot itself is unchanged.
- **A certificate that fails in `init`** is asked for again, there or in the next run. The failed pair stays until another is given.
- **IPv4 only.** See ADR 0049, section 3.
- **Container logs** are kept to 100 MB each.
- **`compose.yaml` cannot be started without `fleet`:** the values it needs have no default. A label made from the times of the files in `secrets/` makes `up` restart the containers for a renewed certificate.
- **`fleet.env`** takes plain values only, and refuses secrets, `PG*`, `RAILS_ENV` and connection URLs. So a feed token (`FLEET_ADVISORY_FEED_TOKEN`), Sentry's address and the scaling guide's connection URLs cannot be used on such a server yet.
- **Measured** on a GitHub runner (4 cores, 16 GB), without hosts: about 25 seconds from `init` to a running server. With Ubuntu's real advisories and triage being imported, the containers used at most 711 MiB together, without file cache and PostgreSQL's 128 MB of shared memory: `jobs` 550, `app` 238, `postgres` 47, not all at the same moment. Images take about 800 MB of disk and the imported data 260 MB. So 2 cores and 4 GB stay the starting point. A machine that small was not tried.
- **Deploy CI follows the guide:** it takes the commands of steps 1 to 3, the renewal, the firewall rule and the audit guard from `self-host.md` and runs them.
- Run for real with Docker 28.0 and Compose 2.38. `fleet` accepts Compose from 2.24 on, the features' own minimum, which was not tried.
- The first administrator is let in once. The answer is kept in a file until `up` has used it.

**Not built here:** the backup location question (slice 5), the agent on a VM of the tests below, and load testing.

## Slice 2: internal authority

- `fleet cert init | renew | reload | show`. OpenSSL runs in a one-off container of the app's image, without a network. Only it mounts `ca.key`.
- Authority: P-256, 10 years, `CA:TRUE, pathlen:0`, critical `nameConstraints` with the two names. Certificate: 397 days, both names, `serverAuth`.
- `reload` restarts `app`: Puma reads the certificate at start.
- Changing a hostname needs a new authority, because of the constraint. `cert init` says so and does not overwrite.

### As built (slice 2)

`server/bin/tls-authority` and `server/lib/tls/authority.rb` do the work, in the service `authority` of `compose.yaml`. `fleet` keeps the files. Guide: [An authority of its own](../../operations/self-host.md#an-authority-of-its-own). What differs from the text above, or adds to it:

- **Ruby's OpenSSL, not the `openssl` program,** so that specs run the same code.
- **The key is not mounted.** It goes to the container on standard input, so it is in no container's files or settings, and can come from any path (`--authority-key FILE`). New files come back through one directory, `authority/.new`, which `fleet` then renames. The container has no network and no capability. It runs as root, so that the authority's files belong to root from the start and the services' user cannot read them.
- **The limit** also covers names below the two (RFC 5280 gives no way to leave them out), excludes every IP address, and `extendedKeyUsage` is `serverAuth` only. Both names are always in the certificate, also behind a proxy.
- **Files:** `authority/current/` and `authority/next/` with `ca.pem` and `ca.key` each, and `ca.pem` in the main directory, which holds the certificates of both and is what agents get.
- **Whose certificate is in use is never written down.** Its signature says it. `up` renews only one that the authority signed, so a given one is never replaced.
- **More commands:** `cert replace` makes the second authority beside the first, and `cert switch` goes over to it, in a terminal and after a typed word. On a server with a given certificate, `cert init` makes the authority as the second one, and the same `cert switch` takes it into use. `cert renew --now` renews before it is due. `cert renew` alone does nothing until then, so a timer can run it.
- **Interrupted at any moment,** the next `up`, `init`, `admin` or `cert` finishes what was decided and removes what was not. Each step is one renaming of a complete directory. The certificate and its key are two files, so while they are replaced the key's file holds the new and the old key, and the entrypoint takes the one that belongs to the certificate (`bin/tls-matching-key`). Everything is on the disk before the first of them changes. So Docker can restart the server at any moment, and a full disk changes nothing.
- **A renewal that is due and fails** (key missing or another one, clock not synchronised, anything else) stops nothing while the certificate is valid: `up` goes on, and says at its end how many days are left. `cert renew` fails instead, so that a timer reports it. After the end `up` refuses, and leaves what runs alone. `up` also always says when the renewal begins, and whether the key is there.
- **Clock:** nothing is signed while `timedatectl` says that synchronisation is on and not reached, nor by a clock earlier than the server's image or the authority. A clock that is ahead without that cannot be noticed here. What it makes is refused once the clock is right. The way out is `cert renew --now` for a certificate, and `cert replace` and `cert switch` when the authority itself was made then. `fleet` says which. Comparing with an outside clock is the doctor's (slice 3). Certificates start one hour in the past.
- **`reload`** checks the certificate, the database and the encryption key, then restarts `app` only.
- **Near the authority's end** a certificate never outlasts it. From 457 days before, `up` asks to replace it.
- **What must be kept** is `fleet.env`, `secrets/` and `authority/`. A certificate names its authority, so `up` and `cert` say at once when that authority's files are missing here, and not only when it is due. They also say when a given certificate has 60 days or less left.
- **Advice is tested:** `compose-fleet-test.sh` brings about each state in which `fleet` names another command, and runs that command.
- **A running agent reads `ca_file` only when it starts,** and `fleet-agent install --ca-file` with a changed file does not restart it (found in CI with release 0.3.0). So the guide restarts it, and `cert replace` says so. The agent's own fix is #674.
- **In CI** the agent is the published release 0.3.0, on the Debian 13 VM of the agent's own VM tests.

**Tried for the ADR** with an existing agent build and OpenSSL 3.0: inside the constraint the agent connects; outside it `NameConstraintViolation`; without `ca_file` `UnknownIssuer`. curl also refuses the one outside.

## Slice 3: doctor

- The machine's checks are in `fleet`, the server's in `bin/rails doctor`. One line format, and `--json` for tools.
- Exit 0: all checked and ok. 1: a problem. 2: nothing wrong found, but something was not checked.
- Checks reuse the boot's own validations rather than repeat them.
- `ServerTls` checks only the agent hostname. The doctor also checks the dashboard's, unless a proxy is configured in front of it.

## Slice 4: releases

- `server-release.yml`: manual, `main` only, version input, tag `server-v<version>`, environment `server-release`. Actions pinned by commit, as in `agent-release.yml`. Build and publish are separate jobs; only publish may write packages and sign.
- Leave `config/credentials.yml.enc` out of the published image, and check that the app boots without it.
- The archive's manifest lists version, commit, image digests, image IDs (for offline loading) and the newest migration of each database.
- Tag ruleset for `server-v*`, as for `agent-v*`. `docs/releases.md` gains the steps, and says that a new GitHub package starts private.
- Weekly workflow: scan the newest published image, and fail on fixable high or critical findings.

## Slice 5: backup, restore, upgrade, rollback

- `backup.sh` and `restore.sh` are used unchanged. `docker.sh` is not: it names today's container and volume. The `backup` service writes the status file to the storage volume last.
- One lock for backup, restore, upgrade and rollback. An unfinished restore blocks the others, as today.
- `fleet upgrade` keeps the previous archive's files for `rollback`.
- An upgrade that needs a step of its own ([upgrades.md](../../operations/upgrades.md)) stops with that text and the Compose form of the command.

## Slice 6: pages that assume Cloudflare

- The install page adds `--cacert` and `--ca-file` when the server's certificate comes from a private authority. Today it does so only for the roots compiled into the agent.
- Settings names the right way to renew. The privacy page mentions Cloudflare only where it is used.

## Rules and edge cases

- Defaults are safe: no default password, no public agent API, secrets generated on first start.
- `init` run twice changes nothing. Interrupted, it continues.
- Secrets missing and data present: stop, name the missing file, and point to the copy the administrator made.
- Docker's published ports bypass `ufw`. The guide gives the `DOCKER-USER` rule.
- A failed upgrade leaves the previous archive, the backup and a printed next step.
- Nothing prints a secret, on failure either.

## Tests

- The list in ADR 0049, as a second job of Deploy CI beside the image check, required by its gate. It never runs on the self-hosted runner.
- The agent runs on a Debian 13 VM, as in the agent VM tests, installed with the real installer and `--ca-file`.
- Until slice 4 the job builds the image itself. From then on, upgrade tests start from the published previous release.

## Open questions

- None. Questions 1, 2 and 3 of ADR 0049 were answered yes (owner, 2026-12-28).
