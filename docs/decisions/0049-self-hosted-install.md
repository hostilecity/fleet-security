# ADR 0049: Install the server anywhere with Docker Compose, from signed images

- Status: Accepted (owner, 2026-12-28: yes to all five questions below)
- Decision issue: [#581](https://github.com/hostilecity/fleet-security/issues/581) (SELF-HOST). It also settles open points of [#573](https://github.com/hostilecity/fleet-security/issues/573) (AGENT-DEPLOY) and [#582](https://github.com/hostilecity/fleet-security/issues/582) (SELF-HOST-AIRGAP)
- Requirements: `FR-6.15`, `FR-1.6`, `FR-S.4`, `NFR-1`, `NFR-2`, `NFR-4`
- Adds a second way to deploy beside [ADR 0023](0023-deploy-with-github-actions.md), and a second source of certificates beside [ADR 0024](0024-cloudflare-origin-ca-for-the-server.md). Both stay in force for the owner's server. [ADR 0005](0005-hosting-tls-deployment.md)'s two hostnames and private agent API apply to both ways

## The owner's answers

Asked with this ADR, and answered on 2026-12-28 as recommended.

| # | Question | Answer |
|---|---|---|
| 1 | Do we publish the server's images publicly, on `ghcr.io/hostilecity`? | Yes |
| 2 | Is Docker Compose, as designed here, the supported install for other organisations, with your own deployment left as it is? | Yes |
| 3 | May the installer create an internal certificate authority for those who bring no certificate? | Yes |
| 4 | Do we leave out an apt repository for the agent? | Yes |
| 5 | Does each organisation sign its own offline bundles, so that we hold no key for them? | Yes |

## Context

The only documented install needs GitHub Actions, a self-hosted runner, an existing PostgreSQL container and Cloudflare. Another organisation has none of these, and wants to be running in 15 minutes.

Most parts exist. The image runs without privileges and serves HTTPS itself. The agent accepts a private authority through `ca_file`. The backup scripts already run in a plain PostgreSQL container. Missing are a server release, a way to start it, and a way to know that it is set up correctly.

## Decision

### 1. What an administrator does

1. Download `fleet-security-server-1.0.0.tar.gz` from the GitHub release and check it (section 7).
2. Run `./fleet init`. It asks for the two hostnames, the address to listen on, the certificate, the sign-in client, the backup location and the first administrator. It writes `fleet.env` and the secrets.
3. Run `./fleet up`, then `./fleet doctor`.

The archive holds one `compose.yaml`, a commented `fleet.env.example`, the `fleet` script and the backup scripts. `fleet` is a readable shell script around `docker compose`, with these commands: `init`, `up`, `doctor`, `admin`, `cert`, `backup`, `restore`, `upgrade`, `rollback`.

*Rejected:* a Helm chart now, since it needs a cluster to run one server. *Rejected:* a script piped into a shell, which nobody can check first. *Rejected:* a setup page in the browser, because the first visitor would own the server.

### 2. What runs

| Service | What it is | Limits |
|---|---|---|
| `app` | Dashboard and agent API, HTTPS on port 443 | No capabilities, no privilege gain, as today |
| `jobs` | Background jobs, same image, without the TLS key | The same, and 1.5 GiB of memory, today's default |
| `postgres` | PostgreSQL 17, only when included | Reachable by the other services only |
| `backup` | The existing backup scripts, daily | Reads the release files, writes the backup location |

No service gets Docker's socket, which would be root on the machine. A server of 2 cores and 4 GB is the starting point, to be measured in slice 1.

### 3. Two hostnames, one private address

- The dashboard and the agent API keep separate hostnames, and the app keeps refusing each on the other's name.
- Both are served on one address and port. The hostname a client claims is what separates them, so **whoever can reach the port can try the agent API**. The address must therefore be private. `init` and `up` refuse a public address and "all addresses".
- To reach the dashboard from outside, put a proxy, VPN or tunnel in front that forwards the dashboard's name only.
- **IPv4 only, for now.** Docker carries IPv6 clients to these containers through a proxy of its own, so every agent would seem to have one address, and one client's failed sign-ins would count against all. An IPv6 address is refused until a test shows the real addresses (found in the review of slice 1, 2026-12-28).
- The check cannot see a router or cloud network that forwards a public address to the private one. The doctor says so.

### 4. Certificates

One certificate covers both names, because the server has one HTTPS listener. Behind a proxy for the dashboard, the agent's name is enough.

| | Given | Internal authority |
|---|---|---|
| For | An organisation with its own authority, or a public certificate | Everyone else |
| How | Two files: certificate with chain, and key | `./fleet cert init` makes the authority and the certificate |
| Renewal | Replace the files, `./fleet cert reload` | `./fleet up` and `upgrade` renew it from 60 days before its end. It lasts 397 days |
| Agents need | Nothing if publicly trusted, else that authority's file | `ca.pem`, through the installer's `--ca-file` |

**The internal authority can sign for only these two hostnames.** The limit is part of its own certificate (a critical name constraint). Whoever steals its key cannot pose as other sites to people who trust it. The agent needs no new build for this. An existing build was run against such an authority: it accepted a certificate inside the limit and refused one outside it, and refused the server when `ca_file` was not set.

*Made precise by slice 2 (2026-12-29):* by the standard's own rule, a permitted name includes the names below it, so the key could also sign for `x.fleet.example.com`. A list of names alone leaves addresses unlimited, so every IP address is ruled out as well, and the authority is for servers only.

- Its key is a file no running service can read. The guide recommends keeping it off the server between renewals.
- `ca.pem` must reach each VM **by another way than the server**: with the provisioning tool, or by copying it and comparing the fingerprint that `init` printed. The download is still checked against the release signature.
- The authority lasts 10 years. To replace it, put old and new in `ca_file` on every VM first, then change the server. The server cannot do this for the agents, on purpose.
- There is no way to turn verification off, here or in the agent.

*Rejected:* built-in Let's Encrypt. For a private name it needs a DNS credential on the server, which ADR 0024 already turned down. Its files can still be passed as "given". *Rejected:* a separate TLS proxy, which would add a container that holds the key.

### 5. The first administrator

- `init` asks for an address and allows it once the server is up, as `operators:allow` does today. `./fleet admin EMAIL` does the same later. The person then signs in through the provider.
- There is no default account and no password, and nothing can be claimed from the network.
- **Until ACCESS-OIDC is built, sign-in means Google.** Google accepts only dashboard names under a public top-level domain, so `fleet.example.com` works and `fleet.example.lan` does not. The name need not be reachable from the internet. This is the largest limit of the first release. Slice B1 of ADR 0048 (proposed, #638) removes it.

### 6. Secrets

- `init` generates the session key, the encryption key and both database passwords with the system's random source. There is no default for any of them.
- Each is a file for the service that needs it, not an environment variable, so `docker inspect` does not show it. The app learns to read `NAME_FILE`; the variables of today's deployment keep working.
- **`init` never replaces a secret, and `up` stops if a secret is missing while the database holds data.** A new encryption key would silently make every second factor and every alert destination useless.
- Backups do not contain them. `init` ends by saying which directory to copy somewhere safe.

### 7. Images: published, signed, traceable

- A workflow, `server-release.yml`, is started by hand on `main` and waits for the owner's approval in its own environment. It never sees the agent's signing key, which is root on every VM.
- It publishes `ghcr.io/hostilecity/fleet-security-server:1.0.0` for x86-64. There is no `latest`. A version is never replaced.
- The image and the archive each get a signed statement of the commit and workflow that built them (provenance), and the image a list of its contents (SBOM). They are signed with the workflow's own identity through Sigstore, as the agent's provenance already is. **There is no new key to guard or lose.**
- **The archive names every image by its digest.** One check of the archive with `gh attestation verify` therefore covers everything that will run, PostgreSQL included.
- The repository's encrypted credentials file belongs to the owner, and nothing here uses it. It is left out of the published image.

*Rejected:* a minisign key for the server like the agent's: one more secret, for a file that people check on a workstation with internet access. *Rejected:* source only, building on the server as today: slow, and every organisation would run something slightly different.

**What publishing commits us to.** The image contains Debian and Ruby. A weekly check reports fixable high and critical vulnerabilities in the newest release, and someone has to release the fix.

### 8. PostgreSQL: included or external

- **Included** is the default. The app's role is not a superuser, and the superuser's password reaches only the database and the one-off step below. The audit log's guard (ADR 0027), a manual step today, is installed by `up`.
- **External** is chosen in `fleet.env`. It needs the four databases, a role that is not a superuser, and TLS with the server's certificate verified. Their administrator runs the guard file. Until then health warns, as now.
- A new major version of the included PostgreSQL is never automatic. It goes through a backup and a restore.

### 9. The doctor

`./fleet doctor` changes nothing and can run at any time. Each line says **ok**, **problem** or **not checked**, and a problem says how to fix it. "Not checked" is never counted as ok. It never prints a secret. It exits with 0 only when everything was checked and is ok.

| Area | Checks |
|---|---|
| Machine | Docker and Compose versions, free disk and memory, port, private address, file permissions |
| Settings | Everything required is set and valid, no example values left |
| Hostnames | Both resolve to the listening address, and each answers only its own part |
| Certificate | Chain, both names, key, days left, and whether an agent needs a `ca_file` |
| Database | Connection, version, four databases, role rights, TLS if external, audit guard |
| Clock | Synchronised, and compared with the database and an outside server |
| Outbound | Each data source in use. A source that is switched off says so |
| Running | Migrations, job workers, last backup |

`up` and `upgrade` run the relevant checks first and stop on a problem.

### 10. Backup, upgrade, rollback

- **Backup:** today's scripts and set format, daily. The location must be another disk or machine unless the administrator accepts a local one in writing, as today.
- **Upgrade:** `./fleet upgrade <archive>` checks, takes a backup, fetches the images by digest, stops the services, migrates, starts, and waits for the app and its workers. It stops before changing anything if the backup fails. The dashboard is away for a few minutes, and agents retry by themselves.
- **Rollback:** each archive lists its newest migrations. If the database is unchanged, `./fleet rollback` starts the previous images. If it changed, old code may not run on it, so rollback means **restoring the backup taken before the upgrade**. It says that everything since is lost, and that hosts enrolled since must enroll again, and asks for the version to be typed.
- An older archive is refused by `upgrade`. Nothing upgrades by itself.
- Upgrades are tested from the previous release and from the first supported one.

### 11. Beside today's deployment

Nothing changes for the owner's server: `cd.yml`, `ops/deploy/`, its container and volume names, and the Cloudflare certificate stay, and it keeps building its own image. Compose uses its own project name, volumes and lock. It refuses to start on a machine that has a `fleet-cmdb` container. Deploy CI keeps testing the old way and gains a job for the new one. Moving the owner's server to Compose is not part of this.

### 12. What is refused, in one place

- A public listening address, or plain HTTP
- One name for both hostnames, or a certificate that is expired, misses a name or does not match its key
- Example or missing secrets, secrets others can read, and new secrets over existing data
- A database role that is a superuser, or an external database without verified TLS
- An image without a digest, an older version through `upgrade`, and an upgrade without a fresh backup

Not offered at first: rootless Docker and Podman (they can hide agents' addresses, which the sign-in limits rely on), listening on IPv6 (section 3), more than one app server (OPS-SCALE), and load testing.

## What this means for AGENT-DEPLOY (#573)

- **No apt repository.** [ADR 0018](0018-signed-agent-updates.md) gives an agent's version one owner: a rollout with canaries that halts by itself. With a repository, a routine `apt upgrade` would move every VM at once, past a halted rollout. Its signing key would be a second key that is root everywhere.
- An Ansible role and a cloud-init example instead. They install an agent where there is none and never change the version of one that runs.
- The role is also the "other way" for `ca.pem`.

## What this means for SELF-HOST-AIRGAP (#582)

- The bundle is built by the organisation, on its own connected machine, and signed with **its own** key. We hold no key and republish nobody's data. The agent release inside keeps our signature, and the server images their digests.
- It is imported with `./fleet`. The dashboard's upload limit (64 MiB) is far below a bundle's size.
- It waits for ACCESS-OIDC: Google cannot be reached from such a network.

## Threats

These rows join the threat model with the slice that builds each.

| ID | Threat | Mitigation | Left over |
|---|---|---|---|
| J1 | A tampered image or archive reaches an administrator (T, E) | Provenance signed by the workflow, everything by digest, versions never replaced | Someone who skips the check. The owner's GitHub account stays the root of trust |
| J2 | The server release is used to reach the agent's signing key (E) | Separate workflow and environment | Whoever controls the repository's settings |
| J3 | Someone claims a new server before its owner does (S) | No setup page, no default account; the first administrator is named on the machine | |
| J4 | The agent API ends up on the internet (I, D) | Public addresses refused, hostnames kept apart, limits on failed sign-ins | Port forwarding the server cannot see |
| J5 | The internal authority's key is stolen (S) | Limited to two names, unreadable by services, can be kept offline | Can pose as this server until the authority is replaced |
| J6 | A false `ca.pem` is given to a VM (S) | Delivered by another way, fingerprint compared, agent binary checked by signature | Copying it from the server unchecked |
| J7 | A stolen secrets directory or backup (I) | File permissions, kept apart from each other | Both together reveal everything |
| J8 | A lost or regenerated key locks operators out (D) | Never replaced, refusal to start without it | Losing the only copy means setting up second factors again |
| J9 | An upgrade breaks the server or loses data (D) | Backup first, checks, tested rollback | Writes between backup and rollback |
| J10 | Old images with known flaws stay in use (E) | Weekly check, release notes | We can publish a fix, not install it |

## Slices

| Slice | What | Needs first |
|---|---|---|
| 1 | Compose file, `init`, secrets, both databases, given certificate, first administrator | Nothing more |
| 2 | Internal authority | Slice 1 |
| 3 | Doctor | Slice 1 |
| 4 | Release workflow, published images, SBOM, provenance | Slice 1; the owner creates the environment and makes the package public |
| 5 | Backup, restore, upgrade, rollback | Slice 4 |
| 6 | Pages that assume Cloudflare: install commands with a private authority, certificate expiry in Settings, privacy | Mockup approved |

Until slice 6 the install page's commands lack the authority's file on such a server. The page already says what to add, and the guide has the full commands.

## Tests in CI

- **From nothing:** an empty machine to a passing doctor, once with each kind of certificate and database. An agent enrolls with only `ca.pem` and sends a heartbeat. The time is recorded.
- **Refusals:** each line of section 12.
- **Doctor:** each check is broken once and must name the problem and the fix.
- **Upgrade** from the previous release, **rollback** with and without a changed database, and **restore** on an empty machine with only the archive, settings, secrets and a set.
- **Isolation:** no published database port, no Docker socket, no secret in `docker inspect` or a log.
- **Release:** the published image and archive verify, and a changed one does not.

## Consequences

- We gain a second deployment to keep working, and server releases with numbers, notes and a promise to patch.
- The 15 minutes start once DNS names, a sign-in client and a machine with Docker exist. The guide says so, and a person who has not seen it times it.
- Anyone who may use Docker on that machine is root on it, and above every control here.
- Every agent build also trusts Cloudflare's Origin CA (ADR 0024). For other organisations that is one authority more than they need. The guide says so.
