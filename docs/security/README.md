# Security overview

For a security reviewer who is deciding whether to run Fleet Security. It says what the product does today, on `main`, and where each statement is proven. What is not done, or not true yet, is in [section 11](#11-not-done-not-merged-and-known-limits): read that first if you read only one section.

- In a claims table, **Code** is where it is done, sometimes with the line itself, and **Proven by** is the test or CI script that fails if it stops being true. "None" means that no test does.
- `script/check-security-docs.rb` runs on every pull request. It fails if a cited file is gone, or no longer has the test or line quoted here. It cannot tell whether a statement is well worded: an independent reviewer has to.
- Settings in GitHub, in Cloudflare and on your own servers are outside the repository. No test can show them, so they are named as assumptions.

| Document | What it answers |
|---|---|
| [Data dictionary](data-dictionary.md) | Every field an agent sends. Generated from the API schemas and checked in CI |
| [Threat model](../decisions/phase-3-threat-model.md) | Each threat, what stops it, its status and its test, and the risks accepted |
| [Review of the "no arbitrary commands" rule](../decisions/phase-3-security-review.md) | Every route and every program started, by the project itself, November 2026 |
| [Agent releases](../releases.md) | Signing, provenance, the bill of materials, reproducing a build, and key rotation |
| [Agent task privileges](../operations/agent-task-privileges.md) | What each remote task may do, and in which systemd unit |
| [Reporting a vulnerability](../../SECURITY.md) | How to report one, and what is in scope |

## 1. Architecture

A Rails server with a PostgreSQL database and a web dashboard, and a Rust agent on each Linux VM. One organisation runs it for itself. There is no hosted service and no telemetry to the project.

```
 Operator's browser ──HTTPS──> Cloudflare Access ──tunnel──HTTPS──┐
                                                                  ├──> server, port 443 ──> PostgreSQL
 Agents on the VMs ──────────HTTPS, private network only──────────┘
 Provisioning tools (operator API) ──HTTPS, private network only──┘
```

That is the only deployment documented today ([install-server.md](../operations/install-server.md)). The agent API and the dashboard have separate hostnames on one port.

| Claim | Code | Proven by |
|---|---|---|
| The dashboard hostname never serves an API, and the agent hostname never serves the dashboard | `server/lib/middleware/host_separation.rb` | `server/spec/requests/host_separation_spec.rb` "returns 404 on the dashboard host, for every /api path" "returns 404 on the agent host for every dashboard path, including sign-in and OAuth" |
| Agents make every connection. No agent code opens a listening port | `agent/src/client.rs` | `script/check-security-docs.rb` "TcpListener" |
| A request acts on the host its credential belongs to, never on one it names | `server/app/controllers/api/v1/authenticated_controller.rb` | `server/spec/requests/api/authenticated_api_spec.rb` "ignores any host identifier in the request" "writes only to the authenticated host" |
| Everything an agent sends is checked against its schema and shown as text | `server/config/initializers/content_security_policy.rb` | `server/spec/requests/api/authenticated_api_spec.rb` "validates the body against docs/api and lists each problem"; `server/spec/requests/hostile_input_spec.rb` "renders every view with the value escaped" "names the same views the dashboard has, so a new one cannot be forgotten here" |

**The private network matters.** Anyone who reaches port 443 of the server can name the dashboard's hostname and skip Cloudflare Access. Google sign-in, the operator list and the second factor still apply (threat V7).

## 2. What the server can make an agent do

- Report more or less often, within bounds set on the VM, or report now.
- Read more facts of the kinds the agent already knows. For a file, that is only whether it exists, its owner and its mode.
- Install a newer signed release.
- Run a task from a catalog compiled into the agent.

The server cannot send a command, a script or a program name.

| Task | What it does | Default on the VM |
|---|---|---|
| `refresh_reports` | Sends fresh reports | On |
| `restart_service` | Restarts one systemd service that the VM's own list allows | Off |
| `apply_package_updates` | `apt-get update`, then `apt-get upgrade`. Never reboots | Off |

| Claim | Code | Proven by |
|---|---|---|
| Only `refresh_reports` is on until someone with root on the VM turns on another | `agent/src/tasks/settings.rs` | `agent/src/tasks/settings.rs` `by_default_only_refresh_reports_is_enabled`, `every_other_mistake_fails_safe_too` |
| The agent checks a task against its own catalog, whatever the server sent | `agent/src/tasks/catalog.rs` | `agent/src/tasks/poller/tests.rs` `every_local_refusal_is_reported_with_its_reason_and_nothing_starts`; `agent/src/tasks/wire.rs` `a_hostile_servers_extra_fields_never_reach_the_task_and_bad_type_ids_are_not_tasks` |
| No shell, and no command line built from text, in the task code | `agent/src/tasks/executor/spawn.rs` | `agent/scripts/check-task-spawns.sh` "No shell anywhere" |
| The agent's own unit, SSH, systemd, networking and D-Bus are never restarted, even if listed | `docs/api/tasks/protected-services.json` | `agent/src/tasks/settings.rs` `protected_services_are_refused_even_when_listed` |
| A fact manifest from a hostile server gets nothing run | `agent/src/facts/host.rs` | `agent/src/facts/tests.rs` `a_hostile_manifest_never_gets_anything_run`, `readers_run_only_their_own_fixed_commands` |

**What a compromised server can still do:** run every task type a VM has turned on, on all of them at once, when it likes. Turn on a type only where that is acceptable.

## 3. Privileges on the VM

The agent runs as root. A systemd sandbox takes most of root's power away again.

| Unit | When it runs | Privilege |
|---|---|---|
| `fleet-agent.service` | Always | One capability, `CAP_DAC_READ_SEARCH` (read any file). The file system is read-only except its state directory |
| `fleet-agent-recovery.service` | After a crash loop with nothing to roll back | The same sandbox with no capability at all |
| `fleet-agent-library-scan.service` | At most once an hour, only if turned on | `CAP_SYS_PTRACE` only, to see which libraries running programs use. No network, at most 30 seconds |
| `fleet-agent-task-<id>-<n>.service` | Only during `apply_package_updates` | Root with every capability, as a package upgrade needs. The agent's credential and state are hidden from it |
| `fleet-agent-update`, `fleet-agent-rollback.service` | Only during an agent update, or to undo one | Root with every capability, to replace the agent's files |

| Claim | Code | Proven by |
|---|---|---|
| One capability, no new privileges, a read-only file system | `agent/src/install/fleet-agent.service` `CapabilityBoundingSet=CAP_DAC_READ_SEARCH` `NoNewPrivileges=yes` `ProtectSystem=strict` | `agent/scripts/check-unit.sh` "systemd-analyze"; `agent/scripts/sandbox-smoke.sh` "sandbox" |
| At most 128 MB of memory and 64 processes and threads | `agent/src/install/fleet-agent.service` `MemoryMax=128M` `TasksMax=64` | `agent/src/install/systemd.rs` `memory_and_task_limits_bound_the_agent_but_never_the_rollback` |
| Recovery mode has the service's sandbox or a tighter one | `agent/src/install/fleet-agent-recovery.service` | `agent/src/install/systemd.rs` `the_recovery_sandbox_is_the_services_or_tighter` |
| The scan is the only one of these units given `CAP_SYS_PTRACE` by name, and it has no network | `agent/src/in_use/scan.rs` `--property=PrivateNetwork=yes` | `agent/src/in_use/tests.rs` `the_scan_unit_alone_carries_the_capability_and_has_no_network` |
| A package upgrade cannot read the agent's credential | `agent/src/tasks/executor/unit.rs` `InaccessiblePaths=` | `agent/scripts/task-privilege-smoke.sh` "cannot read /etc/fleet-agent (InaccessiblePaths=)" |

**The sandbox limits mistakes, not an attacker who already runs code inside the agent.** Root on the system bus can ask systemd to start any unit (threat model, F-2). What protects the VM is that the agent runs only its own fixed programs and signed releases.

## 4. Data the agent collects

The [data dictionary](data-dictionary.md) lists every field. In short: the host's name, system, hardware, disks and network addresses; installed packages; security settings of SSH, passwords, the firewall and updates; local accounts; services; and which packages listen on the network.

| Claim | Code | Proven by |
|---|---|---|
| The dictionary has every field: the agent's tests refuse a request with one that its schema leaves out | `script/data-dictionary.rb` | `agent/tests/contract.rs` `a_request_with_an_undeclared_field_does_not_conform`; `script/data-dictionary.rb` "--check" |
| Password hashes and private keys are never read. For `/etc/shadow` the agent looks at the owner and mode only | `agent/src/facts/host.rs` `is_secret_path` | `agent/src/facts/tests.rs` `sensitive_files_are_only_ever_statted`, `a_reader_cannot_read_a_secret_file_even_if_it_asks`, `no_secret_material_is_in_a_collected_result` |
| A password inside an apt source is never reported | `agent/src/facts/apt_uri.rs` | `agent/src/facts/evidence_tests.rs` `a_password_in_a_source_is_never_reported` |
| What is in use is reported by package. No process id or command line is sent | `agent/src/in_use/scan.rs` | `agent/src/in_use/tests.rs` `the_report_has_no_process_id_command_line_address_or_port` (without the scan; the scan adds listening addresses and ports) |

**Fields that can identify a person or hold something sensitive:**

| Field | Why |
|---|---|
| `users.accounts`, `users.login`, `users.uid0` | Local account names. `users.accounts` also has the user id, home directory and shell |
| `hostname`, `machine_id`, `network_interfaces[].addresses` | Identify a machine, and perhaps its user |
| `in_use.loaded_by_listeners[].sockets` | Listening addresses and ports. Only with the library scan, which is off by default |
| `output` | What a task printed. For a package upgrade that is apt's output; when a restarted service does not come up, it includes that service's last 20 log lines |
| `warnings[].message`, `facts.<key>.reason`, `reason`, `recovery.reason` | Short text explaining a failure |
| `token`, `device_code` | One-time secrets of the installation. The server stores only their digests |

**What else leaves the VM:** the agent's credential and version in the request headers, the VM's address as the server sees it, and DNS lookups of the server's name. `apply_package_updates` makes apt contact the VM's own package sources. The install commands fetch the release key and certificate authorities from GitHub.

**How long the server keeps it:**

| Data | Kept |
|---|---|
| Past inventory, package and configuration reports, status changes | 90 days by default, 7 to 3,650. The newest of each is kept for every host |
| Resolved vulnerability findings | The same period. Open ones stay |
| The audit log | For good |
| Hosts, and tasks with their output | For good. A host is retired, never deleted: there is no function to erase one |

| Claim | Code | Proven by |
|---|---|---|
| Old reports are deleted, by default after 90 days | `server/app/models/setting.rb` `"retention.days" => { default: 90, range: 7..3_650 }` | `server/spec/services/retention_spec.rb` "removes rows older than the window and keeps newer ones, by default 90 days" |
| Hosts and tasks cannot be deleted | `server/db/triggers/hosts_no_delete_v01.sql`, `server/db/functions/tasks_guard_v02.sql` "tasks are never deleted" | `server/spec/models/host_spec.rb` "refuses class, relation, and SQL deletes in the database"; `server/spec/models/task_spec.rb` "refuses a task that does not start queued, and any delete" |

**What the server stores about operators:** their Google account id, email address, name and last sign-in, and what they changed, in the audit log. The dashboard's public `/privacy` page says so.

**What the server sends out:** Google for sign-in, and downloads of public vulnerability data and of agent releases. No host, package or finding is sent with them. Error reports to Sentry are off unless you set `SENTRY_DSN`; the full list of outbound hosts is in [configuration.md](../operations/configuration.md#outbound-access).

| Claim | Code | Proven by |
|---|---|---|
| Vulnerability data is downloaded whole and matched on the server, so no source learns what you run | `server/app/services/advisories/feed.rb` `Net::HTTP::Get.new(uri, headers)` | None |
| Error reports carry no personal data, request bodies or error messages | `server/config/initializers/sentry.rb` | `server/spec/config/sentry_spec.rb` "is off in the test environment (no SENTRY_DSN)" "withholds exception messages: only the class and backtrace go out" "keeps request data out: no query string, cookies, body or user details" |

## 5. Encryption

**In transit**

| Claim | Code | Proven by |
|---|---|---|
| Agents talk HTTPS only, and no setting turns certificate checks off | `agent/src/client.rs`, `agent/src/config.rs` | `agent/src/config.rs` `http_server_url_is_rejected`, `insecure_key_is_rejected_as_unknown`; `agent/src/client.rs` `untrusted_certificate_is_refused`, `a_trusted_certificate_for_another_name_is_refused` |
| An agent never follows a redirect, so its credential goes to its own server only | `agent/src/client.rs` | `agent/src/client.rs` `redirects_are_not_followed` |
| The server accepts TLS 1.2 and later | `server/config/puma.rb` `no_tlsv1: true, no_tlsv1_1: true` | None |
| The session cookie is `Secure`, `HttpOnly` and `SameSite=Lax` | `server/config/initializers/session_store.rb` | `server/spec/requests/security_hardening_spec.rb` "is HttpOnly and SameSite=Lax" "is Secure in production, where every request is over TLS" |

- Agents trust the VM's certificate store, Cloudflare's Origin CA (compiled in) and an optional file of yours. Whoever controls the Cloudflare account could therefore pose as the server on your network. They would gain what a compromised server has, and could not install unsigned code (threat S6).
- Cloudflare, and the VM that runs the tunnel, see dashboard traffic unencrypted. Agent traffic does not pass through them.
- The server does not require TLS to PostgreSQL. In the documented deployment both are containers on one Docker network. If yours are not, ask for TLS in the connection settings yourself.

**At rest**

| Claim | Code | Proven by |
|---|---|---|
| Agent credentials, enrollment tokens, service credentials and sessions are stored as SHA-256 digests of random 256-bit values | `server/app/models/agent_credential.rb`, `server/app/models/enrollment_token.rb` `SecureRandom.urlsafe_base64(32)` | `server/spec/models/service_credential_spec.rb` "stores only a digest of a 256-bit secret, with a svc_ key id, and returns the plaintext once"; `server/spec/requests/sessions_spec.rb` "stores only a digest of the session token" |
| Second-factor keys are encrypted with a key that is not in the database. Recovery codes are stored as keyed hashes | `server/config/initializers/encryption.rb` | `server/spec/services/second_factors_spec.rb` "keeps the key encrypted and recovery codes as HMACs in the database" |
| On the VM the credential is in a file only root can read. The agent does not start otherwise | `agent/src/config.rs` | `agent/src/config.rs` `group_or_world_access_is_refused`, `a_config_owned_by_another_user_is_refused` |

**Nothing else is encrypted by the product.** Reports, findings and the audit log are plain rows in PostgreSQL, and [backup sets](../operations/backup-and-restore.md) are plain files. Encrypt the disks and the backup location yourself.

## 6. Who can sign in, and what they can do

| Claim | Code | Proven by |
|---|---|---|
| Operators sign in with Google and must be on the server's list. There are no passwords and no sign-up | `server/app/services/operator_sign_in.rb` | `server/spec/requests/dashboard_access_spec.rb` "has no sign-up, password, or operator-creation route, and no password column"; `server/spec/requests/sessions_spec.rb` "signs an operator out on the next request once they leave the allowlist" |
| Every page needs a session, unless it is named as public | `server/app/controllers/application_controller.rb` | `server/spec/requests/dashboard_access_spec.rb` "redirects anonymous requests for every non-public dashboard route to sign-in" |
| A session ends after 2 hours idle or 12 hours in all, by default | `server/config/initializers/session_store.rb` `"FLEET_SESSION_IDLE_MINUTES", "120"` `"FLEET_SESSION_ABSOLUTE_HOURS", "12"` | `server/spec/requests/sessions_spec.rb` "ends after the idle timeout" "ends after the absolute timeout even when active" |
| Creating or cancelling a task, changing what tasks may do, and re-enrolling a host need an authenticator code as well | `server/app/models/second_factor.rb` | `server/spec/requests/task_adversarial_spec.rb` "refuses each one without a step-up code, with an enrolled factor, and changes nothing (H1)"; `server/spec/requests/host_actions_spec.rb` "refuses a POST with no code" |
| A code works once. Five wrong ones lock the check for 15 minutes | `server/app/services/second_factors.rb` | `server/spec/services/second_factors_spec.rb` "accepts a code once: the same code again, or one for an earlier step, is refused as reused" "locks after 5 wrong codes in 15 minutes per operator, in every session, for 15 minutes, and audits each" |
| Every form that changes something needs its CSRF token | `server/app/controllers/application_controller.rb` | `server/spec/requests/security_hardening_spec.rb` "refuses every state-changing dashboard route that arrives without a token" |
| Tools use service credentials with named scopes and an expiry of 90 days unless changed. No scope can create a task | `server/app/models/service_credential.rb` `SCOPES = %w[hosts:preregister hosts:read compliance:read hosts:reenroll hosts:retire]` `DEFAULT_EXPIRY = "90d"` | `server/spec/requests/api/operator/boundary_spec.rb` "refuses an endpoint outside the credential's scopes with 403, before any host lookup" "refuses an action that declares no scope, whatever the credential holds (fail closed)" |

- **Every operator can do everything.** There are no roles yet.
- An accepted code opens a 5-minute window in which that session needs no other. Codes can be phished in real time; passkeys are not supported (ADR 0006).

## 7. Agent updates and releases

The release key is never on the server. An agent installs a release only after it has checked it by itself. How to check a download, and how to build one again: [releases.md](../releases.md).

| Claim | Code | Proven by |
|---|---|---|
| Every release is signed (Ed25519), and an unsigned or changed one is refused | `agent/src/release/mod.rs` | `agent/src/release/tests.rs` `a_signature_by_an_unknown_key_is_refused`, `a_tampered_manifest_is_refused`, `a_binary_of_the_wrong_size_or_content_is_refused` |
| An older release than the one running is refused | `agent/src/update/mod.rs` | `agent/src/update/tests.rs` `every_refusal_is_reported_failed_and_changes_nothing`; `agent/scripts/update-smoke.sh` "refusals" |
| An update that does not reach the server again is undone by itself | `agent/src/update/supervise.rs` | `agent/scripts/update-smoke.sh` "rollbacks" |
| A release is signed only when two separate runners built the same bytes | `.github/workflows/agent-release.yml` "Require two identical builds" | `.github/workflows/agent-ci.yml` "Check the build is reproducible" |
| The release workflow publishes a bill of materials (CycloneDX) with each release. Those up to 0.2.1 have none | `agent/scripts/release-sbom.py`, `.github/workflows/agent-release.yml` "SBOM_SHA256" | `.github/workflows/agent-ci.yml` "Check the bill of materials" |
| The release files record which commit and workflow built them (SLSA provenance) | `.github/workflows/agent-release.yml` "actions/attest-build-provenance" | None in CI. `gh attestation verify`, as in releases.md |

- Whoever controls the project owner's GitHub account can approve a signed release. That is the strongest trust in the design (threat S3).
- A signature cannot be revoked and does not expire. A bad release is replaced by a newer one.

## 8. Audit log and server logs

| Claim | Code | Proven by |
|---|---|---|
| Entries are never changed or deleted by the application, and never expire | `server/db/triggers/audit_entries_no_update_or_delete_v01.sql` | `server/spec/services/retention_spec.rb` "does not touch audit entries, however old, and the database would refuse to" |
| Once a database superuser has run the guard, the application's own database role cannot remove that protection | `ops/postgres/audit-guard.sql` | `server/spec/db/audit_guard_spec.rb` "refuses every way the first review found" |
| Secrets are kept out of the log | `server/config/initializers/filter_parameter_logging.rb` | `server/spec/requests/structured_logging_spec.rb` "never writes the credential, the authorization header, or the report body to the log"; `server/spec/requests/sessions_spec.rb` "never logs OAuth tokens, the authorization code, state, or the session cookie (NFR-1)" |

- The guard is one manual step of the installation. Until it is done, `/health` warns.
- A database superuser can still rewrite the log. Each agent's journal and task ledger on its VM are a second record the server cannot change.
- The log cannot be sent to another system yet.

## 9. Threat model in brief

The [threat model](../decisions/phase-3-threat-model.md) assumes that each of these is hostile in turn. It was written for remote tasks and extended since for the operator API, Ubuntu and load testing.

| If this is compromised | The attacker gets | They do not get |
|---|---|---|
| One VM | That VM, and false reports about it | Other hosts' data or tasks (V1, V9, V12) |
| An operator's session | Everything in the dashboard that needs no code | Tasks, without the authenticator too (H1). An operator who has not set one up is exposed: the thief may be able to add their own (H4) |
| The server or its database | All reports, and every task type a VM has turned on | Any other command, or an unsigned or older agent (C1 to C10) |
| A service credential | What its scopes allow | Tasks, rules, releases, settings, operators (6.11) |
| The Cloudflare account | Dashboard traffic, and a certificate to pose as the server | Unsigned agent code (S6) |
| The owner's GitHub account | A signed release of their choosing | Nothing holds against this (S3) |

Accepted risks are in its section 12, and questions still open in section 11.

## 10. How the code is checked

| Check | Where | When |
|---|---|---|
| Server tests, with every line of code run | `server/config/ci.rb` "COVERAGE_MINIMUM=100" | Changes to the server or the API contract, and every push to `main` |
| Static analysis for Rails security flaws | `server/config/ci.rb` "bin/brakeman" | The same |
| Known vulnerabilities in dependencies | `server/config/ci.rb` "bin/bundler-audit"; `.github/workflows/agent-ci.yml` "cargo audit --deny warnings" | The same, and changes to the agent |
| Agent tests, sandbox, task privileges and update on a real systemd | `.github/workflows/agent-ci.yml` "Sandbox smoke test" "Update smoke test" | Changes to the agent |
| Upgrades of dependencies proposed | `.github/dependabot.yml` "cargo" "bundler" | On its schedule |

On 2026-12-28 `main` needed Server CI to pass before a merge. Agent CI did not block one, and an administrator could bypass both.

## 11. Not done, not merged, and known limits

**Not done:**

- **No external penetration test, audit or certification.** All reviews so far were made within the project.
- **No support period, response time or security contact** is promised beyond [SECURITY.md](../../SECURITY.md).
- **GitHub's private vulnerability reporting, which SECURITY.md tells reporters to use, was switched off** when checked on 2026-12-28.
- No release up to 0.2.1 has a bill of materials.
- The server has no versioned release, image, signature, provenance or bill of materials. Each deployment builds it from the source.

**Planned or in review, so not on `main`. Do not rely on it:**

| What | Tracked in |
|---|---|
| Roles, access limited to groups of hosts, and sign-in with another provider than Google | #574, #576 |
| An installation without Cloudflare or GitHub Actions, with signed images | #581 |
| Running without internet access | #582 |
| Sending the audit log to a SIEM | #578 |

**Limits to know:**

- Debian 13 and Ubuntu 26.04 LTS on x86_64 only. Software outside dpkg, such as snaps, containers and language packages, is not checked for vulnerabilities.
- A host reports about itself. A compromised one can lie about its own state.
- API rate limits are counted in each server process, so several processes allow several times the limit.
