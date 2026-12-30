# Security overview

For a security reviewer who is deciding whether to run Fleet Security. It says what the product does today, on `main`, and where each statement is proven. What is not done, or not true yet, is in [section 11](#11-not-done-not-merged-and-known-limits): read that first if you read only one section.

- In a claims table, **Code** is where it is done, sometimes with the line itself, and **Proven by** is the test or CI script that fails if it stops being true. Where a test proves less than the claim, the cell says what is left. "None" means that no test proves it.
- Many agent tests use a stand-in for the VM (`FakeHost`): they prove what the agent's own code asks for, not what a program it starts does.
- `script/check-security-docs.rb` runs on every pull request. It fails if a cited file is gone, if a cited test is renamed or marked `xit` or `#[ignore]`, or if a quoted line is changed or commented out. It does not notice a test switched off in another way, such as `skip` inside it, `xdescribe` around it or `#[cfg]`, nor an option added to a systemd unit that widens its sandbox. It does not run the tests, and it cannot tell whether a statement is right: a reviewer has to.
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
 Provisioning tools, Prometheus ─────HTTPS, private network only──┘

 server ──HTTPS──> the webhook and chat addresses an operator adds for alerts (none at first)
 server ──SMTP over TLS──> your mail server, if you set one for alerts by email
```

That is the deployment this document speaks of ([install-server.md](../operations/install-server.md)). A second one, with Docker Compose on your own machine and without Cloudflare or GitHub Actions, is a first part only ([self-host.md](../operations/self-host.md), [section 11](#11-not-done-not-merged-and-known-limits)). The agent API and the dashboard have separate hostnames on one port.

**Load testing is off unless you set `FLEET_LOAD_TEST`.** Then the server runs one more container, which makes simulated hosts in a PostgreSQL of its own. It has no network and no production secret, and is treated as hostile. It shares the server's kernel, as the app's container does, and two small volumes in memory with the app. The dashboard shows pages that it makes, below a banner that says they are simulated: the app writes them anew from a list of allowed elements (threats T1 to T19).

| Claim | Code | Proven by |
|---|---|---|
| The dashboard hostname never serves an API, and the agent hostname never serves the dashboard | `server/lib/middleware/host_separation.rb` | `server/spec/requests/host_separation_spec.rb` "returns 404 on the dashboard host, for every /api path" "returns 404 on the agent host for every dashboard path, including sign-in and OAuth" |
| Prometheus metrics are on the agent hostname only, for a service credential with `metrics:read`. They are totals: no host, package or advisory is named | `server/app/controllers/operator_api/v1/metrics_controller.rb` | `server/spec/requests/host_separation_spec.rb` "answers on the agent host only, and asks for a credential there"; `server/spec/requests/metrics_spec.rb` "refuses every other scope, and a missing, wrong or revoked credential" "holds no hostname, name, package or advisory" |
| Agents make every connection. No agent code opens a listening port | `agent/src/client.rs` | `script/check-security-docs.rb` "TcpListener", which searches the source for the usual ways to listen |
| A request acts on the host its credential belongs to, never on one it names | `server/app/controllers/api/v1/authenticated_controller.rb` | `server/spec/requests/api/authenticated_api_spec.rb` "ignores any host identifier in the request" "writes only to the authenticated host", on a test endpoint, and "has no API controller that looks a host up from the request" |
| A request that breaks its schema is refused. A field the schema does not know is ignored | `server/app/controllers/api/v1/base_controller.rb` "validates_body_with" | `server/spec/requests/api/authenticated_api_spec.rb` "validates the body against docs/api and lists each problem" "accepts unknown fields, ignoring them", on a test endpoint. That each real endpoint names its schema is in its controller |
| Text that a host reports is no formula in an exported CSV file | `server/app/services/exports/format.rb` | `server/spec/services/exports/format_spec.rb` "starts no cell as a formula" |
| What a host reports is shown as text, never as markup | `server/config/initializers/content_security_policy.rb` | `server/spec/requests/hostile_input_spec.rb` "renders every view with the value escaped" "names the same views the dashboard has, so a new one cannot be forgotten here" |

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
| `apply_package_updates` | `apt-get update`, then `apt-get upgrade`. Never reboots | On |

| Claim | Code | Proven by |
|---|---|---|
| Only `refresh_reports` and `apply_package_updates` are on until someone with root on the VM says otherwise. The second is a named exception ([ADR 0052](../decisions/0052-package-updates-on-by-default.md)): the agent refuses a catalog that turns on another type that changes the VM | `agent/src/tasks/settings.rs`; `agent/src/tasks/catalog.rs` | `agent/src/tasks/settings.rs` `by_default_only_reports_and_package_updates_are_enabled`, `every_other_mistake_fails_safe_too`; `agent/src/tasks/catalog.rs` `only_read_only_types_and_package_updates_are_on_by_default`, `catalogs_the_agent_would_misread_are_refused` |
| A VM's own list is respected: `enabled = []`, or a list without a type, refuses it whatever the server sends | `agent/src/tasks/settings.rs` | `agent/src/tasks/settings.rs` `an_empty_list_turns_every_task_off`, `a_list_without_package_updates_keeps_them_off`; `agent/src/tasks/poller/tests.rs` `this_build_polls_by_default_takes_package_updates_and_refuses_what_is_not_enabled` |
| The agent checks a task against its own catalog, whatever the server sent | `agent/src/tasks/catalog.rs` | `agent/src/tasks/poller/tests.rs` `every_local_refusal_is_reported_with_its_reason_and_nothing_starts`; `agent/src/tasks/wire.rs` `a_hostile_servers_extra_fields_never_reach_the_task_and_bad_type_ids_are_not_tasks` |
| No shell, and no command line built from text, in the task code | `agent/src/tasks/executor/spawn.rs` | `agent/scripts/check-task-spawns.sh` "no shell, and every task process goes through" |
| The restart task refuses the agent's own unit, SSH, systemd, networking and D-Bus, even if listed or under another name. A package upgrade may restart any of them | `docs/api/tasks/protected-services.json` | `agent/src/tasks/settings.rs` `protected_services_are_refused_even_when_listed`; `agent/src/tasks/restart_service.rs` `refused_names_run_nothing`, `the_agents_own_unit_is_refused_by_default_and_when_enabled` |
| The server's list of facts cannot choose a program or an option. Of what it names, only a checked service name reaches a command, `systemctl show`, after `--` | `agent/src/facts/host.rs` | `agent/src/facts/tests.rs` `a_hostile_manifest_never_gets_anything_run`, `readers_run_only_their_own_fixed_commands` |

**What a compromised server can still do:**

- Run every task type a VM has on, on all of them at once and as often as it likes. **That includes a package upgrade, on every VM that has not turned it off**, from the package sources the VM is configured with. The server chooses when, not which packages. Where that is not acceptable, set `enabled = ["refresh_reports"]` under `[tasks]` in `/etc/fleet-agent/config.toml` ([how](../operations/fleet-operations.md#turn-task-types-on-or-off-for-a-vm)).
- Hold back a newer agent release, or offer a signed one that has since been withdrawn, if it is newer than the one running.
- Learn whether any file on the VM exists, and its owner and mode, by naming it in the list of facts.

## 3. Privileges on the VM

The agent runs as root. A systemd sandbox takes most of root's power away again.

| Unit | When it runs | Privilege |
|---|---|---|
| `fleet-agent.service` | Always | One capability, `CAP_DAC_READ_SEARCH` (read any file). The file system is read-only except its state directory |
| `fleet-agent-recovery.service` | After a crash loop with nothing to roll back | The same sandbox with no capability at all |
| `fleet-agent-library-scan.service` | At most once an hour, only if turned on | `CAP_SYS_PTRACE` only, to see which libraries running programs use. No network, at most 30 seconds |
| `fleet-agent-task-<id>-<n>.service` | Only during `apply_package_updates` | Root with every capability, as a package upgrade needs. The agent's credential and state are masked, which root can undo |
| `fleet-agent-update`, `fleet-agent-rollback.service` | Only during an agent update, or to undo one | Root with every capability, to replace the agent's files |

| Claim | Code | Proven by |
|---|---|---|
| The service has one capability | `agent/src/install/fleet-agent.service` `CapabilityBoundingSet=CAP_DAC_READ_SEARCH` | `agent/src/install/systemd.rs` `the_recovery_sandbox_is_the_services_or_tighter`, `the_sandbox_keeps_what_the_agent_needs` |
| It cannot gain privileges, and its file system is read-only except the state directory | `agent/src/install/fleet-agent.service` `NoNewPrivileges=yes` `ProtectSystem=strict` | None for each option. `agent/scripts/check-unit.sh` "--threshold" fails when the whole sandbox scores above 2.0 in `systemd-analyze security` (1.9 today) |
| At most 128 MiB of memory and 64 processes and threads, for the service and for recovery mode | `agent/src/install/fleet-agent.service` `MemoryMax=128M` `TasksMax=64` | `agent/src/install/systemd.rs` `memory_and_task_limits_bound_the_agent_but_never_the_rollback` |
| Recovery mode has the service's sandbox or a tighter one | `agent/src/install/fleet-agent-recovery.service` | `agent/src/install/systemd.rs` `the_recovery_sandbox_is_the_services_or_tighter` |
| The library scan has `CAP_SYS_PTRACE` alone and no network, and the service does not have that capability | `agent/src/in_use/scan.rs` `--property=PrivateNetwork=yes` | `agent/src/in_use/tests.rs` `the_scan_unit_alone_carries_the_capability_and_has_no_network` |
| A package upgrade is not shown the agent's credential or state. This stops accidents, not a hostile package, which has root | `agent/src/tasks/executor/unit.rs` `InaccessiblePaths=-/etc/fleet-agent -/var/lib/fleet-agent` | `agent/scripts/task-privilege-smoke.sh` "privilege_smoke" runs a plain `cat` of a file there, which fails. It does not try to undo the mask |

**The sandboxes limit mistakes, not an attacker.**

- **Code running inside the agent** can ask systemd to start any unit as root (threat model, F-2). What protects the VM is that the agent starts only its own fixed programs and signed releases.
- **A hostile package** has root during `apply_package_updates`, as in any `apt-get upgrade`. The task is on by default, so whoever controls the server can choose the moment such a package, once it is in a VM's sources, is installed. Its scripts can unmount the mask over the agent's files or start another unit, and so read the credential.

## 4. Data the agent collects

The [data dictionary](data-dictionary.md) lists every field. In short: the host's name, system, hardware, disks and network addresses; installed packages; security settings of SSH, passwords, the firewall, updates and the kernel; which kernel modules can load; how some directories are mounted; local accounts; services; and which packages listen on the network.

| Claim | Code | Proven by |
|---|---|---|
| The dictionary has every field: the agent's tests refuse a request with one that its schema leaves out | `script/data-dictionary.rb` | `agent/tests/contract.rs` `a_request_with_an_undeclared_field_does_not_conform`; `script/data-dictionary.rb` "--check" |
| The agent does not open password hashes, SSH host keys or files named like a private key by itself, and never sends them. Of `/etc/shadow` it reports the owner, group and mode | `agent/src/facts/host.rs` `is_secret_path` | `agent/src/facts/tests.rs` `sensitive_files_are_only_ever_statted`, `a_reader_cannot_read_a_secret_file_even_if_it_asks`, `no_secret_material_is_in_a_collected_result`, for the configuration report and with a stand-in for `sshd -T`, which does load the host keys (below) |
| A password inside an apt source is not in the configuration report | `agent/src/facts/apt_uri.rs` | `agent/src/facts/evidence_tests.rs` `a_password_in_a_source_is_never_reported` |
| The package report names packages in use, without process ids or command lines. With the library scan it also has listening addresses, ports and unit names | `agent/src/in_use/scan.rs` | `agent/src/in_use/tests.rs` `the_report_has_no_process_id_command_line_address_or_port`, with the scan off. With it on, `with_the_scan_on_the_report_is_complete`, against a schema that has no such field |

**Fields that can identify a person or hold something sensitive:**

| Field | Why |
|---|---|
| `users.accounts`, `users.login`, `users.uid0` | Local account names. `users.accounts` also has the user id, home directory and shell |
| `hostname`, `machine_id`, `network_interfaces[].addresses` | Identify a machine, and perhaps its user |
| `in_use.loaded_by_listeners[].sockets` | Listening addresses and ports. Only with the library scan, which is off by default |
| `output` | What a task printed. For a package upgrade that is whatever apt and the package scripts print. When a restarted service does not come up, it is `systemctl status`: the service's process ids, command line and last 20 log lines |
| `warnings[].message`, `facts.<key>.reason`, `reason`, `recovery.reason` | Short text explaining a failure |
| `token`, `device_code` | One-time secrets of the installation. The server stores only their digests |

**What the agent makes other programs read:** `sshd -T` loads the VM's private SSH host keys to check them (`agent/src/facts/sshd.rs`), as sshd itself does. The agent takes only the settings from what it prints. Package scripts, during an upgrade, can read anything.

**What else leaves the VM:** the agent's credential and version in the request headers, the VM's address as the server sees it, and DNS lookups of the server's name. `apply_package_updates` makes apt contact the VM's own package sources. The install commands fetch the release key and certificate authorities from GitHub.

**How long the server keeps it:**

| Data | Kept |
|---|---|
| Past inventory, package and configuration reports, status changes | 90 days by default, 7 to 3,650. The newest of each is kept for every host, a retired one too |
| Resolved vulnerability findings | The same period, from when they were resolved. Those of removed packages can have a period of their own. One that an operator's decision names stays while the decision is active, and for the period after it ends. Open findings stay |
| Requests to add a VM, with its name, machine id and network address | Until a day after they expire |
| Operators' decisions about findings, operator accounts, the audit log | For good. Removing someone from the list ends their access and keeps their account and log entries |
| Hosts, and tasks with their output | For good. A host is retired, never deleted: there is no function to erase one |
| Alerts: events that are over and the messages sent, with host names and what was wrong | The same 90 days by default. The messages are also deleted with their destination, the events are not |
| Files that operators exported | 24 hours, the newest 10 of each operator. They are in the database, and backups leave them out |
| Exceptions to checks, with their reason and author | For good |
| Which finding of which host was deleted, and its package, for tools that follow changes | 31 days |
| Server logs | As long as Docker keeps them. The product sets no limit |

| Claim | Code | Proven by |
|---|---|---|
| Old reports are deleted, by default after 90 days | `server/app/models/setting.rb` `"retention.days" => { default: 90, range: 7..3_650 }` | `server/spec/services/retention_spec.rb` "removes rows older than the window and keeps newer ones, by default 90 days" "always keeps the newest snapshot and status event of each host, whatever their age" "always keeps the newest package snapshot of each host, whatever its age (P2-S08)" "always keeps the newest config snapshot of each host, whatever its age (P2-S02)" |
| Findings follow the rules above | `server/app/services/retention.rb` | `server/spec/services/retention_spec.rb` "prunes findings resolved before the window, never open or reopened ones, however old (P2-S12)" "leaves findings of removed packages to their own period, and keeps a finding while a decision names it and a window after it ended (#320)" |
| Requests to add a VM go a day after they expire | `server/app/jobs/onboarding_prune_job.rb` `KEEP_AFTER_EXPIRY = 1.day` | `server/spec/services/onboarding_spec.rb` "removes requests a day after they expired, whatever their state" |
| The application cannot delete hosts or tasks. The database role that owns the tables could remove that guard | `server/db/triggers/hosts_no_delete_v01.sql`, `server/db/functions/tasks_guard_v02.sql` "tasks are never deleted" | `server/spec/models/host_spec.rb` "refuses class, relation, and SQL deletes in the database"; `server/spec/models/task_spec.rb` "refuses a task that does not start queued, and any delete" |

**What the server stores about operators:** their Google account id, email address, name and last sign-in; their sessions; the theme, the views and the columns they chose, and when they put the set-up steps away; what they exported; and their sign-ins and changes, in the audit log. The server's log has each request with the network address it came from. The dashboard's public `/privacy` page says so.

**What the server sends out by itself:** Google for sign-in, and downloads of public vulnerability data and of agent releases. No host, package or finding is sent with them. **Alerts do send them,** once an operator has added a destination and a rule, to a webhook, a Slack or Microsoft Teams channel, or an email address through the mail server you set: the names of up to 20 hosts, what is wrong, and the CVEs or checks concerned ([the messages](../api/alerts/README.md)). None is set at first. Error reports to Sentry are off unless you set `SENTRY_DSN`. The hosts to allow are in [configuration.md](../operations/configuration.md#outbound-access), except one that is not known: where the download of EPSS scores redirects to.

| Claim | Code | Proven by |
|---|---|---|
| Vulnerability data is downloaded whole and matched on the server, so no source learns what you run | `server/app/services/advisories/feed.rb` `Net::HTTP::Get.new(uri, headers)` | None |
| An alert goes only to an address an operator added, or for email to the mail server in the settings, never to a loopback, link-local or cloud metadata address, and not after a redirect. Private addresses are allowed, the server's own and those of the containers beside it included (threat W3). The address is checked again at every try, and it is the one connected to | `server/app/services/alerts/address_guard.rb`, `server/app/services/alerts/webhook.rb`, `server/app/services/alerts/email.rb` | `server/spec/services/alerts/address_guard_spec.rb` "refuses the server itself, link-local and metadata addresses, and every form that hides one" "allows private and public addresses"; `server/spec/services/alerts/webhook_spec.rb` "fails on anything but a 2xx, and follows no redirect" "makes no request to a refused address, whatever the name answered when it was saved" "connects to the address that was checked"; `server/spec/services/alerts/email_spec.rb` "makes no connection to a refused address" |
| An error report has the kind of error and where in the code it happened; the page's address and that of the page before, without anything typed; and the browser's type and language. It has no error message, network address, cookie, form data or name of the operator | `server/lib/error_report_scrub.rb` `HEADERS = %w[User-Agent Accept-Language].freeze`, `server/config/initializers/sentry.rb` | `server/spec/requests/error_report_payload_spec.rb` "holds the page, the page before and the browser, and nothing typed, secret, or about who or where the operator is" "holds no form data"; `server/spec/config/sentry_spec.rb` "withholds exception messages: only the class and backtrace go out" |

## 5. Encryption

**In transit**

| Claim | Code | Proven by |
|---|---|---|
| Agents talk HTTPS only, and refuse a certificate they do not trust or that has another name | `agent/src/client.rs`, `agent/src/config.rs` | `agent/src/config.rs` `http_server_url_is_rejected`; `agent/src/client.rs` `untrusted_certificate_is_refused`, `a_trusted_certificate_for_another_name_is_refused` |
| No setting turns certificate checks off | `agent/src/client.rs`, `agent/src/config.rs` | None: there is no such code to test. `agent/src/config.rs` `insecure_key_is_rejected_as_unknown` shows that a setting the agent does not know stops it |
| Where the Compose installation makes a certificate authority of its own, that can sign for the server's two hostnames and the names below them only, and an agent holds it to that | `server/lib/tls/authority.rb` | `server/spec/lib/tls_authority_spec.rb` "is no good to a thief for another name, any address, a mail address, or anything but a server"; `ops/test/compose-authority.sh` "a certificate of the authority for another name" "a certificate of the authority for an address" |
| No running service of that installation can read the authority's key | `ops/compose/compose.yaml` | `ops/test/compose-authority.sh` "root in it finds no key of an authority" "it is in no command line, setting or log, and nor is the server's" |
| An agent does not follow redirects, and sends its credential to its own server only. A release may be downloaded from another address that the server names, without the credential | `agent/src/client.rs` | `agent/src/client.rs` `redirects_are_not_followed`. None for the download without the credential |
| Where the server has a certificate, it accepts TLS 1.2 and later | `server/config/puma.rb` `no_tlsv1: true, no_tlsv1_1: true` | None |
| Alerts to webhooks and chats go over HTTPS with the certificate checked. `FLEET_ALERTS_ALLOW_HTTP` also allows plain HTTP. Those to webhooks are signed (HMAC-SHA256); Slack, Teams and email check no signature, so theirs have none | `server/app/services/alerts/webhook.rb` | `server/spec/services/alerts/webhook_spec.rb` "takes https only unless http is turned on, and no user, password, or fragment" "posts the body with its id, kind, time, and signature" |
| Alerts by email go to the mail server over TLS (STARTTLS, or from the start) with the certificate checked, or not at all. Only `FLEET_SMTP_TLS=off` sends them in the clear, and then no password is sent. How the mail server passes them on is not in this server's hands | `server/app/services/alerts/email.rb` | `server/spec/services/alerts/email_spec.rb` "never sends the password or the message where there is no encryption" "does not trust a certificate for another name" "does not trust a certificate no authority signed" |
| The session cookie is `Secure`, `HttpOnly` and `SameSite=Lax` | `server/config/initializers/session_store.rb` | `server/spec/requests/security_hardening_spec.rb` "is HttpOnly and SameSite=Lax" "is Secure in production, where every request is over TLS" |

- Agents trust the VM's certificate store, Cloudflare's Origin CA (compiled in) and an optional file of yours. Whoever controls the Cloudflare account could therefore pose as the server on your network. They would gain what a compromised server has, and could not install unsigned code (threat S6).
- With an authority of the Compose installation's own, whoever steals its key can pose as that server until the authority is replaced on every machine and each agent restarted. There is no revocation (threat J5).
- Cloudflare, and the VM that runs the tunnel, see dashboard traffic unencrypted. Agent traffic does not pass through them.
- **The server speaks plain HTTP if it has no certificate.** The documented deployment stops without one. A container started another way, without `FLEET_TLS_CERT_BASE64` and `FLEET_TLS_KEY_BASE64`, does not. The Compose installation refuses to start without one (`ops/test/compose-install.sh`). With a certificate too, it answers plain HTTP on port 3000 inside the container. The deployment does not publish that port, so only the VM itself and containers on the same Docker network reach it.
- The server does not require TLS to PostgreSQL. In the documented deployment both are containers on one Docker network. If yours are not, ask for TLS in the connection settings yourself. The Compose installation always checks TLS to a PostgreSQL of your own.

**At rest**

| Claim | Code | Proven by |
|---|---|---|
| Agent credentials, enrollment tokens, service credentials and session tokens are random 256-bit values, stored as SHA-256 digests | `server/app/models/agent_credential.rb` `SecureRandom.urlsafe_base64(32)`, `server/app/models/enrollment_token.rb` `SecureRandom.urlsafe_base64(32)`, `server/app/models/operator_session.rb` `SecureRandom.urlsafe_base64(32)` | `server/spec/services/enrollment_spec.rb` "returns a token once, stores only its digest, and audits the issue" "stores only a digest of the secret and keeps it out of inspect"; `server/spec/models/service_credential_spec.rb` "stores only a digest of a 256-bit secret, with a svc_ key id, and returns the plaintext once"; `server/spec/requests/sessions_spec.rb` "stores only a digest of the session token" |
| Second-factor keys are encrypted with a key that is not in the database. Recovery codes are stored as keyed hashes | `server/config/initializers/encryption.rb` | `server/spec/services/second_factors_spec.rb` "keeps the key encrypted and recovery codes as HMACs in the database" |
| The URL of an alert destination and a webhook's signing secret are encrypted with the same key, since a URL often holds a token. Only its host and port are shown, logged and audited. **An email address is not encrypted:** it is shown on the Alerts pages and stands in the audit log | `server/app/models/alert_destination.rb` `encrypts :url, :secret` | `server/spec/services/alerts/setup_spec.rb` "stores the URL and secret encrypted, returns the secret once, and audits only the address"; `server/spec/services/alerts/deliver_spec.rb` "keeps the URL and the secret out of the log, the database, and inspect" |
| The mail server's password is only in the server's settings or a file of the Compose install: not in the database, and not in a log, an error or the audit log | `server/app/services/alerts/email.rb` `Settings` | `server/spec/services/alerts/email_spec.rb` "keeps the password and the mail server's words out of the result and the log" |
| On the VM the credential is in a file only root can read. The agent does not start otherwise | `agent/src/config.rs` | `agent/src/config.rs` `group_or_world_access_is_refused`, `a_config_owned_by_another_user_is_refused` |

**Nothing else is encrypted by the product.** Reports, findings, sent alerts, exported files and the audit log are plain rows in PostgreSQL, and [backup sets](../operations/backup-and-restore.md) are plain files. Encrypt the disks and the backup location yourself.

## 6. Who can sign in, and what they can do

| Claim | Code | Proven by |
|---|---|---|
| Operators sign in with Google, with an address that Google has verified and that is on the server's list. There are no passwords and no sign-up | `server/app/services/operator_sign_in.rb` | `server/spec/requests/sessions_spec.rb` "refuses #{label}" "signs an operator out on the next request once they leave the allowlist"; `server/spec/requests/dashboard_access_spec.rb` "has no sign-up, password, or operator-creation route, and no password column" |
| Every page needs a session, unless it is named as public | `server/app/controllers/application_controller.rb` | `server/spec/requests/dashboard_access_spec.rb` "redirects anonymous requests for every non-public dashboard route to sign-in" |
| A session ends after 2 hours idle or 12 hours in all, by default | `server/config/initializers/session_store.rb` `"FLEET_SESSION_IDLE_MINUTES", "120"` `"FLEET_SESSION_ABSOLUTE_HOURS", "12"` | `server/spec/requests/sessions_spec.rb` "ends after the idle timeout" "ends after the absolute timeout even when active", whatever the two values are |
| **In the dashboard,** creating or cancelling a task, changing what tasks may do, and re-enrolling a host that was enrolled before need an authenticator code as well | `server/app/controllers/concerns/second_factor_required.rb` | `server/spec/requests/task_adversarial_spec.rb` "refuses each one without a step-up code, with an enrolled factor, and changes nothing (H1)"; `server/spec/requests/host_actions_spec.rb` "refuses a POST with no code"; `server/spec/requests/approvals_spec.rb` "refuses with no code, a wrong code, or a window that ran out: nothing is done" |
| So do adding, changing, pausing and deleting an alert destination, pausing and deleting an alert rule, and more than 10 exceptions to checks in 15 minutes | `server/app/controllers/concerns/confirms_alert_changes.rb`, `server/app/services/cis_exceptions.rb` `STEP_UP_ABOVE = 10` | `server/spec/requests/alerts_spec.rb` "is asked of every change, on the server: without a code, nothing is done" "asks for the second factor to pause or delete one, on the server"; `server/spec/services/cis_exceptions_spec.rb` "asks for the second factor past 10 in 15 minutes, by operator" |
| A code works once. Five wrong ones lock the check for 15 minutes | `server/app/services/second_factors.rb` | `server/spec/services/second_factors_spec.rb` "accepts a code once: the same code again, or one for an earlier step, is refused as reused" "locks after 5 wrong codes in 15 minutes per operator, in every session, for 15 minutes, and audits each" |
| Every change in the dashboard needs a CSRF token, signing out included | `server/app/controllers/application_controller.rb` | `server/spec/requests/security_hardening_spec.rb` "refuses every state-changing dashboard route that arrives without a token", which leaves out sign-in and sign-out, and "starts the Google sign-in with a POST that needs a token (omniauth-rails_csrf_protection)". None for signing out |
| A credential reads or changes nothing outside its scopes, and changes only hosts that it added | `server/app/controllers/operator_api/v1/base_controller.rb` | `server/spec/requests/api/operator/findings_spec.rb` "needs its scope, which no other implies, before any lookup"; `server/spec/requests/api/operator/sbom_spec.rb` "needs sbom:read, which no other scope gives and which gives no other"; `server/spec/requests/api/operator/host_context_spec.rb` "needs hosts:context, which no other scope implies and which implies no other" "answers a dashboard host, another lineage's host and an unknown id alike, changing nothing" "lets hosts:preregister set them only once, at creation" |
| An export can be seen and downloaded only by the operator who asked for it, for 24 hours. Asking and each download are audited | `server/app/models/export.rb` `KEPT_FOR = 24.hours` | `server/spec/requests/exports_spec.rb` "shows and gives an export to no other operator"; `server/spec/services/exports_spec.rb` "deletes a file after 24 hours, with its slices" "audits each export with what is in it" |
| Tools use service credentials with named scopes and an expiry of 90 days unless changed. No scope can create a task | `server/app/models/service_credential.rb` `SCOPES = %w[hosts:preregister hosts:read hosts:context compliance:read findings:read packages:read sbom:read metrics:read hosts:reenroll hosts:retire]` `DEFAULT_EXPIRY = "90d"` | `server/spec/requests/api/operator/boundary_spec.rb` "refuses an endpoint outside the credential's scopes with 403, before any host lookup" "refuses an action that declares no scope, whatever the credential holds (fail closed)" |

- **Every operator can do everything.** There are no roles yet.
- **Without a code, a signed-in session can** revoke and retire hosts, approve a new VM, roll out any signed agent release, change or switch off rules, import vulnerability data, change after how long a silent host counts as stale, offline or likely terminated, change an alert rule so that it sends less, only once a day, or to another destination already there, start or stop a load test where load testing is on, edit the tags of many hosts at once, change what a host is for (its owner, environment, criticality and whether the internet reaches it), and record up to 10 decisions about findings not known to be exploited and 10 exceptions to checks in 15 minutes. It can also export all findings, hosts, results and the audit log as files. So a stolen session can cut hosts off, take the fleet's weaknesses away in one file, and make the fleet look safer than it is (threats H12 to H14, W11, X1). Each change is in the audit log. How long reports are kept can be changed only by a command on the server.
- **A service credential needs no code.** One with the scope `hosts:reenroll` can re-enroll the hosts it added itself, and so take over their identity (threat K2). The scope is off unless ticked.
- **What each scope opens.** None implies another, and all are off unless ticked. An upgrade gives an existing credential no new scope.
  - `findings:read`, `packages:read` and `sbom:read` read every host, not only those the credential added: its open weaknesses, or every package with its version, with host names. Whoever takes such a credential can map the fleet in minutes (threat K12). Reads are not audited; the last use and its address are kept.
  - `hosts:read` and `compliance:read` read every host's name, state, tags and purpose, and its failing checks and counts. `compliance:read` also reads the exceptions to checks, with the reasons that operators typed.
  - `metrics:read` gives the fleet's totals only.
  - `hosts:context` sets what the hosts it added are for: owner, environment, criticality and whether they can be reached from the internet. `hosts:preregister` can set these too, once, when it adds a host. No score depends on them.
- An accepted code opens a 5-minute window in which that session needs no other, except to create or replace a service credential, to move the authenticator to another phone and to make new recovery codes. Codes can be phished in real time; passkeys are not supported (ADR 0006).

## 7. Agent updates and releases

The release key is never on the server. An agent installs a release only after it has checked it by itself. How to check a download, and how to build one again: [releases.md](../releases.md).

| Claim | Code | Proven by |
|---|---|---|
| An agent refuses a release that is unsigned, changed, or signed with a key it does not know (Ed25519) | `agent/src/release/mod.rs` | `agent/src/release/tests.rs` `malformed_signatures_are_refused`, `a_signature_by_an_unknown_key_is_refused`, `a_tampered_manifest_is_refused`, `a_binary_of_the_wrong_size_or_content_is_refused` |
| It refuses a release that is not newer than the one running | `agent/src/update/mod.rs` | `agent/src/update/tests.rs` `every_refusal_is_reported_failed_and_changes_nothing`; `agent/scripts/update-smoke.sh` "refused older" |
| An update that exits at once, keeps crashing or cannot sign in to the server is undone by itself | `agent/src/update/supervise.rs` | `agent/scripts/update-smoke.sh` "a release that exits at start" "a crash-looping release" "a release that cannot authenticate" |
| The release workflow signs only when two separate runners built the same bytes | `.github/workflows/agent-release.yml` "Require two identical builds" | None: the workflow runs only for a release. `.github/workflows/agent-ci.yml` "Check the build is reproducible" shows that two builds on one runner agree |
| The release workflow publishes a bill of materials (CycloneDX) with each release. Those up to 0.2.1 have none | `agent/scripts/release-sbom.py`, `.github/workflows/agent-release.yml` "SBOM_SHA256" | None yet: no release has been made with it. `.github/workflows/agent-ci.yml` "Check the bill of materials" makes one for each change to the agent |
| The release files record which commit and workflow built them (SLSA provenance) | `.github/workflows/agent-release.yml` "actions/attest-build-provenance" | None in CI. `gh attestation verify`, as in releases.md |

- **Every merge to `main` deploys the server** in the documented deployment (`.github/workflows/cd.yml`). It waits for an approval only if you add a reviewer to GitHub's `production` environment, which is optional, and the owner's account could give that approval too. So whoever controls the owner's GitHub account gets the server, its secrets and its database, and can also approve a signed agent release. That is the strongest trust in the design (threat S3).
- **The deployment uses a self-hosted runner on your network, for a public repository.** A pull request from a stranger can ask to run on it. Only settings in GitHub stop that: approval for workflows of outside contributors and, where an organisation owns the repository, a runner group limited to it and to `cd.yml` on `main` ([install-server.md](../operations/install-server.md#security-notes), threat S5). Code that ran there once could stay and wait for the next deployment's secrets.
- **A first installation trusts GitHub:** the release key and the certificate authorities come from the repository, at the release's tag. A rule in GitHub must keep published tags from being moved. The page with the commands comes from your server, so compare them with [install-agent.md](../operations/install-agent.md) (threat C16).
- **A signature cannot be revoked and does not expire.** A bad release is replaced by a newer one, and whoever controls the server can hold that one back ([releases.md](../releases.md#what-an-agent-accepts)).

## 8. Audit log and server logs

| Claim | Code | Proven by |
|---|---|---|
| The database refuses to change or delete an entry, and no job removes old ones | `server/db/triggers/audit_entries_no_update_or_delete_v01.sql` | `server/spec/models/audit_entry_spec.rb` "rejects raw SQL updates, deletes, and truncation"; `server/spec/services/retention_spec.rb` "does not touch audit entries, however old, and the database would refuse to" |
| Once a database superuser has run the guard, the application's own database role cannot remove that protection by any way the project's reviews found | `ops/postgres/audit-guard.sql` | `server/spec/db/audit_guard_spec.rb` "refuses every way the first review found" and the examples after it |
| Agent credentials, enrollment tokens, service credentials, Google's tokens and the session cookie are not logged | `server/config/initializers/filter_parameter_logging.rb` | `server/spec/requests/structured_logging_spec.rb` "never writes the credential, the authorization header, or the report body to the log" "does not log the sign-in session cookie"; `server/spec/requests/api/enroll_spec.rb` "never logs the token, the credential, or their digests"; `server/spec/requests/api/operator/boundary_spec.rb` "never writes the secret or a token to the log"; `server/spec/requests/sessions_spec.rb` "never logs OAuth tokens, the authorization code, state, or the session cookie (NFR-1)" |

- The guard is one manual step of the installation. Until it is done, `/health` warns.
- The guard does not stop the application's role from adding an entry with a false time.
- A database superuser can still rewrite the log. Each agent's journal and task ledger on its VM are a second record the server cannot change.
- The log cannot be sent to another system yet. An operator can export it as a file.

## 9. Threat model in brief

The [threat model](../decisions/phase-3-threat-model.md) assumes that each of these is hostile in turn. It was written for remote tasks and extended since for the operator API, Ubuntu, load testing, alerts, exports and the Compose installation.

| If this is compromised | The attacker gets | They do not get |
|---|---|---|
| One VM | That VM, and false reports about it | Other hosts' data or tasks (V1, V9, V12) |
| An operator's session | All reports, as files too, and everything in section 6 that needs no code: revoking and retiring hosts, rollouts, rules, exceptions, settings | Where alerts go, tasks, and re-enrolling a host that was enrolled before, without the authenticator too (H1, H14). An operator who has not set one up is exposed: the thief may be able to add their own (H4) |
| The server or its database | All reports, where alerts go, every task type a VM has on (package upgrades by default), and which signed release an agent is offered, or none | Any other command, or an unsigned or older agent (C1 to C10) |
| A service credential | What its scopes allow. With `findings:read` or `packages:read`, the weaknesses or packages of every host (K12). With `hosts:reenroll`, the identity of the hosts it added (K2) | Tasks, rules, releases, settings, operators (6.11) |
| The Cloudflare account | Dashboard traffic, sessions and codes included, and a certificate to pose as the server | Unsigned agent code (S6) |
| The self-hosted runner | The key to the server's `deploy` user, which is root on that VM, and the production secrets at the next deployment (S5, E2) | The release key |
| The owner's GitHub account | The server with its secrets and database, by a push to `main`, and a signed agent release of their choosing | Nothing holds against this (S3) |

Accepted risks are in its section 12, and questions still open in section 11.

## 10. How the code is checked

| Check | Where | When |
|---|---|---|
| Server tests, with every line of code run | `server/config/ci.rb` "COVERAGE_MINIMUM=100" | Changes to the server or the API contract, and every push to `main` |
| Static analysis for Rails security flaws | `server/config/ci.rb` "bin/brakeman" | The same |
| Known vulnerabilities in dependencies | `server/config/ci.rb` "bin/bundler-audit"; `.github/workflows/agent-ci.yml` "cargo audit --deny warnings" | The same, and changes to the agent |
| Agent tests, sandbox, task privileges and update on a real systemd | `.github/workflows/agent-ci.yml` "Sandbox smoke test" "Update smoke test" | Changes to the agent |
| The Compose installation, from nothing on a machine of its own, and what it must refuse | `.github/workflows/deploy-ci.yml` "Install with Compose" "Internal authority with an agent" | Changes to the deployment |
| Upgrades of dependencies proposed | `.github/dependabot.yml` "package-ecosystem: cargo" "package-ecosystem: bundler" | On its schedule |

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
| The rest of the installation with Docker Compose: published and signed images, backup, upgrade and rollback. What is there installs and starts a server; its guide says not to keep needed data on it yet | #581 |
| Running without internet access | #582 |
| Sending the audit log to a SIEM | #578 |

**Limits to know:**

- Debian 13 and Ubuntu 26.04 LTS on x86_64 only. Software outside dpkg, such as snaps, containers and language packages, is not checked for vulnerabilities.
- A compromised server can hold back agent updates or offer a withdrawn release (section 7).
- A first installation trusts GitHub, its tags and a rule set there (section 7).
- Nothing limits how many tasks an operator can create, only 25 hosts a time and one running task a host (threat D2).
- A host reports about itself. A compromised one can lie about its own state.
- API rate limits are counted in each server process, so several processes allow several times the limit.
