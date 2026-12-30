# Operator API (v1)

The API that provisioning tools on the LAN use to pre-register, read, re-enroll, and retire the hosts they create ([ADR 0033](../../decisions/0033-operator-api.md), FR-S.6), and that other tools use to read findings, packages, CIS results and CVEs ([ADR 0041](../../decisions/0041-operator-api-reads.md), FR-6.7). Its conventions are the agent API's ([../README.md](../README.md), DEC-08), with the differences listed here. For API explorers and client generators, [`openapi.json`](openapi.json) is the same contract as an OpenAPI 3.1 document, generated from the server's routes and these schemas ([ADR 0045](../../decisions/0045-metrics-and-openapi.md)); after changing any of them, run `bin/rails operator_api:openapi` in `server/` and commit it. This contract is the source of truth: the server validates write bodies against the schemas in [`schemas/v1/`](schemas/v1/) at runtime, and the request specs load them and the examples in [`examples/v1/`](examples/v1/).

## Where

- `https://<agent hostname>/api/operator/v1/...`, the private agent hostname only (DEC-05), like `/api/v1`. The dashboard hostname, and any other name, answers every `/api/operator/...` path with an empty `404`. It is never routed through the tunnel.
- An unknown path on the agent hostname gets `404 not_found` in the error shape below, before authentication.

## Authentication

```
Authorization: Bearer svc_<20 letters and digits>.<43-character secret>
```

- A **service credential**, created by an operator in the dashboard (Settings, Service credentials) after the second factor, or with `bin/rails service_credentials:create` on the server. The secret is shown once; the server stores only its SHA-256 digest. The key id starts with `svc_`, so logs and secret scanners can tell it from an agent credential (`fa_`).
- A missing, malformed, unknown, wrong, expired, or revoked credential gets the same `401 unauthorized`. The secret is compared in constant time, against a dummy digest when the key id is unknown, so nothing tells which key ids exist.
- Expiry is chosen at creation: 90 days, 1 year, or never. It cannot be changed: replace the credential (below) to rotate.
- Revoking (dashboard after the second factor, or `bin/rails service_credentials:revoke KEY_ID=...`) takes effect on the next request.
- **Replacing** (dashboard after the second factor, or `bin/rails service_credentials:replace KEY_ID=... EXPIRES_IN=...`), of any credential not revoked, an expired one included, makes a new secret with the same name and scopes and revokes the old one, in one step. Update the tool straight away: the old secret gets `401` at once. The new credential manages every host the old one did at once: hosts belong to the credential's lineage, which the new credential inherits, so nothing about them changes. A write by the old credential that was in flight either completed first (and the new credential manages its host) or gets `401` with nothing written.

## Scopes

Fixed at creation; none implies another.

| Scope | Allows |
|---|---|
| `hosts:preregister` | Pre-register a host, with its owner, environment, criticality and internet exposure if given, and receive its one-time enrollment token; issue a new token for its own pending host that has never enrolled |
| `hosts:read` | List the hosts, and read a host's enrollment state, liveness, agent version, first and last seen, tags, owner, environment, criticality, internet exposure, `managed`, and `distribution`. Never the machine identifier |
| `hosts:context` | Set the owner, environment, criticality and internet exposure of its own host |
| `compliance:read` | Read a host's CIS-aligned summary and vulnerability bucket counts, its result for each rule, the exceptions to CIS-aligned rules, and the fleet's daily compliance totals |
| `findings:read` | Read the vulnerability findings of any host, with its hostname, follow their changes, and look up a CVE across the fleet |
| `packages:read` | Read the installed packages of any host |
| `metrics:read` | Read the server's Prometheus metrics at `/metrics`: the fleet's totals, never a host's name |
| `sbom:read` | Export the installed packages of any host as an SBOM, with its hostname |
| `hosts:reenroll` | **High risk.** Issue a new enrollment token for its own **active** host, starting its re-enrollment |
| `hosts:retire` | Retire its own host, which revokes its agent credential |

No scope reaches tasks, rules, releases, rollouts, settings, operators, or any agent (DEC-14). Writes on an existing host act only on hosts the same credential pre-registered; any other host gets the same `404 not_found` as an unknown id.

## Order of checks

Every request: the failed-authentication lockout for the client address, then authentication, then the rate limit, then the scope check (`403 scope_required`), then the body (before any transaction), then any host lookup. A credential without the scope learns nothing about which ids exist.

## Endpoints

| Method and path | Scope | Success | Body / query | Response schema |
|---|---|---|---|---|
| `POST /hosts` | `hosts:preregister` | `201` | [`preregister.request`](schemas/v1/preregister.request.schema.json) | [`host-token.response`](schemas/v1/host-token.response.schema.json) |
| `POST /hosts/:id/enrollment_token` | `hosts:preregister` | `201` | `{}` ([`enrollment-token.request`](schemas/v1/enrollment-token.request.schema.json)) | `host-token.response` |
| `PATCH /hosts/:id/context` | `hosts:context` | `200` | [`host-context.request`](schemas/v1/host-context.request.schema.json) ([Context](#context-patch-hostsidcontext)) | `host.response` |
| `POST /hosts/:id/reenroll` | `hosts:reenroll` | `201` | `{}` ([`reenroll.request`](schemas/v1/reenroll.request.schema.json)) | `host-token.response` |
| `POST /hosts/:id/retire` | `hosts:retire` | `200` | [`retire.request`](schemas/v1/retire.request.schema.json): `{"hostname": ...}` | [`host.response`](schemas/v1/host.response.schema.json) |
| `GET /hosts?hostname=` | `hosts:read` | `200` | `hostname` (required), `include_retired=true\|false`, `after=<id>` | [`hosts.response`](schemas/v1/hosts.response.schema.json) |
| `GET /hosts?all=true` | `hosts:read` | `200` | `all=true`, `include_retired=true\|false`, `limit`, `after=<id>`, `owner`, `environment`, `criticality`, `internet_exposed` | `hosts.response` |
| `GET /hosts/:id` | `hosts:read` | `200` | none | `host.response` |
| `GET /hosts/:id/compliance` | `compliance:read` | `200` | none | [`compliance.response`](schemas/v1/compliance.response.schema.json) |
| `GET /findings` | `findings:read` | `200` | filters, `limit`, `cursor`, `updated_since` ([Findings](#findings-get-findings-and-get-hostsidfindings)) | [`findings.response`](schemas/v1/findings.response.schema.json) |
| `GET /hosts/:id/findings` | `findings:read` | `200` | the same | [`host-findings.response`](schemas/v1/host-findings.response.schema.json) |
| `GET /cves/:id` | `findings:read` | `200` | `answer`, `limit`, `cursor` ([CVEs](#cves-get-cvesid)) | [`cve.response`](schemas/v1/cve.response.schema.json) |
| `GET /hosts/:id/packages` | `packages:read` | `200` | `name`, `source`, `architecture`, `limit`, `cursor` ([Packages](#packages-get-hostsidpackages)) | [`host-packages.response`](schemas/v1/host-packages.response.schema.json) |
| `GET /hosts/:id/cis-results` | `compliance:read` | `200` | `result`, `severity`, `limit`, `cursor` ([CIS results](#cis-results-get-hostsidcis-results)) | [`cis-results.response`](schemas/v1/cis-results.response.schema.json) |
| `GET /hosts/:id/sbom` | `sbom:read` | `200` | `format=cyclonedx\|spdx` ([SBOM](#sbom-get-hostsidsbom)) | CycloneDX 1.6 or SPDX 2.3, not a schema of this API |
| `GET /deadlines` | `findings:read` | `200` | none ([Deadlines](#deadlines-get-deadlines)) | [`deadlines.response`](schemas/v1/deadlines.response.schema.json) |
| `GET /compliance/daily-totals?from=&to=` | `compliance:read` | `200` | `from`, `to` (required, UTC days) | [`compliance-daily-totals.response`](schemas/v1/compliance-daily-totals.response.schema.json) |
| `GET /cis-exceptions` | `compliance:read` | `200` | `after=<id>` | [`cis-exceptions.response`](schemas/v1/cis-exceptions.response.schema.json) |

`GET /metrics` is outside `/api/operator/v1`, at `https://<agent hostname>/metrics`, and answers in Prometheus' text format; its errors are the ones below. See [monitoring.md](../../operations/monitoring.md).

`:id` is the host's numeric id. Each write is in the audit log with the service credential as actor; reads are not.

### Pre-register (`POST /hosts`)

- `name` and `hostname` are required; `tags`, `description`, `notes`, and the host's context (`owner`, `environment`, `criticality`, `internet_exposed`; [Context](#context-patch-hostsidcontext)) are optional. The context needs no other scope here. The dashboard form's rules apply (`400 validation_failed`, with a `details` entry per field that names the rule, never the value sent). The hostname is stripped, lowercased, and loses a trailing dot before anything else.
- **One host per hostname, for the API:** if a host that is not retired has the hostname, whoever made it, the answer is `409 host_exists` with that host's id in `error.host_id`, and nothing is created. The dashboard still allows such hosts. The check and the insert run under a lock on the hostname, so two requests at once create one host.
- **Retry story:** the token is shown once. If a `POST /hosts` timed out, send it again: `409 host_exists` gives the id; if the host is yours (`GET /hosts/:id` says `managed: true`) and still pending, `POST /hosts/:id/enrollment_token` gives a new token.
- Past the credential's cap of never-enrolled pending hosts (below), `409 too_many_pending_hosts`. The hostname is checked first, so a retry still learns its host's id.
- Both refusals are in the audit log ("Pre-registration refused", with the hostname, the reason, and for `host_exists` whether the host is the credential's own), so probing hostnames leaves a trace, and a retry of your own host reads as one.
- If another pre-registration of the same hostname, or by the same credential, holds its lock for more than 2 seconds, the answer is `503 overloaded` with `Retry-After: 5`, and nothing is created. Retry after that many seconds (owner, 2026-12-05).
- The response: the host (as reads show it) and `enrollment_token` (`token`, `expires_at`; 24 hours by default), `Cache-Control: no-store`. Give the token to the VM's installer (`fleet-agent install --token`).

### Own hosts only

`context`, `enrollment_token`, `reenroll` and `retire` act only on the hosts this credential's lineage pre-registered (this credential, or one it replaced). Any other host, made in the dashboard, by onboarding, or by another credential, gets the same `404 not_found` as an id that does not exist. A host that is not yours is retired in the dashboard, or with the "Likely terminated" bulk retire.

### Context (`PATCH /hosts/:id/context`)

What your own host is for ([ASSET-CONTEXT](../../backlog/specs/asset-context.md), FR-6.8). Send any of the four. One that is left out keeps its value, and `null` clears it.

| Field | Value |
|---|---|
| `owner` | Who is responsible: 1 to 100 characters. Runs of spaces, tabs and line breaks become one space, and those around it are removed. Stored in Unicode's composed form (NFC). Control, invisible and bidirectional formatting characters are refused |
| `environment` | Your own name for it, such as `production` or `lab`: 1 to 32 lowercase letters, digits, `-` or `_`, normalised as a tag is |
| `criticality` | `low`, `normal`, `high` or `critical` |
| `internet_exposed` | `true` or `false`, as you know it. The server does not test it |

- **`null` is not set.** It is not `low` and not `false`. Every host starts with all four `null`. So that the two cannot be confused, "not set" (also with `-` or `_`) is refused as an owner or an environment.
- A change is in the audit log as "Host edited", with the values before and after. Sending what is already set changes nothing and writes no entry.
- A retired host gets `409 host_retired`. The answer is the host, as reads show it.
- They change no score, tier or count today.

### A new token (`POST /hosts/:id/enrollment_token`)

For your own pending host that has **never enrolled**: a new token, and every earlier unused token for the host stops working. A host that has ever had an agent credential (active, revoked, or pending in the middle of a re-enrollment) gets `409 host_enrolled`: a new token would hand over its identity, which only `hosts:reenroll` may do. A retired host gets `409 host_retired`.

### Re-enroll (`POST /hosts/:id/reenroll`), high risk

For your own **active** host only, exactly the dashboard's **Issue one-time token**: the host moves to pending, its unused tokens and any approved onboarding re-enrollment are cancelled, its unstarted tasks are cancelled, and a token is returned once. Its agent keeps authenticating but gets `403 reenrollment_required` until the token is redeemed at `POST /api/v1/enroll`; then the old agent credential gets `401`, and the new one starts a new machine identity. A pending, revoked, or retired host gets `409 host_not_active`: letting a revoked host back in is a dashboard action.

### Retire (`POST /hosts/:id/retire`)

The body must carry the host's hostname (compared after the same normalisation), as the dashboard asks the operator to type it; another hostname is `422 hostname_mismatch`, and a retired host `409 host_retired`. Retiring revokes the host's agent credential at once and cannot be undone. The response is the retired host.

### Reads

- `GET /hosts/:id`: any host, retired included.
- `GET /hosts?hostname=`: the hosts with exactly that hostname (after normalisation), ordered by id, 50 at most. `hostname` is required (`422 invalid_request`), unless `all=true` asks for the fleet (below), so a script whose hostname is empty never gets every host by accident. Retired hosts are left out unless `include_retired=true`. When there are more, `next_after` is an id: pass it as `after=` for the next page; it is `null` on the last. Any other query parameter is refused (`422 invalid_request`). A hostname no host could have (over 253 characters, or not RFC 1123 labels, a NUL included), a bad `after` or `include_retired`, and a query string that cannot be parsed (invalid %-encoding or UTF-8, or one name as both a value and a list) are `400 validation_failed`.
- `GET /hosts?all=true`: every host, ordered by id, `limit` at a time (100 by default, 500 at most), with the same `after` and `include_retired`. It takes no `hostname`.
  - Filters: `owner` (in any case), `environment`, `criticality`, and `internet_exposed=true|false`. A host must match every one that is sent. **`not_set`** asks for the hosts with no value: `criticality=low` and `internet_exposed=false` never include them. A value no host could have, an empty one included, is `400 validation_failed`.
- A host is `id`, `name`, `hostname`, `enrollment_state` (`pending`, `active`, `revoked`, `retired`), `liveness` (`online`, `stale`, `offline` for an active host; `null` otherwise and before its first heartbeat), `agent_version`, `first_seen_at`, `last_seen_at`, `tags`, `owner`, `environment`, `criticality` and `internet_exposed` (each `null` when not set; [Context](#context-patch-hostsidcontext)), `managed` (whether your lineage pre-registered it, so your write scopes can act on it), and `distribution`. Never the machine identifier, an agent credential, or a token.
- **`distribution`** (owner decision 9 of [ADR 0036](../../decisions/0036-ubuntu-2604-lts.md), 2026-12-07; UB-API, [#405](https://github.com/hostilecity/fleet-cmdb/issues/405)): `id` and `version_id` as the host's latest inventory reports them from os-release `ID` and `VERSION_ID` (self-reported, like every agent fact: a host can claim another distribution, and so mislead only about itself), and `in_fleet_profile`, whether that pair is a row of the fleet profile (`debian` `13`, `ubuntu` `26.04`; DEC-01, DEC-36), compared as vulnerability matching compares it: `version_id` exactly, never as a number, `id` without regard to case. It says only what is known of the host's **current** machine:
  - `null` before the host's first inventory (a pre-registered host, or an enrolled one that has not reported): nothing is known, so nothing is claimed.
  - `null` from a re-enrollment until the rebuilt machine's first inventory (review of #427): while the host is pending (every answer that carries a token is for a pending host), and once the token is redeemed, until the new machine reports, because the stored inventory is then the previous machine's (it was received before the host's newest agent credential). Do not compare `distribution` with a rebuilt image until it is no longer `null`.
  - A revoked or retired host keeps what its last machine reported: it no longer reports, and `enrollment_state` says so.
  - `id` or `version_id` is `null` when the inventory did not carry it (os-release could not be read); `in_fleet_profile` is then `false`, never `true`.
  - `in_fleet_profile: false` for any other release (`ubuntu` `26.10` or `24.04`, `debian` `14`), another distribution, or a missing value. Such a host is not evaluated for vulnerabilities. Its agent refuses the update and restart tasks once UB-TASKS is deployed (owner decision 16, 2026-12-07), which this API cannot create anyway. **Treat `false` as not accepted.** The compliance read marks such a host, and one whose `distribution` is `null`, with the host caveat `distribution_not_in_profile` on both parts.
  - `in_fleet_profile: true` says the release is in the fleet profile, not that it has been checked: a release with no CIS-aligned rules on this server (Ubuntu 26.04 until UB-CIS, #395) reads as evaluated with every rule not applicable. Gate on the compliance read's `score` as well (below).
  - Never `pretty_name`, the kernel, the matching profile, or anything about Ubuntu Pro: a host with Ubuntu Pro attached reads `ubuntu` `26.04`, `in_fleet_profile: true`, like any 26.04 host (ADR 0036 Amendment 1, owner 2026-12-08). A Pro host missing an ESM service has the compliance read's `pro_services_incomplete` caveat (UB-DEVIATIONS), not a field here.
  - **Present from the server release that contains UB-API** (the "Ubuntu 26.04 LTS" milestone), in every answer that carries a host and in the compliance read, and required by the v1 schemas from then on. A server from before that release leaves it out; the property was already declared, so a client that validated against the earlier schemas still validates. A client that may talk to an older server must not read a missing field as "in the fleet profile".

### Compliance (`GET /hosts/:id/compliance`)

Any host, retired included, like `GET /hosts/:id`: a read is not limited to your own hosts, and it is not audited. An unknown id is `404 not_found`. The answer carries the host's `distribution` at the top level, beside `host_id`, as the host read gives it (read in the same statement as the counts), and has two parts, each with its own `evaluated` flag, since a host can have one and not the other.

- **`cis`**, from the same rows as the host's Configuration tab in the dashboard, so the counts match it exactly: `passed`, `failed`, `not_readable`, `not_applicable`, and `not_evaluated` (a disabled rule, or one not evaluated on the host yet). `score` is `passed / (passed + failed + not_readable)`, the dashboard's pass rate: a rule that could not be read counts against the host, and not applicable and not evaluated rules are left out; `null` when that sum is 0. `failing_rules` is the sorted keys of the failing rules, never their text; the rule set is bounded, so there is no paging. `evaluated_at` is the latest evaluation of a rule on the host, and `config_report_received_at` when its latest config report arrived. Rules that cannot apply to the host's operating system (another distribution's or release's) count as `not_applicable` from its os, with no stored result ([UB-CIS-SKIP](../../backlog/specs/ub-cis-skip.md)): they never make a host that was never evaluated read as evaluated. A host none of whose rules can apply (every result not applicable) reads as evaluated once it has reported, and its `evaluated_at` is then the time of its latest config report.
- **Exceptions** (CIS-EXCEPTIONS, [ADR 0044](../../decisions/0044-cis-exceptions.md)). `excepted` is how many of `failed` an exception in force on the host covers now, and `excepted_rules` their keys. An exception changes no result: those rules stay in `failed` and `failing_rules`, and `score` is the same with and without it. `score_with_exceptions` is `(passed + excepted) / (passed + failed + not_readable)`; show it beside `score`, never alone. A rule that could not be read is never excepted. A retired host has none. An older server leaves the three fields out.
- **`vulnerabilities`**, from the host's summary row, as the dashboard's fleet list and Findings page read it (no findings are read): the open findings per triage bucket, `fix` (Fix available), `attention` (Needs attention), `low_risk` and `ignorable`. `not_triaged` counts open findings that have no bucket yet and so are in none of the four. `evaluated_at` is when matching last evaluated the host, and `package_report_received_at` when its latest package report arrived.
- **Not evaluated:** a part never evaluated, or a host whose last matching run could not evaluate it, has `"evaluated": false` and `null` for every count, never zeros. A host that is not evaluated now may still have findings kept from an earlier evaluation; they are not counted here (the dashboard shows them).
- **A re-enrolled host** (#430) is not evaluated on both parts from the start of its re-enrollment, while it is pending, and once the token is redeemed until the new machine's own reports have been evaluated: its inventory and config report for `cis`, its inventory and package report for `vulnerabilities`. The stored reports are the previous machine's until then, and `config_report_received_at` and `package_report_received_at` still say when those arrived. The previous machine's findings stay open, uncounted here, until that evaluation resolves the ones that no longer apply.
- **The counts can lag.** The summary row is recounted when the host's findings change, but some changes reach it later: a new package report waits for its matching job, a KEV, EPSS, Debian tracker or advisory change waits for the re-triage run (EPSS and tracker changes once a day), an advisory's new severity or an accepted risk waits for the recount job, and a control past its last day keeps its findings in Low risk until the hourly expiry job ends it. CIS results likewise wait for a new config report's evaluation, or a rule change's fleet-wide run.
- **`caveats`** lists the states the server detects in which the part's counts may be behind the evidence, or lower than it would make them: one object per state, `{"code": ..., "scope": ...}`. `scope` is `host` when the state is about this host, and `fleet` when it is a fleet-wide state (stale data, a run in progress) that may or may not have reached this host. Nothing is withheld: the counts are their source's, with the caveats beside them. An empty list means none of the states below holds, not that the counts are certain: the states under "Not covered" are never listed.
- **A CIS part whose `score` is `null` has checked nothing:** no rule passed, failed or was unreadable (every rule not applicable or not evaluated). Refuse it, whatever `evaluated`, `failed` or `in_fleet_profile` say. This is the case for a release with no rules on this server, such as Ubuntu 26.04 until UB-CIS (#395).
- **Gating on caveats.** Decide which codes your tool accepts, and refuse anything else. **Treat a code your tool does not recognise as not accepted**: new codes are added as the server learns to detect more states, and an unknown one means a reason you have not reviewed. Fleet-wide codes are common on a busy server: with a Debian tracker feed, `retriage_pending` holds for most of every day (tracker changes wait for the daily re-triage run), and a server with no KEV or EPSS feed configured always reports `kev_data_stale` or `epss_data_stale`. A gate that accepts no caveat at all will rarely pass; a gate that accepts only the fleet-wide codes it has reviewed, and no host code, still never passes a host the server knows to have a reason of its own.

| Part | Caveat | Scope | Meaning |
|---|---|---|---|
| both | `not_evaluated` | host | The part is not evaluated; there are no counts |
| both | `distribution_not_in_profile` | host | The host's `distribution` is `null` (no current inventory, or a re-enrollment not yet reported) or not in the fleet profile: its CIS part can read as evaluated with every rule not applicable and no failures, and it is not evaluated for vulnerabilities. Decided by the owner on 2026-12-07 (ADR 0036, once-over default 1); served from the release with UB-API (#427) |
| `cis` | `config_report_overdue` | host | The latest config report is overdue (the dashboard's "overdue" for that report) |
| `cis` | `config_report_pending` | host | Some results come from a config snapshot older than the host's newest: a changed config has not been evaluated in full yet |
| `cis` | `rule_evaluation_pending` | fleet | A rule change is being evaluated on the fleet (it may have reached this host already) |
| `cis` | `rule_evaluation_failed` | fleet | A rule change's fleet-wide evaluation failed and waits for a retry in the dashboard |
| `vulnerabilities` | `kernel_not_matched` | host | Ubuntu: the running kernel is not one this server's kernel table knows, so kernel findings may be incomplete and none is triaged as the running kernel's (UB-KERNEL) |
| `vulnerabilities` | `snaps_installed` | host | Ubuntu: snap packages are installed; dpkg does not list them, so they are not checked |
| `vulnerabilities` | `apt_sources_outside_baseline` | host | An enabled apt source is outside the distribution's allow-list, on Debian and Ubuntu; packages from it are not checked, or are compared with the distribution's own versions |
| `vulnerabilities` | `security_source_missing` | host | No enabled apt source gives the distribution's security updates (its `-security` suite, `main`), on Debian and Ubuntu, so security fixes do not install. Ubuntu Pro's own suites do not count |
| `vulnerabilities` | `vendor_packages_untracked` | host | Packages from an allow-listed vendor repository (Docker, PostgreSQL's PGDG) are installed, on Debian and Ubuntu; no advisory data covers them. Not a deviation |
| `vulnerabilities` | `pro_services_incomplete` | host | Ubuntu Pro is attached without `esm-infra`, `esm-apps` or both, so the missing service's fixes do not install |
| `vulnerabilities` | `pro_contract_expired` | host | The Ubuntu Pro contract has expired (from 00:00 UTC of the day it names); given instead of `pro_services_incomplete` |
| `vulnerabilities` | `livepatch_active` | host | Ubuntu: Livepatch is on. It is never credited: a kernel fix still asks for the reboot |
| `vulnerabilities` | `auto_updates_off` | host | Ubuntu: automatic security updates are off |
| `vulnerabilities` | `needrestart_not_list` | host | Ubuntu: needrestart is not in list mode, so services can restart by themselves after unattended upgrades |
| `vulnerabilities` | `kernel_track_hwe` | host | Ubuntu: an HWE kernel metapackage is installed, not the GA kernel's |
| `vulnerabilities` | `baseline_unknown` | host | Something the baseline needs is not known: no config report from the current machine, one over 3 days old, a fact not reported (an older agent) or not readable, or, on Ubuntu, a running kernel not checked yet on this machine. The other codes can then be missing |
| `vulnerabilities` | `not_triaged` | host | Some open findings have no bucket yet (`not_triaged` above 0) |
| `vulnerabilities` | `packages_not_checked` | host | The last matching run could not compare some package and advisory pairs (a version it cannot parse), so findings can be missing; the host's Vulnerabilities tab lists them |
| `vulnerabilities` | `control_lapsed` | host | A compensating control on the host is past its last day; its findings stay in Low risk until the hourly expiry job ends it |
| `vulnerabilities` | `listener_evidence_unknown` | host | The host's listener evidence is not known now (no in-use report, the library scan off or failed, a kernel before 5.14, or a scan more than 24 hours old), so findings a listening process would move into Needs attention may be in a lower bucket |
| `vulnerabilities` | `package_report_old` | host | The latest package report is older than the dashboard's badge setting (3 days by default), or there is none, so the findings may not match what is installed |
| `vulnerabilities` | `package_report_pending` | host | A newer package report waits for its matching job; the counts are the previous report's |
| `vulnerabilities` | `retriage_queued` | host | A report changed the host's running kernel or its listener evidence, and the host's re-triage, queued as a job, has not run yet: findings the kernel rules or a listening process would move can be in a lower bucket. It stays until the re-triage runs, also when its job failed (the dashboard's Failed jobs page shows it) |
| `vulnerabilities` | `summary_recount_pending` | host | The host's summary row waits in the recount queue (an advisory's new severity, or an accepted risk) |
| `vulnerabilities` | `upgrade_recount_pending` | host | A server upgrade's recount of a column this endpoint returns has not reached this host yet (no current upgrade has one) |
| `vulnerabilities` | `advisory_data_stale` | fleet | The advisory data for the host's release is stale or was never imported |
| `vulnerabilities` | `tracker_data_stale` | fleet | The triage data of the host's distribution (Debian's tracker, Ubuntu's VEX data) is stale, was never imported, or is not available on this server (Ubuntu's, until its importer is built; UB-TRACKERS) |
| `vulnerabilities` | `kev_data_stale`, `epss_data_stale` | fleet | That exploitation signal is stale or was never imported, so findings it would move into Needs attention may be in a lower bucket |
| `vulnerabilities` | `retriage_pending` | fleet | A KEV, EPSS, Debian tracker or advisory change waits for the re-triage run, or a re-matching or re-triage run is queued or running |
| `vulnerabilities` | `retriage_failed` | fleet | A re-matching or re-triage run failed and waits for a retry in the dashboard |

**The baseline codes** (`kernel_not_matched` to `baseline_unknown` above; UB-DEVIATIONS, [#388](https://github.com/hostilecity/fleet-cmdb/issues/388), ADR 0036 section 9) compare the host with its distribution's baseline, a file on the server, by the rules of the host page's Baseline panel. They are worked out as you read, from the facts of the host's latest config report, in the statement that reads the counts, and are listed whether or not the part is evaluated. They change no count and no CIS result. A Debian host can have only `apt_sources_outside_baseline`, `security_source_missing`, `vendor_packages_untracked` and `baseline_unknown`. A host with `distribution_not_in_profile` has none, since it has no baseline. What is behind a code (the source, the package, the date) is on the host page, not in this API. Served from the release that contains UB-DEVIATIONS; an older server never lists them, which says nothing about the host.

**Not covered.** These states can leave the counts behind, and no caveat says so, because the server records nothing a read could check cheaply:
- a host's CIS re-evaluation queued after its operating system changed, until that job has run (it moves no vulnerability count; the owner decided on [#364](https://github.com/hostilecity/fleet-cmdb/issues/364), 2026-12-06, that it gets no marker);
- a host's re-triage queued before the server was upgraded to the version with `retriage_queued`, until that job has run (seconds, normally): the marker is recorded from the upgrade on;
- gaps in the advisory data for its backports (packages built from the next release, `~bpo`): data not imported, stale, or naming nothing for a backport's source. The host's Vulnerabilities tab shows these;
- on Ubuntu, a flaw in a universe package for which Ubuntu Pro has published no fix: Ubuntu's advisory data may not name it, so a universe package with no finding is not known to have no flaw;
- the flaws of packages from other sources: vendor repositories, snaps and software installed without apt. The caveats above say that a host has vendor packages, snaps or outside sources, never what is wrong with them. Software installed without apt gives no caveat at all;
- a deviation newer than the host's latest config report (every 6 hours).

### Lists: limit, cursor and what is refused

For `/findings`, `/hosts/:id/findings`, `/cves/:id`, `/hosts/:id/packages` and `/hosts/:id/cis-results` (API-FINDINGS, [ADR 0041](../../decisions/0041-operator-api-reads.md)):

- `limit` is 1 to 500, 100 by default.
- **Go on until `next_cursor` is `null`:** send the same request again with `cursor=` set to it. A page can have fewer rows than `limit`, or none, and still have a next one. Only `limit` may change between pages.
- A cursor is opaque. One used with another path or other filters is `400 validation_failed`.
- An unknown parameter is `422 invalid_request`, and a value outside its list is `400 validation_failed`, so a typo never reads as "nothing found".
- **`409 resync_required`:** the place a cursor or `updated_since` names cannot be followed any more. Start again without both, and replace what you kept.
- Reads are of any host, retired included, and are not audited.

### Findings (`GET /findings` and `GET /hosts/:id/findings`)

One finding is one advisory on one binary package of one host.

| Parameter | Values |
|---|---|
| `state` | `open`, `reopened`, `resolved`, or `active` (open and reopened) |
| `bucket` | `fix`, `attention`, `low_risk`, `ignorable`, or `not_triaged`. Active findings only |
| `severity` | `critical`, `high`, `medium`, `low`, `unknown` |
| `known_exploited` | `true` or `false`. A finding not triaged yet is in neither |
| `cisa_due_before` | A day, `2026-12-01`: findings of a CVE whose due date in CISA's catalog is before it. A CVE with no date there is left out, so this never lists every known exploited finding |
| `overdue` | `true` only: open findings past their [deadline](#deadlines-get-deadlines). One it leaves out is not known to be on time. `422` while no deadlines are set |
| `package` | A binary package's exact name |
| `cve` | A CVE id |

Without a filter, every finding is listed, resolved ones and those of retired hosts included. For the numbers of the dashboard, count the active findings of hosts whose `enrollment_state` is `active`.

**No findings is not "no vulnerabilities".** Each answer says what it rests on:

- `hosts` (or `host`) has each host's `evaluated` flag, times and `caveats`, exactly as the [compliance read](#compliance-get-hostsidcompliance) gives them. A host that is not evaluated keeps the findings of its last evaluation, at `last_evaluated_at`.
- `fleet` counts the active hosts that are not evaluated. They may have no finding here, and nothing is known of them.
- For one CVE, ask `/cves/:id`. An empty list for `cve=` does not say why it is empty.

**Following changes.** The last page of a listing carries `updated_since`.

1. List everything once, and keep each finding by its `id`.
2. Later, send the last page's `updated_since` as `updated_since=`. The answer has the findings that changed since, oldest change first, each as it is now, and in `deleted` those deleted since. Replace or add each finding by `id`, and remove the deleted ones.
3. Take `updated_since` from the last page of that answer for the next time.

- **Nothing is missed,** whatever order the server's transactions finish in. A finding that changed several times comes once, as it is now.
- **What can repeat:** a finding that changed while you were listing, or shortly before, can be in the listing and again, once, in a later follow-up. Two follow-ups never give the same change. After the server's database was restored, an unchanged finding can come again once.
- **It is not a time,** and it is never one you make up. It can be followed for 30 days. After that, or after the database was restored, the answer is `409 resync_required`.
- **Only `package` can be used with it.** With any other filter a finding that leaves the filter would silently stop appearing, so a listing with one gives `updated_since: null`, and sending both is `422 invalid_request`. Follow everything and filter what you receive.
- **Deleted findings** are resolved ones past the server's retention period (90 days by default). `deleted` can name an id you never had.
- **Not a change of the finding:** a new installed version that is still affected, a new severity or CVE id of its advisory, what CISA's catalog says (`kev`), or its `deadline`. Those five fields are read now. Nor is anything about the host, such as its hostname, its state, or whether it is evaluated.
- **So list everything again on a schedule,** for example once a day, and replace what you kept. Otherwise a copy that only follows changes can keep `unknown` for an advisory that has since become `critical`.
- **`changes_waiting: true`:** changes that are already made are held back, and come with a later follow-up. While it is true, no changes does not mean nothing changed. A transaction still running in the server's database holds them back, such as an import of advisories (up to 30 minutes for Ubuntu's). `null` in the fleet's list means that the server cannot tell, until its operator has built an index after an upgrade.

**`kev`** says what CISA's catalog gives for each of `cve_ids` it lists, now: `date_added`, `due_date` and `known_ransomware`.

- `due_date` is the day CISA sets for US federal agencies. It is not a deadline of yours, and the server calls nothing overdue by it.
- `null` means not known, never no. `known_ransomware` is `true` or `null`: the catalog says "Known" or "Unknown".
- An empty `kev` is no proof that nothing is exploited: the catalog may never have been imported, which `known_exploited: null` or the caveat `kev_data_stale` says.
- It can differ from `known_exploited`, which is from the last triage, until the re-triage run has reached the host.

**The fields** are described in the [schema](schemas/v1/findings.response.schema.json). `rule` is the triage rule that chose the bucket ([ADR 0032](../../decisions/0032-vulnerability-triage-buckets.md)). A `null` `bucket` on an open finding means it is not triaged yet, never that it is low risk.

### Deadlines (`GET /deadlines`)

How many days a finding with a fix may stay open, as this server's administrator set it (`policy`), and the active hosts' open findings by it (`counts`). Both are `null` while no deadlines are set. Setting them takes a shell on the server ([deadlines.md](../../operations/deadlines.md)).

Each finding carries its own in `deadline`, `null` when none are set or it resolved before it had one. Its `state`:

| `state` | Meaning |
|---|---|
| `overdue` | Its day has passed. Said on old data too |
| `due` | Its day is to come, and everything it rests on is known and recent |
| `unknown` | That cannot be said, and `reason` says why. **Never read it as on time** |
| `none` | It has no deadline: `no_fix`, `not_needed` (the fix is for something the host does not use, such as a kernel that is not running), `no_days` (none set for it), or `retired` |
| `met`, `missed` | How the last deadline of a resolved finding ended |

- **Reasons of `unknown`:** `not_worked_out` (a change was minutes ago, or the policy is new), `host_not_evaluated`, `package_report_old`, `advisory_data_stale`, `start_not_known` (the fix was there before the server recorded when; `due_at` is then the latest it can be), and `known_exploited_data_stale` (it would be due sooner if CISA listed it). A finding without a fix can be `unknown` too: on old data there may be one by now.
- **`counts.unknown`** counts the findings with a fix that are `unknown`, and `unknown_because` says why, each once. Expect many `start_not_known` in the first weeks.
- **`counts.hosts_not_worked_out`:** hosts that a new policy has not reached. Their findings are in no count yet.
- `overdue_since` is the first time it was overdue. It stays when a later policy moves the day, so a `due` or `met` finding can have one.
- `counts.hosts_unknown` hosts can have more overdue findings than are counted.
- CISA's own date is in `kev` and is not used.

### CVEs (`GET /cves/:id`)

Whether the fleet is affected. The id is a CVE's in any case. `answer` is one of three, for the fleet and for each host:

| Answer | A host | The fleet |
|---|---|---|
| `affected` | Has an open finding of it. One kept from an earlier evaluation counts | At least one active host is |
| `not_known` | Has none, and that proves nothing: see the reasons | No host is affected, and at least one is not known, or there is no active host |
| `not_affected` | Every package it reported was compared with current advisories that name the CVE for its distribution, and none is affected | Every active host is |

`not_known_because` counts the hosts by the first reason that holds:

| Code | Meaning |
|---|---|
| `not_evaluated` | The host is not evaluated now |
| `cve_not_in_data` | No advisory in force names the CVE for the host's distribution. **This is not proof of safety** |
| `advisory_data_stale` | The advisory data for the host's distribution is old, or was never imported in full |
| `advisory_data_unreadable` | The last full import could not read a record that may name this CVE. One that is another CVE's own record is ruled out |
| `matching_failed` | A re-matching run failed, or the host's own matching gave up, so its packages may not have been compared with the newest advisories |
| `matching_pending` | Such a run or job waits or is running, normally for minutes after an import or a report |
| `package_report_old` | The host's last package report is older than the dashboard's badge setting (3 days by default), or there is none |
| `package_report_pending` | The host's newest package list has not been matched yet |
| `packages_not_checked` | A package could not be compared with an advisory naming the CVE, or the host's report left a package out: an interrupted installation, or a line the agent could not read |
| `backport_not_compared` | The host has a backport of an affected source package, and there is no data for that source in the release the backport is built from |

- `answer=affected|not_affected|not_known` chooses the hosts listed (affected by default). For what is installed on one of them, use `/hosts/:id/findings?cve=`.
- `data` says how old each distribution's advisory data is, and how many records could not be read. `caveats` lists the fleet-wide codes.
- `known_exploited` is `null` when the server never imported CISA's catalog. `kev` is as in [Findings](#findings-get-findings-and-get-hostsidfindings): `null` in it means not known.
- **Not covered:** software that is not a package of the distribution. A vendor's `nginx` can have the flaw while the answer is `not_affected`. `not_affected_besides` counts the `not_affected` hosts with snaps, with packages from other apt sources or a vendor's repository, and those of which the server does not know (`baseline_unknown`: no config report from this machine, one over 3 days old, one that does not say its package sources, vendor packages or, on Ubuntu, snaps, or one from before the server's upgrade to this answer, until the next); `answer=not_affected` lists them with their caveats. A host's own `baseline_unknown` covers more than its software, such as a kernel that was not checked, so more hosts can have it than are counted here. Software installed without apt is never seen.

### Packages (`GET /hosts/:id/packages`)

The packages dpkg lists on the host, from its latest package report, by name and architecture.

- `known: false` means the server has no list of the host's current machine. `packages` is then `null`, never empty, and `not_known_because` says why: `reenrolled` (the rebuilt machine has not reported), `no_package_report`, `unsupported_package_manager` or `package_database_unreadable`.
- `unreadable: true` with `known: true`: the latest report could not read the package database, and these are the packages of the last one that could.
- `caveats` has the compliance read's codes that are about packages and their sources.
- When the host sends another list while you read, the next page is `409 resync_required`, so two lists are never mixed.

### SBOM (`GET /hosts/:id/sbom`)

The packages dpkg lists on the host, as a standard document for other tools ([SBOM-EXPORT](../../backlog/specs/sbom-export.md)). Any host, retired included. The whole list in one answer: there are no pages.

```sh
curl -fsS -H "Authorization: Bearer $CREDENTIAL" "https://<agent hostname>/api/operator/v1/hosts/12/sbom" -o host-12.cdx.json
curl -fsS -H "Authorization: Bearer $CREDENTIAL" "https://<agent hostname>/api/operator/v1/hosts/12/sbom?format=spdx" -o host-12.spdx.json
```

| `format` | Document | `Content-Type` |
|---|---|---|
| `cyclonedx` (default) | CycloneDX 1.6 JSON | `application/vnd.cyclonedx+json; version=1.6` |
| `spdx` | SPDX 2.3 JSON | `application/spdx+json` |

- **The time in the document is the package report's** (`metadata.timestamp`, `creationInfo.created`), not the request's, and `fleet-security:timestamp-is` says so. Check it: a host that stopped reporting still has its last SBOM. To order two exports, use `fleet-security:generated-at`, the time of the request.
- **Never an empty SBOM.** When the packages of the host's current machine are not known, the answer is `409 sbom_unavailable`, and `error.reason` is one of:

| Reason | Meaning |
|---|---|
| `reenrolled` | The rebuilt machine has not sent a package report yet |
| `no_package_report` | The host has not sent one yet |
| `unsupported_package_manager` | The host has no dpkg |
| `package_database_unreadable` | The latest report could not read the package database. `/packages` still gives the last list that could be read; an SBOM is not made from it |
| `no_packages_reported` | The report was empty, which no dpkg host can be |
| `distribution_unknown` | The host's current machine has not reported a distribution that a package URL can name: none yet, or an `ID` that os-release does not allow |

- **Package URLs:** `pkg:deb/debian/libstdc%2B%2B6@14.2.0-19?arch=amd64&distro=debian-13&upstream=gcc-14`. An epoch is part of a deb's version (`@1:1.3-1`). `distro` is the os-release `ID` and `VERSION_ID`. `upstream` is the source package, given for every package. It is not defined by the package URL specification: it is the name Syft and Grype use. The source's version is not known, so it is not given.
- **Vendor packages** (Docker, PostgreSQL's PGDG) are included, under the host's distribution as dpkg has them, and marked: `repository_url` in the package URL, the repository as `supplier`, and `fleet-security:vendor-repository`. A tool that ignores the marks compares them with the distribution's advisories.
- **A package without a mark is not known to be the distribution's.** Only allow-listed repositories are recognised, and only while `fleet-security:vendor-packages-known` is `true`: it is `false` without a config report of the last 3 days that could read them. A package upgraded since that report is unmarked until the next one.
- **What the server knows of the evidence** is in CycloneDX `metadata.properties`, and in SPDX `annotations` as `name=value`, each name starting `fleet-security:`: `timestamp-is` (`package-report`), `generated-at`, `host-id`, `enrollment-state`, `package-report-id`, `package-report-received-at`, `skipped-packages` (named by the report but not listed, such as an interrupted installation), `vendor-packages-known`, and one `caveat` for each code `/packages` gives.
- **Not covered:** snaps, containers, language packages and anything else installed without dpkg. CycloneDX `compositions` is therefore never `complete`: `incomplete` when packages were skipped or the host has snaps, else `unknown`. Licences, dependencies and checksums are not collected and not claimed.
- If the connection breaks, the JSON is cut off and does not parse. Ask again.

### CIS results (`GET /hosts/:id/cis-results`)

The host's result for each CIS-aligned rule, by rule key: the rows the compliance read counts, with the same `evaluated`, times, `score` and `caveats`. A host that is not evaluated has `results: null`. As there, never a rule's text or what the fact was, and the host by its id only: its name needs `hosts:read`. `excepted` is `true` for a failure that an [exception](#cis-exceptions-get-cis-exceptions) in force covers now: `result` is still `fail`, and `score` counts it. `reason` says in words why a rule has no pass or fail.

### Daily compliance totals (`GET /compliance/daily-totals`)

The fleet's CIS-aligned totals for each UTC day of a range, by distribution, for a trend in a report ([CIS-TREND](../../backlog/specs/cis-trend.md)). Counts only: no host and no rule. Not audited.

- **The range:** `from` and `to` are both included and both required (`422 invalid_request`), written `2026-12-01`, at most 366 days a request. Another form, a day that does not exist, `from` after `to`, or a longer range is `400 validation_failed`; any other parameter is `422 invalid_request`.
- **`days`** has the days with totals, oldest first. A day's totals are counted once, normally in the first hour after it ends (UTC), and never change. `taken_at` says when: after an outage it can be many hours later, and the totals are the fleet's state at that moment.
- **`missing_days`** names every other day of the range: missed (all through the next day the server was down, its job failed, or it was still copying the hosts' distributions after an upgrade), not over or not counted yet, from before the server kept totals, or past their retention (`FLEET_DAILY_TOTALS_DAYS`, 400 days). **Draw them as gaps.** The server never fills one in.
- **`distributions`** has one entry for each release of the fleet profile (`debian-13`, `ubuntu-26.04`), one for the hosts on another release (`not_in_profile`) and one for those that have not reported an operating system (`not_reported`), also when there is no such host. Together they are the fleet's active hosts. An entry for a new release appears from the day the server supports it, so accept names you do not know.
- **The counts** are the Compliance page's: `hosts_evaluated` have at least one result that passed, failed or could not be read, and `passed`, `failed` and `not_readable` add up those hosts' results. The pass rate is `passed / (passed + failed + not_readable)`. Only failures are split by severity. `excepted` and `excepted_by_severity` are the part of the failures that an exception covered when the totals were counted, after the exceptions whose last day it was had ended ([ADR 0044](../../decisions/0044-cis-exceptions.md)). They are in `failed` too, and 0 on every day from before exceptions existed. **With no host evaluated the counts are `null`, never zeros.** `hosts_not_evaluated` are in none of the counts: show them beside a pass rate.
- **`rules_changed: true`** says that a change to the rules for these hosts can have reached them since the previous day with totals, so the line can move with no host having changed. It does not say that it moved: a new title marks the day too. `false` says that no rule change reached them. A change marks every day until it has been evaluated on the whole fleet, normally one, or two around midnight UTC; when its evaluation failed, until it is retried. A rule that stops applying to a release marks that release as well. For `not_in_profile` and `not_reported` any rule change counts, since which rules apply to those hosts is not known.
- **What the counts do not say:** a host that stopped reporting keeps its last results until it is retired, and a report not yet evaluated is counted by the results before it. The host's own compliance read has a caveat for each.

### CIS exceptions (`GET /cis-exceptions`)

The exceptions to CIS-aligned rules that have not ended, in force and suspended, by id, 50 at most ([ADR 0044](../../decisions/0044-cis-exceptions.md)). Page with `after=` and `next_after`, as `GET /hosts`; any other parameter is `422 invalid_request`. One is for a host (`host_id`) or for every host with a `tag`, from `created_at` through `expires_on` (UTC). `state` is `suspended` when the rule was edited to a higher severity since: it then covers nothing. `excepted_hosts` counts the hosts in the fleet on which it covers a failure now, and is `null` for the seconds after a change while they are counted. It gives the operator's `reason`, and a host by `host_id` only: its name needs `hosts:read`. It does not say who made it: that is in the audit log. An exception on a retired host is left out. Exceptions are made on the server, not through this API.

### State checks

Every write checks the host's state after locking its row, in the transaction that makes the change. If the host changed while the request waited (its token redeemed, or an operator revoking, re-enrolling, or retiring it), the request gets the `409` for the new state and nothing is done.

## Requests and responses

- JSON over HTTPS, `Content-Type: application/json`. Every write sends a JSON object body, `{}` when it has no fields. A body is at most 64 KiB; a number longer than 32 digits outside a string is refused before parsing. The version is the path's (`v1`); bodies carry no `schema_version`.
- **An answer can gain fields** within `v1`, and the schemas here then have them. Ignore a field you do not know. A client that validates answers against its own copy of a schema needs the new copy after an upgrade that adds one ([upgrades.md](../../operations/upgrades.md) says which do).
- **Unknown fields are rejected** on writes (schemas here use only `properties`, `items`, and `additionalProperties`, so the check always applies; a composed schema is refused by the server and the contract spec) (`422 invalid_request`, with a `details` entry naming each one), unlike the agent API, which ignores and logs them: a typo such as `tag` for `tags` fails loudly. Wrong types and out-of-range values are `400 validation_failed`, as in the agent API.
- A response that carries an enrollment token sends it in the body only, once, with `Cache-Control: no-store`; never in a header, a log line, or an audit entry.
- Writes run in one transaction: a failed request leaves nothing half-written.

## Errors

The agent API's shape ([`schemas/v1/error.response.schema.json`](schemas/v1/error.response.schema.json)):

```json
{ "error": { "code": "scope_required", "message": "This credential does not have the scope this endpoint needs.", "request_id": "…" } }
```

| Status | Code | When |
|---|---|---|
| 400 | `validation_failed` | Not JSON, wrong type, value out of range (`details` lists each); a malformed query string |
| 401 | `unauthorized` | Missing, malformed, unknown, wrong, expired, or revoked credential; or revoked or replaced while a write waited |
| 403 | `scope_required` | The credential lacks the endpoint's scope |
| 404 | `not_found` | No such endpoint, an unknown id, or a host the credential may not act on (one answer for all) |
| 409 | `too_many_pending_hosts` | Pre-registering past the credential's cap of never-enrolled pending hosts |
| 409 | `host_exists` | Pre-registering a hostname a host that is not retired has; `error.host_id` names it |
| 409 | `host_enrolled` | A new token for a host that has enrolled (use `hosts:reenroll`) |
| 409 | `host_not_active` | Re-enrolling a host that is pending, revoked, or retired |
| 409 | `resync_required` | A `cursor` or `updated_since` that cannot be followed any more: start again without both |
| 409 | `host_retired` | A new token for, or retiring, a retired host |
| 409 | `sbom_unavailable` | The server does not know what the host has installed; `error.reason` says why ([SBOM](#sbom-get-hostsidsbom)) |
| 413 | `payload_too_large` | Body over the limit |
| 422 | `invalid_request` | An unknown field on a write (`details` names each); a list of hosts with neither `hostname` nor `all=true`; a range without `from` or `to`; an unknown query parameter; `updated_since` with a filter it cannot follow |
| 422 | `hostname_mismatch` | Retire, when the body's hostname is not the host's |
| 429 | `rate_limited` | Over a limit below; `Retry-After` says when to try again |
| 503 | `overloaded` | A pre-registration waited too long for its lock; `Retry-After` says when to try again |
| 500 | `internal_error` | A server fault; nothing internal is shown |

## Limits

All per server process, in memory, as the agent API's (with several processes, a client can get up to that many times each limit; a limit that must hold across processes belongs at the edge). Each is a setting ([configuration.md](../../operations/configuration.md), "Operator API"):

| Limit | Default | Setting |
|---|---|---|
| Reads per credential per minute | 120 | `FLEET_OPERATOR_API_RATE_LIMIT_PER_MINUTE` |
| SBOMs per credential per minute (they count as reads too) | 30 | `FLEET_OPERATOR_API_SBOM_LIMIT_PER_MINUTE` |
| Writes per credential per minute | 10 | `FLEET_OPERATOR_API_WRITE_LIMIT_PER_MINUTE` |
| Never-enrolled pending hosts per credential | 25 (then `409 too_many_pending_hosts`) | `FLEET_OPERATOR_API_MAX_PENDING_HOSTS` |
| Failed authentications per client address per minute (IPv6 per /64) | 60 | `FLEET_API_FAILED_AUTH_LIMIT_PER_MINUTE` (shared setting, separate counters) |

The failed-authentication lockout uses counters of its own, apart from the agent API's: a client probing this API from an agent's address does not lock that agent out, and the reverse. A key id that authenticated in the same process in the last 15 minutes still passes its address's lockout, so a client sharing the tool's address cannot lock the tool out.

## Audit and last use

Every write, every refused pre-registration, and every credential change is in the audit log, with the service credential as actor (shown with the operator who created it, or "command line"). Reads are not audited. Each credential records when and from which address it was last used: at most every 5 minutes, and at once when the address changes, so use from a new address shows on the credential page immediately.

## Example data

Examples use `*.example.lan` names, documentation addresses, and made-up ids, as the agent API's do.
