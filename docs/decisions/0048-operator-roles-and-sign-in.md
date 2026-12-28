# ADR 0048: Operator roles, host limits, and sign-in with any OpenID Connect provider

- Status: Proposed, for the owner to decide. Nothing here is built
- Decision issues: [#574](https://github.com/hostilecity/fleet-security/issues/574) (ACCESS-ROLES, part A) and [#576](https://github.com/hostilecity/fleet-security/issues/576) (ACCESS-OIDC, part B)
- Requirements: `FR-6.13`, `FR-S.3`, `FR-S.4`, `NFR-1`
- If accepted: extends [ADR 0006](0006-operator-authentication.md) with roles, and part B supersedes its Google-only sign-in. The authenticator code of ADR 0006 and the operator API of [ADR 0033](0033-operator-api.md) stay

## Questions for the owner

| # | Question | Recommended |
|---|---|---|
| 1 | Do you accept the four roles and the permission table as drawn, each role including the one below it? | Yes |
| 2 | Is one role and one host limit per person enough for now, so nobody can be "viewer everywhere, operator on web"? | Yes |
| 3 | Should one OpenID Connect sign-in replace the Google-only code, with Google as its default and one provider per server? | Yes |
| 4 | Do we keep our own authenticator code for sensitive actions, even when the provider has already asked for one? | Yes |
| 5 | Which provider can you test with: Entra ID, Okta, Keycloak or authentik? | Keycloak |

## Context

Anyone on the allowlist can do everything: accept a risk, switch a rule off, run a task on every host. That suits one owner. An organisation needs people who only look, people who judge findings, and people who act, sometimes on part of the fleet. It also has an identity provider that is rarely Google.

The routes were read from `enterprise-ui-next` (`f6f5f9d9`) and the open pull requests that add dashboard routes: alerts (#632) and starting load tests (#618). The other open pull requests add none. That is 160 actions: 155 are in the table below, checked by a script, and 5 need no permission.

# Part A: roles

## Decision

### 1. Four roles, each including the one before it

- **Viewer** sees hosts, findings, compliance and tasks.
- **Analyst** also judges: decisions, exceptions, alert rules, exports, the audit log.
- **Operator** also acts on hosts: adds, edits and retires them, runs tasks, updates agents.
- **Administrator** also changes what everyone relies on: rules, settings, credentials, where data is sent, and operators.

*Rejected:* analyst and operator as separate branches, so that nobody both accepts a risk and patches it. It is a real control, but a small team would make everyone an administrator to get round it. Every decision is audited with its author. *Rejected:* custom roles. A fixed table can be published and tested.

### 2. The permission table

Each controller action has exactly one permission. A confirmation page needs the permission of the action it confirms. The **limit** column says what happens for someone limited to some hosts (section 3): *theirs* means only those hosts are shown or changed, *refused* means the permission is not held at all.

| Permission | Covers (controller and actions) | Viewer | Analyst | Operator | Admin | Limit |
|---|---|---|---|---|---|---|
| `account.own` | `second_factors` all | yes | yes | yes | yes | no host data |
| `hosts.read` | `overview`, `hosts#index` `#show`, `host_configs`, `host_packages`, `host_vulnerabilities`, `host_tasks`, `risk`, `cves`, `compliance`, `cis_exceptions#index`, `tasks`, `task_batches` | yes | yes | yes | yes | theirs |
| `catalog.read` | `rules#index` `#show`, `rule_versions`, `data_sources#show` `#import`, `evaluation_runs#progress`, `agent_releases#index` | yes | yes | yes | yes | theirs, where a page names hosts |
| `hosts.request_reports` | `host_actions#request_reports` | | yes | yes | yes | theirs |
| `risk.decide` | `finding_decisions` all; `cis_exceptions` except `#index` | | yes | yes | yes | theirs |
| `exports.create` | EXPORT-CSV, not built yet | | yes | yes | yes | theirs |
| `audit.read` | `audit_entries` | | yes | yes | yes | refused |
| `alerts.manage` | `alert_rules`, `alert_deliveries` all | | yes | yes | yes | refused |
| `sources.refresh` | `data_sources#confirm_refresh` `#refresh`, `evaluation_runs#retry` | | yes | yes | yes | refused |
| `hosts.edit` | `hosts#edit` `#update` | | | yes | yes | theirs, not tags |
| `hosts.control` | `host_actions`: revoke, re-enroll, retire; `likely_terminated_retirements` | | | yes | yes | theirs |
| `tasks.run` | `task_creations`, `task_cancellations` all | | | yes | yes | theirs |
| `hosts.add` | `hosts#new` `#create`, `approvals`, `agent_installs` | | | yes | yes | refused |
| `agents.update` | `agent_releases#import` `#upload`, `rollouts` all | | | yes | yes | refused |
| `system.read` | `failed_jobs` | | | yes | yes | refused |
| `rules.manage` | `rules` except `#index` `#show`; `rule_imports` all | | | | yes | |
| `sources.import` | `data_sources#upload` `#confirm_withdrawals` | | | | yes | |
| `alerts.destinations` | `alert_destinations` all | | | | yes | |
| `settings.manage` | `settings`, `task_settings` all | | | | yes | |
| `credentials.manage` | `service_credentials` all | | | | yes | |
| `load_test.run` | `load_tests`, `load_test_runs` all | | | | yes | |
| `operators.manage` | The operators page, not built yet | | | | yes | |

Without a permission, and still so: `sessions` and `pages#privacy` (signed out), and `/cable`, which checks the session itself.

The placements most open to argument:

- **Rules and uploaded advisory data are the administrator's.** Switching a rule off, or loading a file that withdraws advisories, makes problems disappear for everyone. An exception or a decision names its hosts, its author and its end.
- **Alert rules are the analyst's, destinations the administrator's.** A destination decides where the fleet's findings go.
- **Agent updates are the operator's.** A release is installed only if its signature is ours, and whoever is on duty must be able to halt a rollout.
- **Viewers do not read the audit log.** It holds operators' addresses. A host's page keeps its own recent entries.

### 3. A limit to hosts with given tags

A viewer, analyst or operator can be limited to one or more tags. They then have the hosts with **any** of those tags, read on every request. An administrator is never limited. "Whole fleet" is stored as such, not as an empty list: no tags means no hosts, so a lost value never opens everything.

- **Tags become access.** Once a tag limits someone, only an administrator can add it to a host or remove it from one. A limited operator changes no tags. *Rejected:* a separate list of host groups. It says the same thing twice, and task targets, exceptions and alerts already use tags.
- **Naming a tag to act on it.** A limited person can choose only their own tags for a task or an exception. Every host with that tag is theirs, later ones included, so the action cannot spill over. As a filter, any tag works and finds only their hosts.
- **Outside is 404,** the same as a host that does not exist. A page they may not open is 403. Menus and buttons leave out what a person cannot do.
- **Writes check again under the host's row lock,** so a tag removed meanwhile counts.
- **Shared things.** A task batch or exception shows when it touches one of their hosts, with only those counted and the rest not mentioned. They can cancel a batch, or change or end an exception, only when everything in it is theirs.

*Later, if question 2 is answered no:* several grants per person. Every check already asks "which hosts for this permission", so grants could be added without touching the pages.

### 4. What a limit does to fleet-wide figures

| | Limited person gets |
|---|---|
| Counts by status, risk, compliance and severity; tag list; likely terminated; decisions due; tasks; one CVE's hosts | Computed from their hosts |
| Trends over days, the most widespread CVEs, quick wins, checks ranked by failures, hosts per rule, "since yesterday", rollout progress, approvals waiting | Not shown, and the page says so |

The second group is precomputed for the whole fleet ([ADR 0026](0026-dashboard-summaries-and-keyset-pages.md), [ADR 0037](0037-per-rule-fleet-counts.md)). Computing it per person would read every finding or result, and keeping it per tag would multiply the tables.

**Zero must not mislead.** Every figure and every "not affected" answer of a limited person says it covers only the hosts they can see. The fleet's size is not treated as secret. Host names, states and findings are.

- **Live updates** carry no data today: a message only tells a page to load itself again, and that load is checked. A spec keeps it so. An open connection is rechecked every 30 seconds, as now. What remains visible is that something, somewhere, changed.
- **Search** in every box filters by limit first, so a hidden host never changes a count, a page or a suggestion.
- **Exports** record the role and limit they were made with. The download is refused if the person's access has changed since.

### 5. The second factor

- **No existing requirement is relaxed.** A role says who may, the code says it is really them. No role skips it.
- **New:** adding or removing an operator, and changing a role or a limit, need a new code every time, not the 5-minute window.
- **You cannot change your own role or limit on the page.** It prevents locking oneself out by mistake.

### 6. Existing operators and the command line

- **At upgrade every address on the allowlist becomes an administrator,** those who never signed in included, since each has full access today. Nobody loses anything until someone chooses.
- The role and limit are kept on the allowlist entry, which exists before the first sign-in and is already read on every request.
- `operators:allow EMAIL=... [ROLE=viewer] [TAGS=web,db]`. Without `ROLE` it gives administrator while there is none, and viewer after that. It prints which.
- New: `operators:role EMAIL=... ROLE=... [TAGS=...]`. `operators:list` shows role and limit. `operators:disallow` stays.
- A shell on the server is above all roles, as now. Its changes are audited as the system.

### 7. The last administrator

A database trigger refuses to remove or demote the last administrator who has signed in, from the dashboard, the command line or SQL. It takes a lock first, so two administrators cannot remove each other at once. Someone who was added but never signed in does not count, because the address may be a typing error. A role that comes from the provider follows the provider (part B).

### 8. Audit

New entries: `operator.role_changed` and `operator.limit_changed`, with before and after. `operator.allowed` gains the role and limit. Refused writes are recorded as `access.refused` with the permission, at most one a minute per person and permission, so nobody can flood the log. Refused reads go to the server log only.

### 9. Operator API credentials

Credentials are not operators, and roles do not reach them. They keep their own scopes and see the whole fleet, which is why only administrators create, replace or revoke them.

- No scope manages operators.
- A credential keeps working when the person who made it is demoted or removed: a tool must not stop because someone left. The removal page lists that person's live credentials.
- A new host pre-registered with a tag that limits someone becomes visible to them. That is accepted: the credential can tag only hosts it creates.
- A tag limit on a credential can be added later without breaking one.

### 10. Enforcement

- `requires_permission "tasks.run", only: :create` in each controller, checked right after sign-in and before the second factor or any lookup. **An action that declares none is refused.**
- One table in code holds permissions, roles and limits. The published page in `docs/operations/` is compared with it by a spec.
- **Specs by enumeration,** as `dashboard_access_spec.rb` does for sign-in:
  - every route has one known permission;
  - every role against every route gives the table's answer;
  - a limited person requests every route with one host inside and one outside: no response contains the outside host's name, and every address naming it is 404. New pages are covered without anyone remembering to.
- Hosts are found through one method that takes the person and the permission. *Rejected:* a default scope on `Host`, which jobs and the agent API would silently inherit. *Rejected:* PostgreSQL row security: the app has one database role, and connections are shared.

### 11. Performance

No statement is added to a request: the allowlist look-up returns the row instead of whether it exists. The limit uses the existing index on `hosts.tags`. Measured with 100,000 hosts (PostgreSQL 16, two shared CPUs, summary rows without findings, so rough):

| Sum over the host summaries | Time |
|---|---|
| Whole fleet, as today | 34 ms |
| Limited to 1,000 hosts | 18 to 24 ms |
| Limited to 10,000 hosts | 24 to 31 ms |
| Limited to 50,000 hosts | 45 to 57 ms |

A page of 100 hosts by name took 1 ms for a limit of half the fleet and 36 ms for 1 in 100. Slice 3 measures the other sorts and the CVE pages.

# Part B: signing in

## Decision

### 12. One generic OpenID Connect client, one provider per server

- **Google becomes a preset,** not separate code. An installation with today's `GOOGLE_*` settings keeps working unchanged. Others set an issuer, a client id and a secret.
- **One provider at a time.** Nobody has to be matched across two, and one provider's answer cannot be passed off as another's. *Rejected:* a second provider beside Google, which keeps two code paths and raises exactly those questions. *Rejected:* SAML. Bridges such as Keycloak cover it.
- **Checks:** discovery over HTTPS, authorization code with PKCE (S256), state, nonce, exact issuer, audience, expiry, and a signature with an asymmetric algorithm from a fixed list. Settings come only from the server's environment, so no page can point sign-in elsewhere.
- **The server starts when the provider is down.** Only signing in fails.

### 13. Who someone is

- An operator is **issuer and subject**. Existing Google operators get Google's issuer and keep their subject, history and authenticator.
- An allowlisted address is an invitation. The first sign-in with that address, **stated as verified by the provider**, claims it. After that only the subject counts, and a changed address is just a new label.
- Some providers, Entra ID among them, do not normally state that an address is verified. There, use groups, or invite by subject. A refused sign-in logs its issuer and subject so that the command line can allow it.
- Changing provider means inviting people again. Accounts are never joined by address.

### 14. Groups to roles

- Off by default. When on, a map from group to role and limit decides at each sign-in, and the allowlist is not used. Someone in no mapped group is refused.
- With several groups the highest role wins, with the hosts of all groups that give that role.
- Roles from groups cannot be edited here. The map is changed with `operators.manage` and a new code, or on the command line.
- **A leaver keeps access until their session ends,** 12 hours at most by default. An administrator can end it at once, and ACCESS-SCIM automates it.
- Google puts no groups in its sign-in, so a Google installation assigns roles here. Entra ID leaves the list out for people in very many groups: that is refused with the reason, never read as "no groups", and the guide recommends its app roles.

### 15. The second factor stays ours

Our code protects a stolen session, minutes or hours after signing in. The provider's check happened before that. Providers also describe their checks too differently to rely on. *Rejected:* trusting the provider's "multi-factor" claim.

Setting up an authenticator still needs a fresh sign-in. We ask the provider for one and check its time where it is given.

### 16. Break glass

`bin/rails operators:break_glass EMAIL=...` prints a random code for one administrator: valid 10 minutes, usable once, stored only as a hash. It is typed on the sign-in page and gives a session of 1 hour.

- It names an existing administrator, or creates one if there is none.
- Making and using it are both audited, and every page shows the session is one.
- Sensitive actions still need the authenticator, which works without the provider. The session cannot set up a new one.
- Attempts are limited per address, and every failure gives the same answer.
- If Cloudflare Access depends on the same provider, use the internal address. The guide says how.

*Rejected:* a permanent local password. It would be the one account no provider controls.

# Both parts

## Threats

These rows join the threat model with the slice that builds each.

| ID | Threat | Mitigation | Left over |
|---|---|---|---|
| G1 | A new page forgets its check (E) | Refused without a declaration; route enumeration | |
| G2 | A limited person learns of other hosts through an id, count, search, export or live update (I) | 404, one way to find hosts, the outside-host spec, updates without data | Fleet size, and that something changed |
| G3 | Someone widens a limit by editing tags (E) | Such tags are the administrator's | A new API host can carry one |
| G4 | A stolen administrator session creates an accomplice (E) | New code each time, not on oneself, audited | A phished code, as H6 |
| G5 | Access outlives a demotion (E) | Read on every request, live connections within 30 s, exports checked at download | Tasks already queued run; an administrator can cancel them |
| G6 | Everyone is locked out (D) | Last-administrator trigger, break glass | |
| G7 | Someone takes an account by setting a known address at the provider (S) | Issuer and subject; verified address only, once | A first sign-in by the wrong person, if the provider verifies wrongly |
| G8 | A forged, replayed or swapped token (S) | The checks of section 12, a spec for each | |
| G9 | The provider, or its administrator, makes itself administrator here (E) | Our authenticator for sensitive actions; group mapping off by default; sign-ins audited | Can read everything, and change what needs no code. Trusting a provider means this |
| G10 | A leaked break-glass code (S) | 10 minutes, once, audited, no authenticator set-up | Whoever has the server's shell is already above it |

## Slices

| Slice | What | Before it merges |
|---|---|---|
| A1 | Table, declarations, enumeration specs, command line, last administrator. Everyone an administrator, so nothing looks different | This ADR |
| A2 | Operators page, 403 page, menus and buttons by role | Mockup approved |
| A3 | Limits. `TAGS` is refused until every read and write honours it, so there is never a limit that only partly holds | Mockup of the limited view approved |
| B1 | Generic client, Google as preset, issuer and subject | A1; the owner's test provider |
| B2 | Groups to roles | A3 |
| B3 | Break glass | B1; mockup approved |

## Consequences

- Every new dashboard action needs a permission, and every new page has to say what a limited person sees. That is the lasting cost.
- Tags that limit someone need more care than labels. An organisation should keep a few for access, such as `team-web`.
- Limited people see less of the overview. Per-tag trends would be an issue of their own.
- The privacy page and the setup guide name Google and change with B1. So does the content security policy, which must allow the configured provider.
