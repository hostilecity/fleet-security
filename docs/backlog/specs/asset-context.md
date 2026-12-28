# ASSET-CONTEXT: owner, environment, criticality and internet exposure per host

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The model and API may merge first. A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- Columns on `hosts` with check constraints, copied to `host_compliance_summaries` with indexes, because the fleet list filters there (ADR 0026); `teams` or free-text owner stays a string until ACCESS-ROLES defines groups.
- Operator API: optional fields on create, and `PATCH /hosts/:id/context` under a new scope `hosts:context`. It keeps ADR 0033's rule: a credential writes only to hosts its lineage pre-registered.

## Rules and edge cases

- This issue stores and shows context only. RISK-CONTEXT changes scoring.

## Tests

- Model, API contract and audit specs.

## Open questions

None that block slice 1. For the owner to confirm: the wording below, and an environment as a free label rather than a fixed list.

## Slices

1. **The model, the audit, the command line and the operator API** (as built, below). No new view.
2. **The dashboard:** the form on a host, setting it in bulk by tag, the values on the host page, and the fleet list's filters, after the owner approves a mockup. It uses `Host#set_context!`, `AssetContext.set_for_tag!` and `AssetContext.filter`, and closes the issue. Setting by tag runs in a job, never in the request: 1,000 hosts took 9 s (review of #636).

## Decided

- **NULL is not set**, in the database, the API (`null`) and the filters (`not_set`). There is no default, so no host is ever said to be low, or not reachable, because nobody answered. "Not set" in any spelling is refused as an owner or an environment, so it can be the filter's word. An owner is stored in Unicode's composed form (NFC), and one with invisible, bidirectional or control characters is refused, so none looks blank or like "Not set".
- **An environment is a label** of the operator's own, normalised as a tag (1 to 32 lowercase letters, digits, `-`, `_`). Organisations name theirs differently, and nothing in the product depends on the name. A criticality is a fixed list, since RISK-CONTEXT gives each value a factor.
- **Internet exposure is what an operator says.** The server does not test it, and an agent cannot set it.
- **Setting them at pre-registration needs only `hosts:preregister`,** so credentials that have it already can do this too, from the upgrade on. The host is the credential's own and new, it can be done once, it is audited, and the tags that scope sets already do more. For the owner to confirm. Changing them later needs `hosts:context`, which implies no other scope and which no existing credential gains.
- **A change is a "Host edited" entry**, as any other edit, by the operator, the credential, or the system for the command line. What is set already writes none.
- **Retired hosts are kept as they were**, checked under the row lock (`409 host_retired`).
- **In bulk, each host has its own transaction and entry.** The values are checked before the first host, and only they are checked: a host whose name, description or tags break a newer rule is still set. A tag is where the values go once, not a rule: a host that gets the tag later is not set.
- **No ADR.** The own-hosts rule and the scopes follow ADR 0033 as it is, and the copies ADR 0026.

## As built, slice 1 (#558)

| What | Where |
|---|---|
| The values, their rules, the filter, and setting them by tag | `AssetContext`, in `Host` |
| The checks on `hosts`, and the copies and indexes on the summaries | migrations `20261229005581` to `4`, `host_compliance_summaries_sync` v05, `host_compliance_summaries_changed` v09 |
| The scope | `20261229005585`. It adds to the list in force, so it takes no scope away. It must run after the scope migrations of #553, #580 and #570, which write their whole list and would drop `hosts:context`: this merges after #596, #615 and #634 |
| The API | `PATCH /hosts/:id/context`, the fields on `POST /hosts` and in every host, the filters on `GET /hosts?all=true` |
| The command line | `bin/rails hosts:set_context`, for one host or a tag |

- **On a live table:** no row is rewritten, and no transaction locks both tables. The checks are added NOT VALID and validated after, and the indexes are built concurrently. With 100,000 hosts on two shared CPUs the two table changes took 7 ms and 15 ms, the validation 0.2 s and the four indexes 1.8 s.
- **Measured** with 100,000 hosts: a filtered page of 500 took under 80 ms in the database, the longest being the first read of a value that 1% of the hosts have.

## Wording for the owner

Already visible with slice 1, each beside others of its kind:

- `hosts:preregister` on that form now also says that it sets the four on the hosts it creates.
- The scope on the form for a new service credential: "Set the owner, environment, criticality and internet exposure of its own hosts." `hosts:read` now also names the four.
- The audit log's fields: Owner, Environment, Criticality, Reachable from the internet.

Proposed for slice 2:

| Where | Words |
|---|---|
| Host page, a panel | "About this host"; Owner, Environment, Criticality, Reachable from the internet; "Not set"; button "Edit" |
| The form's choices | Criticality: Not set, Low, Normal, High, Critical. Reachable from the internet: Not set, Yes, No |
| The form's one hint | "Your own answer. It is not tested." (under Reachable from the internet) |
| Fleet filters | Owner, Environment, Criticality, Internet; first choice "Any", last "Not set" |
| In bulk | "Set for a tag"; "12 hosts have this tag. Only what you fill in changes."; button "Set on 12 hosts"; then "9 hosts changed. 3 had these values already." |
