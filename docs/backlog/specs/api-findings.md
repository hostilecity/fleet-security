# API-FINDINGS: read findings, CVEs, packages and CIS results through the operator API

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Scopes `findings:read`, `packages:read`; CIS results use `compliance:read`.
- Schemas and examples in `docs/api/operator/`, tested as contract.
- `FleetCve` and the findings query are shared with CVE-SEARCH and EXPORT-CSV.

## Rules and edge cases

- `updated_at` is set before commit, so polling by it can miss a row that commits late. The change cursor is a sequence or transaction id with a safe upper bound (no older transaction still running). Retention deletes resolved findings: the contract says how a client learns of it. The index and its write cost are measured.
- Today `GET /hosts` needs a hostname: a paged list of the fleet is added, or a client cannot find the host ids.
- Page size 100 by default, 500 at most. Cursors are opaque and name their filter, so a changed filter with an old cursor is refused. The list of hosts keeps the `after=<id>` it already had: a host id is a place in any filter.
- Served only on the private hostname, as ADR 0033 says.
- Existing credentials gain no scope.

## Tests

- Contract specs; paging while rows change; statement counts; scope refusal.

## Open questions

None.

## Decided ([ADR 0041](../../decisions/0041-operator-api-reads.md))

- The change cursor is a transaction id with `pg_snapshot_xmin` as its end, not a sequence.
- Deletions are recorded by a trigger and told for 30 days; then, or after a restore, `409 resync_required`.
- Old or unreadable advisory data makes a CVE "not known", by FR-6.4 (review of #596).
- `updated_since` works with `package` and a host only. A listing with another filter gives none.
- A page looks at 20,000 findings at most, so it can be short with a next one.
- `GET /hosts?all=true` lists the fleet. Without `hostname` and `all` it is still `422`.
- CIS results give keys and results, never a rule's title: OP-COMPLIANCE keeps rule text inside the app.

## As built (#553)

| What | Where |
|---|---|
| Findings, listed or by change | `FleetFindings`, for EXPORT-CSV too |
| A CVE's three answers | `FleetCve`, for CVE-SEARCH too |
| The place in the changes | `FindingChanges`, `FindingDeletion`; triggers `vulnerability_findings_changed` and `_deleted` |
| Evaluation times and caveats | `HostComplianceRead.for_hosts`, the compliance read's own code for many hosts at once |
| Cursors and parameters | `OperatorApi::Cursor`, `OperatorApi::V1::ListParameters` |

- **Statements** (specs compare few rows with many): 14 for a page of findings (one for `kev`, #557), 15 with `cve=`, 22 for a CVE, 13 for packages and for CIS results, 4 for the list of hosts. A page with no host needs up to 4 fewer.
- **Measured** at 3,000,000 findings on 10,000 hosts, 500 rows a page, through the whole Rack stack on two shared CPUs, median of 7: a listing 212 ms, by severity 280 ms, a filter that keeps nothing 32 ms, changes 240 ms, one host 41 ms, a CVE on every host 243 ms, and one on none of them 699 ms. The write cost is in ADR 0041.
- **A CVE that affects no host** reads no config report since #614: what each host has that no advisory is compared with is stored as its report arrives (`host_configs.uncompared`). Measured at 4,600,000 findings on 10,000 hosts with 18 kB of facts each, every host with an apt source of its own: that count took 1.3 s before and 0.12 s now, and the whole answer takes 0.31 s, on two CPUs shared with other work.
- **For the owner to confirm:** the wording of the two scopes on the form for a new service credential.

## Left out

- Audit entries (AUDIT-STREAM), KEV due dates on findings (added by [KEV-DETAILS](kev-details.md)), a finding's decision and exposure points, CVE search over several ids and the dashboard's page (CVE-SEARCH).
