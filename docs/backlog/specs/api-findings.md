# API-FINDINGS: read findings, CVEs, packages and CIS results through the operator API

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Scopes `findings:read`, `packages:read`; CIS results use `compliance:read`.
- Schemas and examples in `docs/api/operator/`, tested as contract.
- `FleetCve` and the findings query are shared with CVE-SEARCH and EXPORT-CSV.

## Rules and edge cases

- Page size 100 by default, 500 at most. Cursors are opaque and name their filter, so a changed filter with an old cursor is refused.
- Served only on the private hostname, as ADR 0033 says.
- Existing credentials gain no scope.

## Tests

- Contract specs; paging while rows change; statement counts; scope refusal.

## Open questions

None.
