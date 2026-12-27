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

None.
