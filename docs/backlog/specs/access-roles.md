# ACCESS-ROLES: roles and host groups for operators

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The ADR's permission table is approved by the owner before slice 2 merges. A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- Sliced: (1) ADR, permissions and enforcement with every current operator an administrator; (2) operator management page; (3) tag scoping.
- A `requires_permission` declaration per controller action, checked by route enumeration as the host separation spec does.

## Rules and edge cases

- Denied is 403 for a page and 404 for a host outside the scope.
- Summaries are fleet-wide sums: a scoped operator's totals are computed from their hosts, or not shown.
- Role changes need the second factor and are audited; they apply on the next request.

## Tests

- The whole matrix, role by route; scoping of counts, Turbo streams and exports.

## Open questions

- The four roles and their permission table are in the ADR for your approval.
