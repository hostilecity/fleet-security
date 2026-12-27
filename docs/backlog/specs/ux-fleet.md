# UX-FLEET: a fleet list with quick filters, saved views and column choice

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- `saved_views` (operator, page, name, query string validated against the page's permitted parameters).
- The explanations now shown above the list move beside the thing they explain.

## Rules and edge cases

- At most 50 views an operator. A view holds parameters, never a URL.
- Keyset paging and the statement count do not change.

## Tests

- Request specs for views, including another operator's view returning 404.

## Open questions

None.
