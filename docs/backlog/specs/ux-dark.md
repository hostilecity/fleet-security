# UX-DARK: dark theme that follows the system or the operator's choice

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- A `theme` preference on the operator, rendered as an attribute on `<html>` by the server, so no script runs before paint.

## Rules and edge cases

- Printing always uses the light theme.

## Tests

- A token contrast spec; request specs for the preference.

## Open questions

None.
