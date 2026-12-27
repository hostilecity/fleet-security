# UX-SHELL: grouped navigation, page headers and a responsive app shell

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- Navigation groups: Overview, Fleet, Risk (findings, CVEs, decisions), Compliance (results, rules, exceptions), Operations (tasks, agents), Administration (data sources, alerts, audit log, settings).
- Tokens and components from UX-DESIGN replace the values in `application.css`.

## Rules and edge cases

- URLs do not change here (UX-OVERVIEW moves the fleet list, with a redirect), so bookmarks and alert links keep working.
- Turbo morphing, live refresh and `keep-edits` behave as before. An open menu, popover or disclosure stays open and ticked rows stay ticked through a live refresh.
- No build step: importmap, Propshaft and plain CSS stay.

## Tests

- Existing request, accessibility and live-stream specs, plus a spec that every dashboard GET route appears in or under a navigation group.

## Open questions

None.
