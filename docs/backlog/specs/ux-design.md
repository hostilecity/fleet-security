# UX-DESIGN: design system and mockups for the refreshed dashboard

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Screens: sign-in, overview, fleet list, host overview, host vulnerabilities, fleet-wide CVE search and CVE page, compliance with an exception, alerts (rules, a rule's form, deliveries), first run (empty fleet), and the narrow layout of the overview and fleet list.
- Tokens as CSS custom properties, named by role (`--surface`, `--text-muted`, `--status-critical`), with a dark set. The self-hosted fonts stay.
- Components: side navigation, page header, stat tile, severity and tier marks, bucket bar, trend, data table with row link, filter bar with chips, drawer, dialog, toast, empty state, skeleton.

## Rules and edge cases

- Colour never carries meaning alone: each status has a word or a shape.
- Help text moves behind a disclosure or into the docs. What stays on screen is what the operator decides with. The honesty rules of VT-M5 stay: not evaluated is never shown as zero, and stale data says so.
- No inline styles or scripts, so the screens work under the app's Content Security Policy.

## Tests

- axe-core over every screen in both themes, at 1440, 768 and 390 pixels wide.

## Open questions

- Which of the proposed directions to build.
