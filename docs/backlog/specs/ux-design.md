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

## Design

Drawn in [`docs/mockups/enterprise/`](../../mockups/enterprise/index.html). Everything here waits for the owner's approval; the index holds the five questions, each with a recommendation.

- **One direction, not several.** The brand's own idea, signal lamps on an equipment panel, taken further. One accent (petrol), calm surfaces, rules one pixel wide instead of boxes, and status colours used for status only.
- **The panel** (`panel.html`) is the overview's first element: every active host is a lamp, grouped by exposure tier.
  - Up to 24 hosts each lamp has its name. Up to 200 there is one lamp a host. Above that one lamp stands for a fixed number of hosts (100 at 10,000), rounded up per group, so one known exploited host always lights a lamp.
  - Filled: reporting. A ring: silent, shown as last known. An unlit socket: not evaluated, in a group of its own, never counted as low.
  - Each group's count and name are a link to the list it counts. Lamps are pointer shortcuts, hidden from assistive technology and the tab order, because the list says the same.
  - It reads tier counts and, up to 200 hosts, one row a host from the summaries. No score is invented.
- **Navigation** as in UX-SHELL, in a rail that becomes a menu below 900 pixels. Data freshness and the live state sit at its foot on every page. A page repeats staleness only when its own figures depend on the stale source.
- **Host list**: search, one Filter button holding every filter of today, removable chips, saved views, columns, two row heights, and a selection bar. Compact rows drop second lines except a qualifier ("As of 23 days ago", why a host is not evaluated).
- **CVE answers**: affected, not affected and not known are always shown together. "Not affected" is tinted only when no evaluated host is affected, and the hosts not known stay beside it.
- **Exceptions**: the pass rate without exceptions is the large figure and the one with them is beside it. Suspended and soon-ending exceptions come first.
- **Do next** follows the order in UX-OVERVIEW. Reboots only list their hosts, because there is no reboot task (DEC-14). Overdue work is not drawn before SLA-POLICY.
- **Tokens** are at the top of `enterprise.css`: surfaces, text, lines, accent, status, the panel, type, space, elevation, shape, motion. The dark set replaces colours only. The index lists each text and status colour with its contrast ratio; the lowest is 4.5 for text and 3 for shapes, or better.

## Checked (2026-12-27)

- axe-core (WCAG 2.0 to 2.2 A and AA, and best practice) over every screen in both themes at 1440, 768 and 390 pixels: no violation. The phone page's frames were left out of its own run, since each framed screen has its own.
- No page scrolls sideways at any of the three widths. Wide tables scroll in their own box. Every request is to a local file.
- One made-up fleet of 148 hosts feeds every screen, so tiers, statuses, findings, checks and exceptions add up across them.

## Tests

- axe-core over every screen in both themes, at 1440, 768 and 390 pixels wide.

## Open questions

- The five on the mockups' index: the panel, the front page, deadlines, the default theme, the default row height.
