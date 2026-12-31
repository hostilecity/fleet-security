# UX-DESIGN: design system and mockups for the refreshed dashboard

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Changed by [OVERVIEW-STRIP](overview-strip.md) (owner, 2026-12-31):** a strip has the panel's place at the top of the overview, at every fleet size. What this file says of the panel is what was built first.

## Scope

- Screens: sign-in, overview, fleet list, host overview, host vulnerabilities, fleet-wide CVE search and CVE page, compliance with an exception, alerts (rules, a rule's form, deliveries), first run (empty fleet), and the narrow layout of the overview and fleet list.
- Tokens as CSS custom properties, named by role (`--surface`, `--text-muted`, `--status-critical`), with a dark set. The self-hosted fonts stay.
- Components: side navigation, page header, stat tile, severity and tier marks, bucket bar, trend, data table with row link, filter bar with chips, drawer, dialog, toast, empty state, skeleton.

## Rules and edge cases

- Colour never carries meaning alone: each status has a word or a shape.
- Help text moves behind a disclosure or into the docs. What stays on screen is what the operator decides with. The honesty rules of VT-M5 stay: not evaluated is never shown as zero, and stale data says so.
- No inline styles or scripts, so the screens work under the app's Content Security Policy.

## Design

Drawn in [`docs/mockups/enterprise/`](../../mockups/enterprise/index.html). The owner approved every screen on 2026-12-27 (PR #594).

- **One direction, not several.** The brand's own idea, signal lamps on an equipment panel, taken further. One accent (petrol), calm surfaces, rules one pixel wide instead of boxes, and status colours used for status only.
- **The panel** (`panel.html`) is the overview's first element: every active host is a lamp, grouped by exposure tier.
  - In light it has no box: its sentence, lamps and figures stand on the page, in line with the sections below. In dark it is an ink panel (decided 2026-12-29, below).
  - Up to 24 hosts each lamp has its name. Up to 200 there is one lamp a host. Above that one lamp stands for a fixed number of hosts (100 at 10,000), rounded up per group, so one known exploited host always lights a lamp.
  - Filled: heard from in the last day (a stale agent among them; the Agents section counts those). A ring: silent for longer, shown as last known. An unlit socket: not evaluated, in a group of its own, never counted as low.
  - Where a lamp stands for many hosts it cannot show silence, so each group gives its silent hosts as a number.
  - The sentence above it counts over the hosts evaluated ("2 of 141 evaluated hosts"), never over the whole fleet.
  - Each group's count and name are a link to the list it counts. Lamps are pointer shortcuts, hidden from assistive technology and the tab order, because the list says the same.
  - It reads tier counts and, up to 200 hosts, one row a host from the summaries. No score is invented.
- **Navigation** as in UX-SHELL, in a rail that becomes a menu below 900 pixels. Data freshness and the live state sit at its foot on every page. A page repeats staleness only when its own figures depend on the stale source.
- **Host list**: search, one Filter button holding every filter of today, removable chips, saved views, columns, two row heights, and a selection bar. Compact rows drop second lines except a qualifier ("As of 23 days ago", why a host is not evaluated).
- **CVE answers**: affected, not affected and not known are always shown together. Silent hosts inside an answer are counted beside it ("4 as last known"), since they were last matched on an old report. "Not affected" is tinted only when no evaluated host is affected, and the hosts not known stay beside it.
- **Exceptions**: the pass rate without exceptions is the large figure and the one with them is beside it. Suspended and soon-ending exceptions come first. Checks that are not readable are counted apart wherever a pass rate is shown, since they are in its divisor.
- **Updates.** The task covers every package on a host, never a chosen one, on at most 25 hosts a batch, and only where the VM enables it (ADR 0014, ADR 0016). So a button says "all packages", and above 25 hosts it shows the hosts instead. The confirmation (`task-confirm.html`, and `task-confirm-batch.html` for more than 3 hosts) lists the hosts left out with the reason, and asks for the number typed and the second factor. It says what is held back (an update that would add or remove a package, one Ubuntu is still phasing in, a package on hold) and that a task stopped after 60 minutes can leave the package database needing repair. Since the fix itself can be held back, the overview says an update "has the fix", not that it clears the finding. UX-HOST builds it. It is today's confirmation in the new look; no rule of it changes.
- **Jumps are marked** (VT-M5 rule 7): each 30-day line has a dashed mark on the days in `vulnerability_daily_totals.marks`, named in words under the table.
- **Narrow lists.** A column is hidden by its class, never its position, and the Columns menu says when one has no room. Compact rows keep the Needs attention count (VT-M5 rule 3) and every "as of".
- **Actions are buttons in forms** (`button_to`) and look the same in menus and rows as links do (`.menu`, `.btn`, `.link-btn`).
- **Do next** follows the order in UX-OVERVIEW. Reboots only list their hosts, because there is no reboot task (DEC-14). Overdue work is not drawn before SLA-POLICY.
- **Tokens** are at the top of `enterprise.css`: surfaces, text, lines, accent, status, ink (`--panel`), the overview's panel (`--board`, `--lamp`), type, space, elevation, shape, motion. The dark set replaces colours, and for the overview's panel also its inset and its glow. The index lists each text and status colour with its contrast ratio; the lowest is 4.5 for text and 3 for shapes, or better.

## Decided by the owner (2026-12-27)

His words: "Approve of all of your mockups and yes to your questions". Each of the index's six questions is decided as recommended:

1. **The panel** is the first thing on the overview: names up to 24 hosts, a lamp each up to 200, then one lamp for a fixed number of hosts, rounded up.
2. **The front page** is the overview, with the host list one step away (UX-OVERVIEW).
3. **Deadlines** are not added to these screens. Overdue work is drawn with SLA-POLICY, where the default days are decided.
4. **Theme** for a new operator: the system's, with the choice in the operator's menu (UX-DARK).
5. **Longest exception**: 365 days (CIS-EXCEPTIONS).
6. **Row height**: comfortable to start with, and the choice is remembered for each operator (UX-FLEET).

- [x] The owner has approved the screens, and the index records what was decided (PR #594, 2026-12-27)

## Decided by the owner (2026-12-29)

His words: "the overview banner being dark on the light theme just clashes". Of three versions shown on the real page (a white panel with a fine border, a tinted panel, no box) he chose the one without a box.

- **Light:** no ground, edge or inset. Lamps are solid, without a rim, in deeper colours: each is at least 3 to 1 on the page. The lowest is fixes waiting (`#cc8000`, 3.07): a brighter yellow does not reach 3, so it is amber, and orange is a little redder to stay apart from it. A known exploited host's lamp keeps its halo, without the glow, and the number of such hosts is red while there are any.
- **Changed slightly after his choice:** three lamps, from the version he was shown. Fixes waiting is less brown (`#c08200` to `#cc8000`, 3.17 to 3.07), exposed with no fix a little redder (`#d9590c` to `#d9560c`, 3.79 to 3.86), and minimal a little darker (`#7f9499` to `#7a8f94`, 3.09 to 3.30).
- **Dark:** as it was.
- **Long names:** on a small fleet a host's name ends in an ellipsis before the next lamp, in both themes. It ran over it before, and a very long one made a phone's page scroll sideways.
- **Print and forced colours:** no box in either. Print is always light. The shapes are the same: a disc, a thick ring while silent, a thin one while not evaluated.
- **Not changed:** the sign-in page's panel, code, output, one-time secrets and the bar of a selection stay ink in both themes (`--panel`).

## Checked (2026-12-27)

- axe-core (WCAG 2.0 to 2.2 A and AA, and best practice) over every screen in both themes at 1440, 768 and 390 pixels, and in light at 1200 and 320: no violation. The phone page's frames were left out of its own run, since each framed screen has its own.
- No page scrolls sideways at any of the five widths. Wide tables scroll in their own box. Every request is to a local file.
- Lamps are 24 pixels apart at every width, the target size of WCAG 2.5.8.
- One made-up fleet of 148 hosts feeds every screen, so tiers, statuses, findings, checks and exceptions add up across them.

## Tests

- axe-core over every screen in both themes, at 1440, 768 and 390 pixels wide.

## Open questions

None.
