# UX-SHELL: grouped navigation, page headers and a responsive app shell

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The owner approved every mockup in `docs/mockups/enterprise/` on 2026-12-27 (PR #594).

## Scope

- Navigation groups: Overview, Fleet (hosts), Risk (findings, CVEs, decisions), Compliance (results, rules, exceptions), Operations (tasks, agents), Administration (data sources, alerts, audit log, settings).
- Tokens and components from UX-DESIGN replace the values in `application.css`.

## Rules and edge cases

- URLs do not change here (UX-OVERVIEW moves the fleet list, with a redirect), so bookmarks and alert links keep working.
- Turbo morphing, live refresh and `keep-edits` behave as before. An open menu, popover or disclosure stays open and ticked rows stay ticked through a live refresh.
- No build step: importmap, Propshaft and plain CSS stay.

## Decided

- **Entries only for pages that exist.** Overview, CVEs, exceptions and alerts get their entries with their own issues; no entry leads nowhere. "Fleet" is not a heading of its own: "Hosts" stands alone at the top, as drawn, and Overview joins it there.
- **A page is named as its entry leads to it, where the mockups name it:** Fleet is "Hosts", Risk is "Findings", Compliance is "Compliance results". Other headings and texts wait for UX-WORDS and the pages' own issues.
- **Where pages belong.** `NavigationHelper::NAVIGATION` lists the controllers each entry covers. The failed-jobs page is under Settings, which links to it; its notice on every page is the shorter way while a failure is recent; approving a VM and finding decisions are under Hosts, where they start.
- **Content adapts to its own width** (container queries on `.main`), because the navigation takes 228 pixels first. Only the navigation itself watches the window, at 900 pixels.
- **The narrow menu is a native disclosure.** The stylesheet reads its `open`, so it works from the keyboard and without a script; `keep-open` holds it, and the account menu, through live refreshes and the catch-up after a lost connection. The `menu` controller closes one that Turbo brings back open when going back.
- **A confirmation is a page, not a box over one** (as `task-confirm.html` draws it): a level-one heading, the trail, and no `role="dialog"`. Only a question that really opens over a page keeps the box.
- **A section's line is under its heading**, everywhere. A heading that leads to a readout has none, since the readout has its own.
- **Long names break anywhere.** A hostname may be 253 characters with 63 between dots, and it comes from the VM. In tables the name that leads a row keeps between 10 and 24rem.
- **Tabs wrap on a phone**, so the current one is always in view.
- **Marks are drawn in print and in forced colours**, where backgrounds are otherwise dropped, because a missing or hollow shape would say something else than its word.
- **Status shapes are masks** in the stylesheet, filled with the mark's own colour, so existing class names (`.sev`, `.tier`, `.bk`) take the new shapes and no view changes.
- **Dark is written and not offered.** Every colour is a token, the dark values are in `application.css`, and `<html data-theme>` is the only switch. The layout set `light` until [UX-DARK](ux-dark.md), which offers the choice.

## As built

- `app/assets/stylesheets/application.css` is rewritten on the tokens and components of `enterprise.css`. Class names that views use are kept; rules nothing uses are gone. Boxes became rules one pixel wide, and the dark count strips became readouts.
- `layouts/_navigation`, `_notices` and `_head` partials; `layouts/door` for sign-in. The five static error pages carry copies of the tokens they need, since they are served without the app's assets.
- `crumbs` is on every page under an entry, and replaces the "←" links above headings. Three pages inside a host's tabs keep theirs, because the host header above them already has the trail.
- Fixed on the way, all found by the checks below: inline styles on Settings: Tasks that the Content Security Policy always refused, a table heading with no text on Agents, a skipped heading level before new recovery codes, tables a keyboard could not scroll, and tag links smaller than 24 pixels.
- Not here: data freshness at the foot of the navigation. It is several statements on every page, so it comes with UX-OVERVIEW (it does, from a copy kept for a minute).

## Checked (2026-12-27)

Against a development server with 14 simulated hosts (Debian and Ubuntu, one hostile), findings in every bucket but Ignorable, tasks in most states, a rollout, credentials and failed jobs:

- axe-core (WCAG 2.0 to 2.2 A and AA, and best practice) on all 91 pages at 1440, 768 and 390 pixels: no violation, also with a host whose name (96 characters) and hostname (129) have no place to break. The same pages at 1024 and 320 pixels under the app's own Content Security Policy: no console error. Ten pages in the dark theme at 1440: no violation.
- No page scrolls sideways at 1440, 1024, 1000, 768, 390 or 320 pixels, that host's pages, confirmations and decisions included. The host list fits at 1280.
- In a browser: the skip link comes first and leads into the page; the menu opens from the keyboard, stays open through a live refresh and a reconnection, and is closed on the next page and after going back; a half-typed search survives a refresh; a lost connection shows its notice and "Reconnecting"; pages behind a form (one-time token, secret, recovery codes and their print view, rule previews, imports and their errors). Every current tab is in view at 390. Lists and a batch keep their marks in print and in forced colours.

## Tests

- `spec/requests/navigation_spec.rb`: every dashboard GET route is under exactly one entry (exceptions listed with their reason), every entry opens a page marked as its own, and every page to read or to start from is at most two steps away, with the exceptions named (steps and confirmations, and the form for a new service credential, which is a button on its tab).
- `spec/lint/page_headers_spec.rb`: every page template starts with a level-one heading and has a trail, unless it is an entry's own page.
- `spec/requests/accessibility_spec.rb`: skip link, landmarks, heading order, disclosures. `spec/lint/stylesheet_spec.rb`: colours only in tokens, no token undefined or unused, a dark value for every role, no inline styles.
- The existing request, hostile-input and live-stream specs.

## Open questions

None.
