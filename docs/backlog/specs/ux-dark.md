# UX-DARK: dark theme that follows the system or the operator's choice

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The owner approved every mockup in `docs/mockups/enterprise/` on 2026-12-27 (PR #594), the control in the account menu and both themes among them.

## Scope

- A `theme` preference on the operator, rendered as an attribute on `<html>` by the server, so no script runs before paint.

## Rules and edge cases

- Printing always uses the light theme.

## Decided

- **A new operator follows their system** (owner, 2026-12-27, UX-DESIGN). So does everyone who had an account before this, since nobody had chosen.
- **The pages for someone not signed in follow the system:** sign-in, privacy, and the static error pages. They do not know the operator, and no cookie is added to remember one (the privacy page says there is one cookie).
- **The choice is not in the audit log.** It is the operator's own, and nobody else sees it (FR-S.3 lists what is recorded). The privacy page names it among what is kept.
- **Choosing keeps the page.** What is typed in a form and a secret shown once stay; only the control is answered. Without a script a choice loads the page again, which empties a form that is half filled in. So the control is left out then on a page that answers a form, and on one kept out of Turbo's cache, as every page is that shows a secret once or asks for a code. No secret is lost.

## As built

- `operators.theme`: `system` (the default), `light` or `dark`, held by a check. `PATCH /settings/theme` (`ThemesController`) changes the signed-in operator's own.
- `ThemeHelper` writes the choice on `<html data-theme>` and in `<meta name="color-scheme">`, in every layout. With `system` the stylesheet asks `prefers-color-scheme`, so no script is needed for the first paint, and the page follows a system that changes at dusk.
- CSS cannot share one block between a selector and a media query, so the dark values are written twice, one after the other. `stylesheet_spec.rb` holds them equal. `light-dark()` would avoid it, but is newer than the oldest browsers `allow_browser versions: :modern` lets in.
- The control is three buttons in the account menu, as drawn: System, Light, Dark. It works without a script too (see above). With one, Turbo replaces the control and `theme_controller.js` puts the theme on `<html>`, which Turbo itself never changes. The same controller applies the system's theme after signing out.
- **Old copies of a page do not bring an old theme back.** Turbo shows one when going back and while a slow answer is on its way, and browsers keep their own. Each page carries the operator's `updated_at`; the tab remembers the newest one it has seen, with its theme, in `sessionStorage` until it is closed, and an older page takes that theme. If the storage is blocked, full or holds something else, a page shows its own theme. When the browser itself brings back a whole page, the old theme can show for a moment before the script runs.
- **A second tab** stays as it is until its next new page or live refresh, going back included; from then on it has the new theme, also when going back.
- `--line-strong`, the edge of controls, was 2.85 to 2.98 to 1 on the rail, the tints and a selected row in light. It is a little darker (`#788988`), so it is at least 3 to 1 on every ground. No other colour changed.
- **Forced colours:** the chosen button, the current page and filter (the count strips and the chips), floating menus and added text in a diff were told apart by a ground or a shadow only, which that mode removes. They now have a system colour, an edge or an underline. Icons and trend lines take the text's colour, and the parts of a bar have an edge.
- **The softened parts of bars** (Low risk, passing, excepted) were 1.8 to 2.5 to 1 in light and 2.5 to 4 in dark. They are 70% of their colour now, at least 3 to 1. Ignorable stays quiet: it is what is left of the bar, and its number is beside it.
- **Print has no transitions.** A button takes 120 ms to change colour, and a print started from a dark page caught it dark.
- **The static error pages** carry the dark values too, for a dark system.

## Checked (2026-12-28)

With `bin/demo` in Chromium:

- axe-core (WCAG 2.0 to 2.2 A and AA, and best practice) finds nothing, and no page scrolls sideways, on 43 pages in both themes at 1440 and 390 pixels, and in dark on 29 more: comparisons, code, task output, confirmations, a form's errors and open menus.
- Choosing, by keyboard: a half-typed form, the open menu and the focus are kept; signing out keeps its message. Without a script the choice works, and is not offered beside a secret.
- After a choice: Back, Forward, Back over a full page load, and a page seen before with an answer that takes 1.2 seconds. The old theme does not come back in any of them. A second tab as described above.
- Eight pages with charts, code and diffs have the same computed colours in print whichever theme is chosen. In forced colours they were looked at with a light choice on a dark palette and the reverse.
- The pages that show a secret, a QR code or recovery codes once were opened in both themes by the independent review of #641: axe-core clean, and the QR code read in all 12 combinations of theme, width and forced colours.


## Tests

- `spec/lint/stylesheet_spec.rb`: the contrast of every text and status colour on every surface and tint (4.5 to 1), of control edges, lamps (on the overview's panel, which in light is the page), the brand's mark and the softened parts of bars (3 to 1), in both themes; a new colour fails until it is given its minimum. The two dark blocks are equal, only they are dark, and neither applies to print. The error pages have the same colours.
- `spec/requests/theme_spec.rb`: the preference, both answers, refused values, signing out, and pages without an operator, the version, and the control on a page that answers a form or shows a secret. `spec/javascript/theme_controller_spec.rb`: the controller, with old copies of a page, one the browser brings back, a live refresh, and storage that fails.

## Open questions

None.
