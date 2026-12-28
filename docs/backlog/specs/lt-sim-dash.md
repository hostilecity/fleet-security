# LT-SIM-DASH: The simulated fleet in its own read-only dashboard

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-27:** [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What the owner gets:** a button that opens the whole dashboard with the simulated hosts in it, to look at but not change.

## The copy

- The app under `/load-test/fleet` (`RAILS_RELATIVE_URL_ROOT` and a `map` in `config.ru`), with the real server's processes and threads.
- It answers the pages on its own socket only, and GET only. A fixed viewer is the operator of every request. The agent API is on the container's loopback.
- **Its layout loads no JavaScript:** no import map, Turbo or live updates. Links and GET forms work without. Its style sheet, and the one script below, are the real server's own files under `/assets` (the same image, so the same names).
- **Read-only:** a list of the pages it shows. Any other page says it is not available there. Forms that are not GET, and links to pages off the list, are left out. Settings, sign-out and Load test are not in its menu.
- It still does the work of live updates in its jobs, so a test includes their cost.

## Passing requests on

`GET /load-test/fleet(/*path)` in the real app, for a signed-in operator while a test runs:

- **Out:** the path and query as received, to the copy's socket. A path with `..` in it, encoded or not, is refused. With it go `Accept` and `User-Agent`, never a cookie.
- **Back:** the status and the body, only if it is HTML and at most 5 MB. No header is copied. A redirect is passed on only if it stays within `/load-test/fleet`.
- **The real app adds its own headers:** `nosniff`, no storing, no framing, and a policy: no inline script, one allowed script by its full path (`load_test_refresh.js`), and requests and forms only to `/load-test/fleet`.
- **That script** fetches the page again every 10 seconds and changes only what differs in the main part, in place. So focus, scroll position, selected text, open sections and typed text stay, and no page is loaded. About 20 lines. It waits while the tab is hidden, and does not count as the operator's activity.
- **If a refresh fails,** the page stays as it is and the top bar says "Not updated since 14:05 UTC" until one works. A failure is anything but a page of the simulated fleet: busy, ended, an error, the sign-in page. None of these is put into the page.
- **The copy's socket** is opened only if `lstat` says that it is a socket. The test could put a link there.
- **One at a time per web process,** 5 seconds from first to last byte (a deadline, since `read_timeout` starts again with every byte). A second request waits up to 2 seconds, then gets the "busy" page.

## Test notes

- A spec over every GET route of the copy: on the list, or "not available"; and no listed page has another form, a link off the list, or a script of its own.
- A browser spec: with the copy busy, ended and signed out, the page stays and says since when.
- Specs for the socket being a link, the headers, a hostile answer (its own policy, a cookie, a script file, a trickle, a huge body, a redirect away), and the slot.
- A browser spec: menu, sort, search, a host page, the refresh with the focus on a link, text selected and a section open; no policy error. axe-core.

## Open questions

The words "Not updated since 14:05 UTC" are new since the approval: show them to the owner with this issue. The 10-second refresh and the read-only pages without Settings are decided (owner, 2026-12-27).
