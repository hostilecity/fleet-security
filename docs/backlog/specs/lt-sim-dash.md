# LT-SIM-DASH: Open the simulated fleet in its own read-only dashboard

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Proposed**, not yet approved by the owner: [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What you get:** an **Open the simulated fleet** button that shows the whole dashboard with the simulated hosts.

## The copy's web server

- One copy of the web server per test, with the process and thread settings of the real server, on the internal network.
- `config.ru` mounts the app under `/load-test/fleet` when `LOAD_TEST_COPY` is set, so every address the app makes has the prefix. The prototype did this with `RAILS_RELATIVE_URL_ROOT` and a `map` in `config.ru`, and all 16 pages tried worked.
- **Assets** come from the real server's own `/assets`: same image, same digests. The prototype passed them on as well, which works but costs the real server requests.
- **`LoadTest::Gate`,** a middleware after `HostSeparation` in the copy: on the dashboard's host name it needs the token (else `404`) and GET or HEAD (else `405`). The agent API is on a host name of the copy's own, `agent.loadtest.internal`.
- **No sign-in in the copy:** a fixed viewer, "Simulated fleet", is the operator of every request. The real server has already checked who asks.

## Passing requests on

`LoadTest::FleetController` in the real app, `GET /load-test/fleet(/*path)`:

- behind `require_operator!`, like every page. Only while a test runs; otherwise a page says the test has ended, with a link back;
- sends the path, the query, the host, `Accept`, `User-Agent`, `Turbo-Frame`, `If-None-Match` and the token. **Never the cookie;**
- takes back the status, the body and these headers only: content type, cache control, Content Security Policy, ETag, last modified, content disposition, vary. **Never `Set-Cookie`:** the copy's session cookie has the real one's name and would sign the operator out;
- follows no redirect; passes one on only when its path is within `/load-test/fleet`, and answers `502` otherwise;
- **one at a time per web process,** at most 5 seconds. A second request, or a slow answer, gets the "busy" page, which tries again after 10 seconds. The default server has three request threads, which real agents need;
- opens no WebSocket.

## Read-only

- A list of the pages the copy shows (lists, details, tabs). Any other page answers "Not available in the simulated fleet". Settings, sign-out and the Load test tab are not in its menu.
- `button_to` and any form that is not a GET render nothing in the copy, and neither do links to a page off the list.

## Keeping it fresh

- The copy's pages have no live updates. A small controller refreshes the page every 10 seconds with Turbo's morph, as a live update does, and the top bar says "Refreshes every 10 seconds". It stops while the tab is hidden, and it does not count as the operator's activity (`records_activity?`).
- `<meta name="turbo-root" content="/load-test/fleet">` makes every link out of the copy a full page load, and the links into it do the same. The two dashboards share element ids and one WebSocket client, so a page must not carry over from one to the other.
- The copy still does the work of live updates (its jobs, its cable database), so a test includes that cost.

## Test notes

- A request spec walks every GET route of the copy: each is either on the list or answers "not available", and no listed page holds a POST form or a link to a page off the list.
- Specs for the headers both ways, a redirect (the prototype did not meet one), the one-at-a-time limit and the time-out.
- A browser spec over the menu, a sort link, the search form and a host page, with no Content Security Policy error.
- axe-core on the tab and on the banner.

## Open questions

A refresh every 10 seconds instead of live updates (ADR 0039; in the pull request's list for the owner).
