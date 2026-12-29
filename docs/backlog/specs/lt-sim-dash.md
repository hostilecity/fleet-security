# LT-SIM-DASH: The simulated fleet in its own read-only dashboard

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-27:** [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What the owner gets:** a button that opens the whole dashboard with the simulated hosts in it, to look at but not change.

## The copy

- The app under `/load-test/fleet` (a `map` in `config.ru`), with the real server's processes and threads. `RAILS_RELATIVE_URL_ROOT` stays unset: with it, the pages would ask for their style sheet under `/load-test/fleet` too.
- It starts when every host is made. Until it answers, a few seconds, its pages say that it is busy.
- It answers the pages on its own socket only, and GET only. A fixed viewer is the operator of every request. The agent API, on the container's loopback, comes with [LT-AGENTS](lt-agents.md), and so do the job workers: until then there is no work for them.
- **Its layout loads no JavaScript:** no import map, Turbo or live updates. Links and GET forms work without. It gives only the main part of each page.
- **Read-only:** a list of the pages it shows. Any other page says it is not available there. Forms that are not GET, and links to pages off the list, are left out. Settings, sign-out and Load test are not in its menu.
- **All of that is taken out in one place,** `lib/load_test/read_only.rb`, from the finished page. So the pages know nothing of it, and a new form or link needs no thought. It also takes out what asks an operator to set this server up (no advisory feed, no release key, no second factor): it would be taken for the real server's.
- With LT-AGENTS it still does the work of live updates in its jobs, so a test includes their cost.

## Passing requests on

`GET /load-test/fleet(/*path)` in the real app, for a signed-in operator while a test runs:

- **Out:** the path and query as received, to the copy's socket. A path with `..` in it, encoded or not, is refused. With it go `Accept` and `User-Agent`, never a cookie.
- **Back:** the status, and the content of the page's main part, if it is HTML of at most 1 MB. No header is copied. The real app writes the whole page itself: document, banner, menu and script.
- **Of that content, only what is listed** (`LoadTest::Markup`): elements, attributes, and what their values may be. It is parsed and written anew, with every text escaped. Nothing listed can load or run anything. A link leads only into `/load-test/fleet`; elsewhere its words are left. A form is a GET one to there, with a filter's field in it, so no field for a password or a code passes. The longest page with 1,000 hosts (0.4 MB, a rule's) takes 0.1 seconds. Rails' own sanitizer took 0.6, and 4.5 for a hostile page. A page of over 30,000 elements (that one has 10,600), or over 1 MB, is said to be too long, so a hostile one holds its web process for about 0.6 seconds at the most.
- **The banner stays on top:** what the copy writes cannot lie over it, whatever its class.
- **An error of the copy** is only its status. The real app says that there is no such page in the simulated fleet, or that it could not be shown.
- A redirect is passed on only if it stays within `/load-test/fleet`.
- **The real app adds its own headers:** `nosniff`, no storing, no framing, and a policy: no inline script, one allowed script by its full path (`load_test_refresh.js`), style sheets and fonts only from `/assets/`, no image but the icon, and requests and forms only to `/load-test/fleet`. This is the second line. It would not do alone: Chrome fetches a hidden page (`rel=prerender`) and looks up names under it.
- **That script** fetches the page again every 10 seconds and changes only what differs, in place. So focus, scroll position, selected text, open sections and typed text stay, and no page is loaded. A row is known by its `id` or the first page it links to, so they stay with the same host when rows move. It waits while the tab is hidden, and does not count as the operator's activity.
- **If a refresh fails,** the page stays as it is and the top bar says "Not updated since 14:05 UTC" until one works. A failure is anything but a page of the simulated fleet: busy, ended, an error, a session that ended. None of these is put into the page.
- **An open page keeps no session alive.** A refresh does not count as activity. When the session ends, the page stays with what it shows, says since when, and the next click leads to the sign-in.
- **The copy's socket** is opened only if `lstat` says that it is a socket. The test could put a link there.
- **One at a time per web process,** 5 seconds from first to last byte (a deadline, since `read_timeout` starts again with every byte). A second request waits up to 2 seconds, then gets the "busy" page. A third gets it at once, so a slow copy never holds more than two threads.
- **Only while a test runs.** Before and while it stops, the address leads to the Load test tab; after it, the page says that the test has ended.

## Test notes

- A spec over every GET route of the copy: on the list, or "not available"; and no listed page has another form, a link off the list, or a script of its own.
- In a browser, in Deploy CI (`ops/test/load-test-browser.mjs`, with the runner's Chrome): with the copy busy, ended and signed out, the page stays and says since when.
- Specs for the socket being a link, the headers, a hostile answer (its own policy, a cookie, a script file, a trickle, a huge body, a redirect away), and the slot.
- In the same: menu, sort, search, a host page, the refresh with the focus on a link, text selected and a section open; no policy error. And a copy that has been taken over (`ops/test/load-test-hostile.rb`): nothing of it runs, and no other path is asked. axe-core.

## Open questions

The words "Not updated since 14:05 UTC" are new since the approval: show them to the owner with this issue. The 10-second refresh and the read-only pages without Settings are decided (owner, 2026-12-27).
