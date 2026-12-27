# LT-LIMIT: Find how many hosts the server keeps online, up to 10,000

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Proposed**, not yet approved by the owner: [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What you get:** the answer the test is for: "This server keeps about 7,000 hosts online."

## Finding it

- **Growing:** from 500 active hosts, or all of them if there are fewer, by a quarter every minute.
- **A step holds** when at least 99% of the requests due in it were answered within 10 seconds, and at least 99% of its hosts are online in the copy's database.
- **When one fails,** the test goes back to the last number that held and keeps it for 4 minutes. If that fails too, it takes a tenth off and tries again. The first number to hold for 4 minutes is the limit.
- The page says "Still growing", "Checking the limit" or "Limit found", and never shows a limit before it was checked.
- After that the test holds the number until it is stopped.
- Every host online with none left to add: the page says the server keeps them all online, and that the limit is higher.

**Why not just "online".** A host stays online for 3 minutes after a heartbeat. In the prototype all 8,000 hosts were online while the server answered 92% of their requests.

## The next test's warning

A limit that was found replaces the estimate in the box before Start ([LT-FILL](lt-fill.md#is-the-server-large-enough)): the newest one from a test with the same cores, memory, limits and web processes. With at most that many hosts there is no line about cores or settings. With more, the box says "At this size it kept 6,550 hosts online on 2026-12-28." A test that kept all its hosts online counts as at least that number. After a resize the estimate is back until the next test.

## The chart

Hosts asked for and hosts kept online over the test, on one axis, both named at the line. Drawn by the server as inline SVG, no script, with the same figures in a table for screen readers.

## Test notes

- The search is one object fed with numbers, so specs run it over made-up servers: one that holds everything, one with a limit, one that gets slower with time, one that fails at once.
- Run it on a server with one and with two web processes and compare with ADR 0039: about 4,000 and 7,000 on 2 CPUs.
- **Check first:** with `WEB_CONCURRENCY=1` set (not unset), the prototype's job workers did not run, because the Solid Queue plugin raised an error in Puma's cluster mode with one worker. If that is so in the image too, it is a bug of its own, for the real server as well.

## Open questions

None.
