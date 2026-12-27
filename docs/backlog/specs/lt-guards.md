# LT-GUARDS: A test stops by itself when the real server suffers

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Proposed**, not yet approved by the owner: [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What you get:** a test that is safe to leave alone. Until this is done the page offers no more than 1,000 hosts.

## The rules

As ADR 0039 lists them. Where each is decided:

| Rule | Decided by |
|---|---|
| A check-in takes over 1 second three times in a row, or none succeeds for 30 seconds | the supervisor |
| A check of `/health` that was `ok` at the start is `failing` (not `backup`) | the app, once every 10 seconds, in the check-in |
| At least 2 real hosts, and at least 5% of those online at the start, are not online now | the app, in the check-in |
| Free disk under the reserve, or the test over 1.5 times its estimate | the supervisor, every 2 seconds, and before each batch of the fill |
| Under 512 MB of memory available on the server | the supervisor |
| A child process ended that was not told to | the supervisor |

- They hold from the start of the set-up to the end of the test.
- **Your real server** on the page says "Normal", or "Slow" while a check-in takes over half a second.
- Hosts that were not online at the start, and hosts retired during the test, do not count.
- The reason is stored as a code with its figure and time. The page's sentence comes from the code.
- During the fill the supervisor pauses for a second between batches, and waits while a check-in takes over half a second.

## Test notes

- A spec for each rule, on both sides of its threshold.
- Deploy CI: pausing the app container ends a test within a minute and leaves nothing. A filled disk is tested against a small volume.
- Measure again, with Docker, what a test does to a second app and to the real fleet page (ADR 0039's table), and put it in the PR.

## Open questions

None.
