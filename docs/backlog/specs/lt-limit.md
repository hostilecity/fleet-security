# LT-LIMIT: Find how many hosts the server keeps online, up to 10,000

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Proposed**, not yet approved by the owner: [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What the owner gets:** the answer the test is for: "This server keeps about 5,500 hosts online." Tests of up to 10,000 hosts.

## The search

- **Growing** by half from 500 active hosts, or from all of them if fewer. The added hosts are sent for first.
- **A step** lasts the heartbeat interval plus 30 seconds. With a shorter one, some hosts have sent nothing when it ends.
- **It holds** when 99% of the requests due were answered within 2 seconds of when they were due, 99% of its hosts are online, and no job has waited for a minute. With 5 seconds, a server that was slowly falling behind passed.
- **A step that fails is tried once more,** with an empty waiting list, before it counts: hosts that just came online cost more for a minute.
- **After a failure,** three more steps halve the gap. The highest that held is kept for 4 minutes. If that fails, a tenth comes off and the 4 minutes start again.
- **So the result is within about 10% of the real limit.** Near it, the same number held once and failed once in the prototype. The page rounds it to two figures and says "about".
- With every host online and none left to add: "All 10,000 hosts are online. Its limit is higher."
- The time limit may come first. Then the result is "Limit not found".

## Test notes

- The search is one object fed with numbers. Specs run it over made-up servers: one that holds everything, limits between two steps, one that slows down with time, one whose new hosts cost more, one whose jobs pile up, one that fails at once. Each result is within 10% of the made-up limit, or not reported.
- Compare with ADR 0039's figures on 2 cores.
- Measure a fill of 10,000 realistic hosts, and correct the page's estimate of time and disk.

## Open questions

None.
