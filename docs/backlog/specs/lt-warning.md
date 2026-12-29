# LT-WARNING: Warn when the server is small for the chosen test

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-27:** [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What the owner gets:** a box before Start that says when the server is small for the test, what it has, and about what is needed. **This ends the first step of the milestone.**

Owner decision, 2026-12-27. The reasons are in [ADR 0039](../../decisions/0039-load-test.md#is-the-server-large-enough), the words in [`small-server.html`](../../mockups/load-test/small-server.html) and [`million.html`](../../mockups/load-test/million.html).

`LoadTest::Sizing`, plain Ruby, holds every constant with the measurement it comes from:

| Short | When | The page says |
|---|---|---|
| Cores | hosts / 3,500 is more than the test's core limit, up to 50,000 hosts | the server's cores, and hosts / 3,500 + 0.5, rounded up |
| Memory | the test needs more than its limit | the server's memory, and twice the need, rounded up to a multiple of 4 GB |
| Settings | the cores suffice, but hosts / 3,500 is more than the web processes | the cores used for requests, and hosts / 3,500 rounded up |
| Any one server | over 50,000 hosts | no core count, but "perhaps" how many this one keeps |

- **Memory a test needs:** 2.5 GB + 0.3 GB for each web process (hosts / 3,500, at most the cores) + 0.15 GB for each 100,000 hosts, at most 8 GB.
- **"Perhaps":** 3,500 for each core of the limit or each web process, whichever are fewer, rounded down to a thousand, or five thousand above 10,000.
- **A limit set by hand** is named as the limit, not as the server's size: "Tests may use 1.5 CPU cores; this one needs about 3." It is one that is not what the deploy would have worked out. For that, the container tells its limit of cores with each check-in.
- It warns only. A refusal for too little disk or memory ([LT-FILL](lt-fill.md)) comes first in the same box, with a line below it for each thing that is short.
- **The last line** is "You can still start. The test shows how many stay online." until LT-LIMIT. From then on it is the approved "The test will find a lower limit."
- **The server's memory** is rounded up to whole GB: one with 6 GB says a little less of itself.
- The estimate, the box and Start are one Turbo frame that follows the choices. Start checks again.
- From LT-LIMIT on, a limit found with the same cores, memory, limits and web processes replaces the lines on cores and settings.
- With at most 1,000 hosts offered, only a very small server is warned. The rest is built and tested here and shows as larger sizes come.

## Test notes

Specs on both sides of each line, and for 10,000 hosts on 2 cores and 6 GB, a million on 8 cores and 16 GB, and 8 cores with one web process.

## Open questions

None.
