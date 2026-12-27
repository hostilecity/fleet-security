# LT-MILLION: A million hosts

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Proposed**, not yet approved by the owner: [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What you get:** a million hosts in the simulated dashboard, as many of them online as the server can serve.

- **Light data only.** Estimated at 32 GB and about 25 minutes from the 100,000 measured. Realistic data would need about 1.5 TB; the page refuses it for the disk, as any other.
- **Demand:** about 21,200 requests a second at today's default intervals. One web process answered about 84 in the prototype, so nearly all hosts stay offline, and the page says "7,000 of 1,000,000 kept online", not that the test failed. Before the start it already says that no single server is expected to keep them all active.
- **What to expect to break first,** to measure and then fix or write down:
  - the fleet page's totals, about 1.1 s of database time at a million (ADR 0026: 110 ms at 100,000), against the 5 seconds a simulated page may take, on a busy copy;
  - the minute's liveness evaluation, which reads every host's row;
  - the "Likely terminated" count, the retention run and the daily totals over a million hosts, all of them offline.
- A fix to the real app's own queries is an issue of its own, not part of this one.

## Test notes

- Run it once on the owner's server, or on one with the disk for it, and put the figures in [benchmark.md](../../operations/benchmark.md) and ADR 0039's table.

## Open questions

None. The owner can make the server as large as needed (2026-12-27). 8 cores, 16 GB of memory and a 100 GB disk are suggested: the disk holds the 33 GB and the reserve, and a test then gets 8 GB of memory.
