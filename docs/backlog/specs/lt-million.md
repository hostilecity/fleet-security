# LT-MILLION: Up to a million hosts

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Accepted by the owner 2026-12-27:** [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What the owner gets:** 100,000 and then a million hosts in the simulated dashboard, as many of them online as the server can serve.

- **Light data:** about 33 GB and 50 minutes, pauses included. Realistic data for a million would need over 1.5 TB, and is refused for the disk.
- **Nearly all hosts stay offline.** The page says "about 5,400 of 1,000,000", and before the start that no single server is expected to keep them all.
- **First 100,000, then a million.** For each, measure on the owner's server: time, disk, what the real server feels, and the simulated pages against their 5 seconds.
- **The set-up with the database's triggers on** (LT-FILL) took 35 ms a light host, pauses included: about 10 hours for a million. So measure it with triggers off and the summaries rebuilt after, as first planned.
- **What may break first:** the fleet page's totals (about 1.1 s of database time at a million, ADR 0026), the every-minute liveness check, and the retention and daily jobs. A fix to one of these is an issue of its own.
- The figures go into [benchmark.md](../../operations/benchmark.md).

## Open questions

None. The owner can make the server as large as needed (2026-12-27). 8 cores, 16 GB and a 100 GB disk are suggested.
