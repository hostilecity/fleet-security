# LT-LARGE: Up to 100,000 hosts

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Proposed**, not yet approved by the owner: [ADR 0039](../../decisions/0039-load-test.md) (DEC-39, [FR-S.8](../../requirements.md#fr-s8-load-test-dec-39)). Mockups: [`docs/mockups/load-test/`](../../mockups/load-test/index.html).

**What you get:** tests of up to 100,000 hosts with light data, and of as many realistic ones as the disk holds.

- **The fill in batches** of at most 10,000 hosts, each in its own transaction, with progress and the time left on the page. Stop works between batches, and within one by ending its statement.
- **Settings for the fill** on the test's own server: `fsync` and `full_page_writes` off, `synchronous_commit` off, `wal_level=minimal`. The first three are put back, and the data is written out, before the first request. `max_wal_size` stays at 1 GB, as the estimate counts it.
- **Summaries and per-rule counts** are rebuilt in batches too, inside the progress. In the prototype they took as long as the copying.
- **Realistic data at this size** took 22 minutes and 15.6 GB for 10,000 hosts. Building the findings' indexes after the copying should help; measure it, and correct the page's estimate.
- **The database's memory** (`shared_buffers`) follows its container's limit.

## Test notes

- Measure 100,000 light hosts on the server's own hardware: time, disk, and the effect on the real fleet page while it fills. Correct the estimate's rates.
- The simulated dashboard's pages at 100,000 hosts answer within the 5 seconds of [LT-SIM-DASH](lt-sim-dash.md), at the limit included.

## Open questions

None.
