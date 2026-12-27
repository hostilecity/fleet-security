# UX-DEMO: a demo server with a realistic fleet and README screenshots

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- `bin/demo` in `server/`, built on the fleet simulator's payloads and example advisories; it runs the real matching and evaluation jobs so counts are consistent.
- Not a load test: #534 fills a throwaway copy with many plain hosts; this seeds a small, varied fleet for people to look at.
- A development-only sign-in as a demo operator.

## Rules and edge cases

- The demo sign-in is not loaded in production and a spec proves its route does not exist there.
- Deterministic: the same seed gives the same fleet.

## Tests

- A spec that runs a small demo seed and checks buckets, tiers and history are present; the production refusal.

## Open questions

None.
