# UX-DEMO: a demo server with a realistic fleet and README screenshots

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- `bin/demo` in `server/`: databases of its own, a seeded fleet, and a server on them. It runs the real matching and evaluation jobs, so counts are consistent.
- Not a load test: #534 fills a throwaway copy with many plain hosts; this seeds a small, varied fleet for people to look at.
- A development-only sign-in as a demo operator.
- A script that takes the README's screenshots.

## Rules and edge cases

- The demo sign-in is not loaded in production and a spec proves its route does not exist there.
- Deterministic: the same command gives the same fleet. Random ids and the dates differ, since the last day is today.
- Never the developer's databases: every database, as Rails resolves it, must be the demo's before anything is dropped.
- Never another machine's PostgreSQL unless told (`--remote`).
- Every page says that the data is a demo's.
- Under 3 minutes on 2 CPUs.

## Decided

- **The history is lived, not written.** The seed moves the clock (Ruby's, and PostgreSQL's `now()` for its own connection) through 64 days and calls the application's recorders, imports, jobs and services. Rows written straight into the tables would be faster but would drift from the code.
- **Invented advisories, real package names.** Real advisories would age, need their licences' attribution, and make claims about a fixed set of versions. Ids start at `CVE-2026-9900001`: the ids from 90000 that fixtures use are taken by real CVEs of 2026.
- **Its own hosts and packages, not the simulator's** (`sim-001`, `simpkg-0001`), which are made to be plain. Its report examples are the shared contract's, as the simulator's are.
- **The code is in `script/demo`**, outside the application's load paths, the coverage gate (as `script/benchmark`) and the image.
- **The demo's agents send heartbeats from a recurring job**, or every host would be offline a quarter of an hour after the seed.
- **The check of the databases is in the demo's boot**, not only in `bin/demo`: `db:drop` loads the environment first, so nothing can be dropped before it. An address whose query string names a database is refused rather than corrected.
- **"Demo data" in the header** is the only change to the application's own pages. The layout shows it when `config.x.demo` is set, which only `FleetDemo::Server` does. It has to stay in any new layout (UX-SHELL).
- **A cookie of its own**, since a browser sends one cookie to every port of `localhost` and `bin/dev` may run beside it.
- **Playwright through `npx`**, pinned, so the application gains no Node dependency.

## Tests

- `spec/script/demo/seed_spec.rb`: a small seed (12 days, 26 hosts) has every bucket, tier and status, history without a gap, tasks and a rollout; only example data; the reports match the agent API's schemas and repeat; the refusals.
- `spec/script/demo/databases_spec.rb`: which addresses, names and servers are refused; `bin/demo` and `db:drop` run against a real database that is not a demo's and leave it alone.
- `spec/script/demo/server_spec.rb`: production and plain development, each booted with the demo asked for or not, have no demo route or constant; the sign-in, the header's label and the heartbeats.

## As built

- `bin/demo`, `bin/demo-screenshots`, `script/demo/`; guide: [`docs/operations/demo.md`](../../operations/demo.md).
- 65 seconds on 2 CPUs.

**Left for a second pull request:** the screenshots in the README. They wait for the new look (UX-SHELL, #539), so that the README does not show pages that are about to be replaced, and are taken in dark too once UX-DARK (#540) is built.

## Open questions

None.
