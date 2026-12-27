# VENDOR-PKGS: advisories for vendor repository packages

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- A mapping from repository and package to an OSV ecosystem or a vendor feed, starting with Docker's Go modules and PGDG.

## Rules and edge cases

- A mapping only adds findings and never resolves a distribution's.

## Tests

- Fixtures of real vendor versions; union rule.

## Open questions

- Which vendors matter to you first.
