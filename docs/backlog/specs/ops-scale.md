# OPS-SCALE: high availability guide, tested at 10,000 and 100,000 hosts

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The runs need a larger server than CI.

## Scope

- #534 owns generating load and finding a server's limit. #198 owns the topology plan. This issue publishes results from the first and tests the layout of the second.

## Rules and edge cases

- Estimates are never published as results.

## Tests

- The harness's own checks.

## Open questions

- A machine large enough for the 100,000 host run.
