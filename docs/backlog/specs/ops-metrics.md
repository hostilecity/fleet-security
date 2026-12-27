# OPS-METRICS: Prometheus metrics and an OpenAPI description

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Text format without a new gem. No label holds a hostname, so series stay few.
- An example Grafana dashboard and alert rules in `ops/monitoring/`.

## Rules and edge cases

- Counts not evaluated are their own series, never zero.

## Tests

- promtool-style format spec; route parity spec.

## Open questions

None.
