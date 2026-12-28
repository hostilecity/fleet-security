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

## Decided ([ADR 0045](../../decisions/0045-metrics-and-openapi.md))

- `/metrics`, not a path under `/api/operator/v1`, on the agent hostname only, behind the operator API's checks.
- The numbers are the dashboard's own. With no host evaluated, findings, tiers and checks are absent.
- The answer is kept 15 seconds in each process. A scrape is whole or fails.
- The OpenAPI document is committed, not served. `/metrics` is not in it: it is not part of the JSON API.

## As built (#580)

| What | Where |
|---|---|
| The metrics | `FleetMetrics`, from `FleetList`, `FleetRisk`, `FleetCompliance`, the freshness modules, `JobHealth` and `HealthChecks` |
| The text format | `PrometheusText` |
| `/health`'s checks, now shared | `HealthChecks` |
| The OpenAPI document | `OperatorApi::OpenApi`, `bin/rails operator_api:openapi`, `docs/api/operator/openapi.json` |
| Examples | `ops/monitoring/`, explained in `docs/operations/monitoring.md` |

- **Statements:** 57 a scrape: 2 for the credential, 9 for the metrics and 46 for `/health`'s checks. A kept answer takes the credential's 2.
- **Measured** at 20,000 active hosts with nothing evaluated (PostgreSQL 16, two CPUs shared with other work, so rough): about 110 ms to build an answer.
- **Checked in CI:** the example configuration, alert rules (with unit tests) and answer by the real `promtool` (Deploy CI); the names in the alerts, dashboard and guide against the server's answer (Server CI).
- **For the owner to confirm:** the wording of the scope on the form for a new service credential.

## Left out

- Findings by distribution or severity, KEV and EPSS re-triage states, and request timings. Each can be added without breaking a name.
