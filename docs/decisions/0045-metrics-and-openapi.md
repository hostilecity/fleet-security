# ADR 0045: Prometheus metrics behind a service credential, and a generated OpenAPI document

- Status: Proposed (built with #580; the owner confirms it by merging)
- Decision issue: [#580](https://github.com/hostilecity/fleet-security/issues/580) (OPS-METRICS)
- Requirements: `FR-6.14`, `FR-S.6`
- Extends: [ADR 0033](0033-operator-api.md) with one read scope and one path outside `/api/`. Everything else there stands.

## Context

`GET /health` answers only yes or no, so a monitoring system cannot chart the fleet, or tell which check warns. Exporters are usually open to the network, but these numbers say how exposed the fleet is, and every fleet VM can reach the agent hostname. The operator API's contract is JSON Schemas and prose, which API tools cannot read.

## Decision

1. **`GET /metrics`, on the private agent hostname only.** That is the path Prometheus asks for by default. It is served where the operator API is: never on the dashboard hostname, localhost, or a dashboard node.
2. **It needs a service credential with `metrics:read`,** sent as a Bearer token, which Prometheus supports. The operator API's lockout, rate limit, expiry and revocation apply to every scrape. No existing credential gains the scope, and it reads nothing else.
3. **The numbers are the dashboard's,** from the same code over the per-host summaries. A scrape never reads findings, results or reports.
4. **No label names a host, a package or a CVE,** or holds anything an agent sent. Labels are this server's own words, so there are about 60 series whatever the fleet's size.
5. **What is not known has no number.** Hosts not evaluated are a series beside those evaluated. While no host is evaluated, findings, tiers and checks are absent, not zero. A source never imported is stale and has no time. A host with a known exploited vulnerability that stops being evaluated loses its tier, not the vulnerability, so such hosts have a count of their own, which alerts use.
6. **An answer is kept 15 seconds in each process,** and one is built at a time. It is whole or fails: if a source cannot be read, the scrape is a `500`, which Prometheus shows as `up == 0`. A slow source holds one thread of the process at most: no scrape waits for another's build. It gets the last answer if that is under 90 seconds old, else a `503`. A build may take 10 seconds, after which PostgreSQL ends its statement.
7. **Metric names and labels are a contract,** as API fields are: adding is free, and renaming needs a note in the upgrade guide.
8. **The OpenAPI 3.1 document is generated and committed** (`docs/api/operator/openapi.json`). Paths, scopes and bodies come from the routes and controllers, and the schemas are copied whole. CI fails when it is out of date.

Rejected:
- **No credential, as most exporters.** Any fleet VM could then read how many hosts have a known exploited flaw.
- **`/api/operator/v1/metrics`.** It works, but every scrape configuration would need `metrics_path`, and the answer is not the API's JSON.
- **`compliance:read` instead of a new scope.** A monitoring server would hold a credential that reads each host's failures.
- **A client library gem.** It keeps counters in processes. Everything here is read from the database, and the text format is a few lines of code.
- **The shared cache.** It is in PostgreSQL, so it would cost statements to save statements.
- **A series for each host.** Prometheus keeps old series for its whole retention, and hostnames would leave the server. The operator API answers for one host.
- **Writing the OpenAPI document by hand,** or serving it. By hand it drifts, and nothing on the server needs it.

## Consequences

- Another credential to rotate. When it expires the scrape gets a `401`, so the example alert "no metrics" covers it.
- A leaked `metrics:read` credential shows the fleet's totals, and no host's name.
- `/health`'s checks are most of a scrape's statements (46 of 57, all on the catalog and small tables). They do not grow with the fleet. The time limit adds 42 short ones, which begin, bound and end 14 transactions.
- Several Puma processes can answer up to 15 seconds apart, or 90 while one builds.
- The time limit is PostgreSQL's, so it does not end a read of a disk that hangs. That holds one thread, and the other scrapes get a `503`.
- An operation's name, query parameters and errors are written by hand in `OperatorApi::OpenApi`, because no code states them. A spec asks each endpoint which parameters it takes and compares.
