# Monitoring with Prometheus

The server gives its metrics at `https://<agent hostname>/metrics` (FR-6.14, [ADR 0045](../decisions/0045-metrics-and-openapi.md)): the fleet's totals, the age of its data, its jobs and its health checks. Nothing in them names a host. For a plain up or down check without a credential, use [`/health`](health-and-jobs.md#get-health).

## Set it up

1. **Make a service credential** with the scope `metrics:read` and no other: **Settings > Service credentials**, or on the server:

   ```sh
   docker exec fleet-cmdb bin/rails service_credentials:create NAME=Prometheus SCOPES=metrics:read EXPIRES_IN=1y
   ```

   Put the secret, on one line, in a file only Prometheus can read.
2. **Give Prometheus the server's CA.** With Cloudflare's Origin CA: `cat agent/trust/*.pem > fleet-security-ca.pem`, from the repository.
3. **Copy the scrape job** from [`ops/monitoring/prometheus.yml`](../../ops/monitoring/prometheus.yml), with your agent hostname. Check it:

   ```sh
   curl --cacert fleet-security-ca.pem -H "Authorization: Bearer $(cat fleet-security.token)" https://agent.fleet.example.lan/metrics
   ```

4. **Copy the alerts** you want from [`alerts.yml`](../../ops/monitoring/alerts.yml), and import [`grafana-dashboard.json`](../../ops/monitoring/grafana-dashboard.json) in Grafana (**Dashboards > New > Import**).

Scrape once a minute. An answer is built at most every 15 seconds, so asking more often gives nothing new. While one is being built, another scrape gets the last answer if it is under 90 seconds old. When the credential is near its expiry the dashboard shows a notice; replace it and update the file.

## The metrics

Every name starts with `fleet_security_`, and every metric is a gauge. [`metrics.example.txt`](../../ops/monitoring/metrics.example.txt) is a whole answer.

| Metric | Labels | What it is |
|---|---|---|
| `hosts` | `status`: `online`, `stale`, `offline`, `awaiting`, `pending`, `revoked` | Hosts that are not retired, as the fleet list counts them. The first four are active hosts |
| `vulnerability_hosts` | `evaluation`: `evaluated`, `not_evaluated` | Active hosts, by whether their packages are evaluated now |
| `open_findings` | `bucket`: `fix`, `attention`, `low_risk`, `ignorable`, `not_triaged` | Open findings, as the Findings page counts them: findings kept on a host that is not evaluated now are included |
| `exposure_tier_hosts` | `tier`: `4` known exploited, `3` exposed with no fix, `2` fixes waiting, `1` low, `0` minimal | Active hosts by exposure tier |
| `exposure_tier_unknown_hosts` | | Active hosts with no tier |
| `known_exploited_hosts` | | Active hosts with an open known exploited vulnerability. A host that stops being evaluated loses its tier but stays here, so alert on this and not on tier 4 |
| `cis_hosts` | `evaluation` | Active hosts, by whether CIS-aligned checks are evaluated |
| `cis_failed_checks` | `severity` | Failing checks, excepted ones included |
| `cis_excepted_checks` | `severity` | Of those, the ones an [exception](cis-rules.md#exceptions) covers. Failed minus excepted is what nobody has accepted |
| `cis_passed_checks`, `cis_counted_checks` | | Their ratio is the pass rate |
| `data_updated_timestamp_seconds` | `source`: `advisories`, `triage`, `kev`, `epss`; `distribution` for the first two | When the data was last refreshed. Only distributions that an active host uses |
| `data_stale` | the same | 1 when it is older than its limit or was never imported. A KEV or EPSS source that is turned off is left out once it has no data; until then its last data is still used, so its age counts |
| `jobs_waiting` | `queue` | Jobs ready to run that no worker has taken |
| `jobs_oldest_waiting_timestamp_seconds` | `queue` | When the oldest of them became ready |
| `jobs_failed`, `jobs_failed_last_day` | | Jobs that failed every retry |
| `health_check` | `check` | [`/health`'s checks](health-and-jobs.md#get-health): 0 ok, 1 warning, 2 failing |

**A missing series means "not known", never zero.** While no host is evaluated there are no `open_findings`, `exposure_tier_hosts` or CIS check counts, and data never imported has no time. `known_exploited_hosts` is missing when none is known and no host is evaluated or KEV was never imported.

**An alert on a series that disappears resolves,** as if the problem were fixed, and one on a missing series is silent. So keep the alerts on what is not known: `FleetSecurityNoMetrics`, `FleetSecurityHostsNotEvaluated`, `FleetSecurityCisNotEvaluated` and `FleetSecurityDataStale`. `FleetSecurityNoMetrics` looks for the job name `fleet-security`: if yours is another, change it in both places of its expression.

**Several servers or processes** answer for the same fleet. Use `max by`, as the examples do, never `sum`.

## When a scrape fails

| Answer | Why |
|---|---|
| `401` | The credential is wrong, expired, revoked or replaced |
| `403` | It does not have `metrics:read`. Scopes cannot be changed: make a new one |
| `404`, empty | Not the agent hostname, or a node that serves only the dashboard ([scaling.md](scaling.md)) |
| `429` | Too many scrapes, or too many failed sign-ins from this address. Wait a minute |
| `500` | A source could not be read, or the answer took over 10 seconds. The log says which |
| `503` | Another scrape is being answered, and there is no answer from the last 90 seconds. If it repeats, a source is slow or hangs: the log has the `500` of the scrape that waited, or nothing while a disk hangs |
