# ALERT-CORE: alert events, rules and signed webhook delivery

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Decided in [ADR 0042](../../decisions/0042-alerts.md). Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Tables `alert_events` (kind, subject, dedup key, payload, occurred at), `alert_rules`, `alert_destinations` (secret encrypted), `alert_deliveries` (attempts, response code, next attempt).
- Events for findings, CIS results, liveness and rollouts are written in the transaction of the change. Failed jobs live in the queue database and stale data is no change at all, so a periodic check raises those with the same dedup key.
- Until ALERT-UI, destinations and rules are made with rake tasks on the server, audited as system actions.
-  `AlertDispatchJob` matches rules and queues deliveries; `AlertDeliveryJob` sends.
- Payload: versioned JSON with a schema and examples in `docs/api/alerts/`; it carries links, never secrets or agent-supplied free text beyond names.

## Rules and edge cases

- Grouping: a kind raised on many hosts within 5 minutes is one delivery with a count and the first 20 hosts, so a new KEV entry sends one message.
- Dedup keys make retried jobs raise nothing twice; an event is raised again only after it cleared.
- HTTPS only by default. Private addresses are allowed, as this is a self-hosted product; loopback, link-local and cloud metadata are not. The address checked is the address connected to. No redirects. 10 s timeout, 64 KB read. 8 tries over about a day, then failed.
- No event is raised for the first evaluation of a new host or for a re-triage of old data at upgrade.
- In the dashboard (ALERT-UI) creating or changing a destination needs the second factor. Every change is audited.
- Host names and findings leave the server for addresses an operator chose: an ADR (0042), threat model rows and the "Outbound access" section cover it.

## As built (#547)

Decisions: [ADR 0042](../../decisions/0042-alerts.md). For operators: [alerts.md](../../operations/alerts.md). For receivers: [docs/api/alerts](../../api/alerts/README.md).

- **Tables.** As above, and `alert_batches`: the events of one kind told in one message, and `liveness_clock`: one row, when liveness last ran. The dedup key is the unique index on `(host_id, kind, subject)` of the events with no `cleared_at`, not a column of its own. `alert_events` has no foreign keys, as the history tables.
- **Written only when wanted.** `Alerts.record!` writes an event only if a rule that is not paused, to a destination that is not paused, takes its kind and severity. So a rule tells what changes after it was made.
- **Where.** Findings: `VulnerabilityMatcher`, by host and advisory (`Alerts::KnownExploited`), except Ignorable ones. CIS: `CisEvaluation`, after `pass` or `not_applicable`; after `not_readable`, by the result before that, from the history (`failed_since_readable`). Offline: `Liveness`. Rollouts: `Rollouts`, with one fixed word for the cause, since the reason can quote an agent. Stale data and failed jobs: `Alerts::Watch`, every 5 minutes; a job is told by its class, once until that class has not failed for an hour.
- **CIS exceptions** (ADR 0044, `Alerts::CisFailures`): a failure one in force covers is not raised. When one ends or is suspended, `CisExceptions::Recount` raises what it leaves uncovered, before the recount. An event from before the exception stopped covering the failure is ended first, so the failure is told again; one from after is kept, so a run done twice adds nothing. Such an event is marked, and the message counts the marked ones for each check (`exception_ended_count`).
- **Not raised:** a host's first evaluation; a check's first readable result on a host, also after it was enabled; findings a host already had when CISA's list was first loaded; a run with reason `matching` or `all` (an upgrade's), unless the host changed too (packages, profile, kernel or listeners) or anything new was learnt since the run was made (`EvaluationRun.nothing_new?`: a claimed or waiting change, an import, or another run's unfinished work).
- **CISA's list cleared** ends no event. When it is loaded again, what it leaves out is ended.
- **After the server was away** more than 5 minutes, offline events wait for the stale threshold, at most an hour, then are raised for hosts still offline (`LivenessClock`).
- **Paused destination:** gets a delivery, held until it is resumed, for the events from before it was paused.
- **Severity.** Known exploited is critical, a CIS failure has its rule's, the others are high. A rule that could never send a kind it names is refused.
- **Stale data** covers CISA's list and EPSS as well as advisories: without the first there is no known-exploited alert.
- **Jobs.** `AlertSweepJob` (every minute, `realtime`) only looks; `AlertDispatchJob` and `AlertDeliveryJob` work on `default`, one of each at a time. A delivery that is not sent within 2 days is failed.
- **Payload.** Each message has complete counts, and lists of at most 20 hosts and 20 subjects.
- **Sentry** no longer adds its trace headers to requests the server makes (`propagate_traces`). They would have carried the project's public key to receivers.

Done in ALERT-UI ([alert-ui.md](alert-ui.md)): the second factor, editing, resending a delivery, and a line on the privacy page saying that alerts about the machines go to addresses the administrator set up (its wording needs the owner). The audit log page already shows labels for the new actions.

## Tests

- Specs for every event kind, dedup, grouping, signature, retry, the address guard (including DNS rebinding) and secret redaction in logs.

## Open questions

None.
