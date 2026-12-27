# ALERT-CORE: alert events, rules and signed webhook delivery

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Tables `alert_events` (kind, subject, dedup key, payload, occurred at), `alert_rules`, `alert_destinations` (secret encrypted), `alert_deliveries` (attempts, response code, next attempt).
- Events are written in the transaction of the change they describe; `AlertDispatchJob` matches rules and queues deliveries; `AlertDeliveryJob` sends.
- Payload: versioned JSON with a schema and examples in `docs/api/alerts/`; it carries links, never secrets or agent-supplied free text beyond names.

## Rules and edge cases

- Grouping: a kind raised on many hosts within 5 minutes is one delivery with a count and the first 20 hosts, so a new KEV entry sends one message.
- Dedup keys make retried jobs raise nothing twice; an event is raised again only after it cleared.
- HTTPS only by default. Private addresses are allowed, as this is a self-hosted product; loopback, link-local and cloud metadata are not. The address checked is the address connected to. No redirects. 10 s timeout, 64 KB read. 8 tries over about a day, then failed.
- No event is raised for the first evaluation of a new host or for a re-triage of old data at upgrade.
- Creating or changing a destination needs the second factor and is audited.

## Tests

- Specs for every event kind, dedup, grouping, signature, retry, the address guard (including DNS rebinding) and secret redaction in logs.

## Open questions

None.
