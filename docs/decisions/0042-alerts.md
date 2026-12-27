# ADR 0042: Alert events, rules, and signed webhook delivery

- Status: Proposed
- Decision issue: #547 (ALERT-CORE)
- Requirements: `FR-6.5`, `NFR-1`

## Context

Fleet Security knows when a host goes silent or a finding becomes known exploited, but nobody hears of it without opening the dashboard. Telling people means the server calls an address an operator chose. That is new: until now it only downloaded from a few fixed hosts. Two things make it hard:

- **Volume.** One new entry in CISA's list can concern every host at once. The code that finds out holds the locks of up to 100 hosts, so it has to stay fast, and 100,000 hosts must not become 100,000 messages.
- **Where a request can go.** A server that calls any address someone types can be made to call itself or a cloud's metadata service. Names can also answer differently a moment after they were checked (DNS rebinding).

## Decision

1. **An event is a condition that became true:** a kind, a host, and a subject. It is written once, in the transaction of the change, and again only after it was cleared. A unique index on the uncleared rows keeps that, whatever runs twice. Failed jobs (another database) and stale data (nothing changes) are looked for every 5 minutes instead, under the same rule. Not knowing is not clearing: an unreadable check or a host that is not evaluated ends nothing.
2. **Nothing is written unless a rule takes it.** Without rules a change that would raise an event costs one read of an empty table, and any other change nothing. So a rule tells what changes after it was made. *Rejected:* always recording events, which costs every installation for a feature it may not use, and repeats what the status history and result changes already keep.
3. **Quiet when everything is new or nothing is.** A host's first evaluation raises nothing, nor does a pass over old data after an upgrade.
4. **Messages are grouped by kind over 5 minutes** from the first event, with full counts and the first 20 hosts and subjects. The matcher writes one narrow row a host; matching rules and building messages is another job's work. *Rejected:* sending the first event at once and grouping the rest, which gives two messages for every incident.
5. **Delivery is at least once and unordered.** A try is committed before the request and its result after, so a crash in between sends the message again under the same id. 8 tries over about a day. One job sends, one request at a time; destinations take turns, so one that is down cannot hold up the others. *Rejected:* a job for each delivery, where a dead destination could fill the default queue's threads with timeouts.
6. **Signed with HMAC-SHA256** over `<timestamp>.<body>`, with a secret the server makes and shows once. The id is in the signed body.
7. **The address that is checked is the address that is connected to.** The name is looked up once for each try, every answer is judged, and the connection is made to one of them, while TLS checks the certificate against the name. Refused: loopback, unspecified, link-local, cloud metadata, multicast and reserved addresses, and IPv6 forms that carry an IPv4 address. Private networks are allowed, since the tools of a self-hosted product live there. No redirects, and no proxy from the environment, because a proxy would look the name up itself.
8. **HTTPS**, unless `FLEET_ALERTS_ALLOW_HTTP` is set. The URL is treated as a secret, as many hold a token: it is encrypted like the signing secret, and only its host and port are shown, logged or audited.
9. **Managed with rake tasks**, audited as the system. The dashboard's pages, with the second factor, are ALERT-UI.

## Consequences

- Host names, CIS rule titles, advisory ids and CVE numbers leave the server for the addresses operators choose. No operator's name or address does, nor any text an agent wrote beyond host names (an update's failure reason becomes one fixed word). The threat model has the rows (section 6.13).
- An alert comes 5 to 7 minutes after its event. An on-call tool that needs seconds should watch the host itself.
- A lost `FLEET_ENCRYPTION_KEY` makes every destination unusable; they are made again.
- A server that may only reach the internet through a proxy cannot send alerts outside its own network. That needs a decision of its own if anyone asks.
- An alert depends on its data: no known-exploited alert comes while CISA's list is stale, which is why stale data is a kind.
- Measured on PostgreSQL 16 on a 2-CPU machine: for 100 hosts that all gain a known-exploited finding, about 3 ms in their transaction without a rule and 4 ms with one; one message for each of 5 rules from 100,000 events in about 6 s, in pages of 1,000, on the default queue.
