# ALERT-CHANNELS: Slack, Microsoft Teams and email destinations with daily digests

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Decided in [ADR 0050](../../decisions/0050-alert-channels.md), on top of [ADR 0042](../../decisions/0042-alerts.md). Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- One formatter per channel over the same event payload.
- SMTP settings from the environment; TLS required unless turned off explicitly.
- A rule sends at once, or once a day at an hour of a time zone.

## Rules and edge cases

- A digest with nothing to say is not sent.
- A chat's URL and the mail server's name go through the webhook's protection: the address guard at every try, no redirect, 10 s, 64 KB.
- A name formats nothing, mentions nobody, links nowhere and adds no mail header.
- What is not known is said to be not known. A cut list says how many it leaves out, and what was over already is counted as over.
- Every change of a destination needs the second factor, whatever its channel (ALERT-UI).

## As built (#549)

For operators: [alerts.md](../../operations/alerts.md).

- **Columns.** `alert_destinations.channel` (`webhook`, `slack`, `teams`, `email`), `rests_until`; `url` is null for email, and `secret` for all but a webhook, both by a check. `alert_rules.digest_hour`, `digest_time_zone`, `next_digest_at`. New table `alert_digest_entries` (rule, batch).
- **One payload.** `alert_deliveries.body` stays the JSON of ALERT-CORE for every channel. `Alerts::Words` turns it into titles and lines, the ones the Alerts pages show too; `Alerts::Slack`, `Teams` and `Email` format those when the message is sent. The page of a chat's or mailbox's delivery shows the text instead of the JSON.
- **Email.** `Alerts::Email`, with Ruby's `net-smtp`. Settings are read at boot and a wrong one stops it. One recipient, one connection a message, the delivery's id as Message-ID on every try.
- **Rates.** One message a second to the mail server and to each chat's host, counted over all addresses and channels there. A webhook goes meanwhile. `Retry-After` of a `429` or `503` rests the whole destination, an hour at most; **Send now** ends the rest. A `5xx` to a message is final.
- **Turns.** `Alerts::Deliver` picks a destination, not a message: healthy servers first, then those that took over 3 s or failed before, and among equals the one tried longest ago. A server that does not answer rests for the run, with all its destinations.
- **The end of the time** closes the connection to the mail server at whatever step it is. Only a server that took the message is told goodbye.
- **The Compose install** has `secrets/smtp_password`, made empty. `fleet` refuses a password without a user name, and the reverse.
- **Digests.** `Alerts::Dispatch` adds an entry instead of a delivery, and `Alerts::Digests` makes the message when it is due, under the same lock. Kind `digest`, for a webhook too: `alerts` in the schema. Pausing or deleting a rule drops what it collected. Changing it to send at once sends it.
- **The clocks.** An hour that is skipped is the next one; one that comes twice is the first.
- **"Sent", not "Delivered",** for email and Teams, which only say that they took the message.
- **The demo** answers for the mail server as for its receivers: nothing leaves the machine.
- **Not tried against a real Slack workspace, Teams tenant or mail provider.** The specs use the documented formats and a real SMTP server with TLS on this machine.

## Tests

- Golden messages for every kind and channel (`spec/fixtures/files/alerts`), hostile names in each, the longest message there can be.
- Email against a real SMTP server: encryption, certificate, sign-in, refusals, the address guard, and a server that is silent or slow at every step.
- Digests: collecting, nothing to say, a server that was away, pausing, a crash, both changes of the clocks.

## Open questions

- Whether email should be sent through your own SMTP relay only. Built that way: one mail server from the environment, and no other way out. The owner confirms it, or asks for more in an issue of its own.
