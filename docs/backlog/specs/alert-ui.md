# ALERT-UI: manage alert rules, destinations and deliveries in the dashboard

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- `/alerts` with Rules, Destinations and Deliveries.

## Rules and edge cases

- A saved secret is never shown again.
- Three ready-made rules are offered, off until chosen.

- Everything that changes a destination, or makes a secret, needs the second factor. It is checked in the transaction of the change.
- "Never" and "None this month" are said only where they are known.

## As built (#548)

Mockups: `alerts.html`, `alert-rule.html`, `alert-destinations.html`, `alert-deliveries.html`. For operators: [alerts.md](../../operations/alerts.md).

- **Pages.** `/alerts` (rules), `/alerts/destinations`, `/alerts/deliveries`, and a page for each rule, destination and delivery. Read when opened: they do not refresh by themselves.
- **One place that writes.** `Alerts::Setup` does every change for the pages and the rake tasks, checks all fields at once, and audits. New: `update_rule!`, `update_destination!`, `resend!`, and the actions `alert_rule.updated`, `alert_destination.updated` and `alert_destination.resent`.
- **Second factor** (purpose `change_alert_destination`). `Alerts::Setup` takes `confirm:`, which it calls inside the change's transaction, before anything is written. The operator and the factor stay locked until the commit. Only a check that passed there goes on; a refused one keeps its count of wrong codes. Adding, changing and a new secret ask for a new code every time. Pausing, resuming and deleting accept the 5-minute window. Rules, tests and sending again need none: they only use addresses that were confirmed.
- **Addresses are checked before the code**, so a mistyped one uses up no code. The URL is never shown again, only its host and port. The mockup draws the whole URL; ADR 0042, point 10, decides.
- **Ready-made rules** fill in the form. Nothing exists until it is saved. One is offered until a rule without tags takes its kind, paused or not.
- **Counts in the form** are exact only for a kind that one unchanged rule took on every host since the month began, because events are recorded only while a rule takes them. Else "At least 7 this month" or "Not counted yet".
- **Test.** Sent at once, one try, one at a time for each destination. The page waits for the answer, 10 seconds at most.
- **Sending again** makes a new delivery with its own id, so the old one keeps its result and a receiver that leaves out ids it knows takes the new one. For one that waits, the next try becomes now. Refused while the destination is paused.
- **Who sent it** is in the new column `alert_deliveries.sent_by_operator_id`, for tests and for messages sent again.
- **Search** covers the rule's name when the message was made, the destination, and the hosts a message names, so at most the first 20. The worst case, nothing found among 20,000 deliveries of 20 hosts, took 0.8 s.
- **Errors** are recorded as before and put in words by `AlertsHelper`.

Not here: alerts in `bin/demo`.

## Tests

- Request, accessibility and step-up specs.

## Open questions

None.
