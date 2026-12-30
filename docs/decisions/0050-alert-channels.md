# ADR 0050: Alerts to Slack, Microsoft Teams and email, and daily digests

- Status: Accepted (owner, 2026-12-29)
- Decision issue: #549 (ALERT-CHANNELS)
- Requirements: `FR-6.5`, `NFR-1`
- Extends: [ADR 0042](0042-alerts.md)

## Context

ADR 0042 sends signed JSON to a webhook. Most teams read a chat or a mailbox and have no receiver to write. Three things are new: text that people read and programs format, a mail server that is neither a URL nor chosen in the dashboard, and messages that wait for an hour of the day.

## Decision

1. **One payload, one formatter for each channel.** Every delivery stores the JSON of ADR 0042. What a chat or a mailbox gets is written from it when it is sent (`Alerts::Words`, `Slack`, `Teams`, `Email`), so all channels say the same and nothing is read again. *Rejected:* a template an operator edits, which would make each name's escaping the operator's problem.
2. **Names go where the channel has no markup.** Slack: `plain_text` objects, escaped besides. Teams: `TextRun`, which has no Markdown, in an Adaptive Card that lists no mentions, with every `{{` and `${` of a name broken up, since cards have functions and templates of that form. Email: plain text, quoted-printable, with the subject encoded unless it is plain words; no HTML part. *Rejected:* escaping Markdown or `mrkdwn`, which Slack has no way to do for `*` and `_`, and Teams does not document.
3. **What programs link by themselves is broken up.** Mail and chat programs make a link of any address they see. In a name that holds a scheme, `www.`, `@`, or a name or address with a path, a port, a query or a fragment, each dot becomes `[.]`. A bare name such as `vm-01.example.lan` stays: it is what most hosts are called, and a link made of it leads where it says.
4. **A chat's webhook is held to every rule of ADR 0042:** the URL is encrypted and never shown, the address is checked at every try, no redirect, 10 seconds, 64 KB. It is not signed, because neither chat checks a signature, so it has no signing secret, and it gets none of a delivery's headers.
5. **Email goes through one mail server, set in the environment** (`FLEET_SMTP_HOST` and the rest). It is the operator's own relay or their provider's. *Rejected:* looking up each recipient's mail server, which means running a mail sender with its own reputation, port 25 and unencrypted fallbacks; and settings in the dashboard, where a taken-over session could read all alerts by changing them. The password is therefore never in the database, and is never logged or shown.
6. **The mail server is held to the same rules:** one look-up a try, refused addresses, the certificate checked against the name, 10 seconds for the whole try, the sign-in and the goodbye included, 64 KB of answers. When the time is over or anything fails, the connection is closed without a goodbye, since one would wait for an answer. TLS is required, by STARTTLS or from the start. `FLEET_SMTP_TLS=off` turns it off, and then a password is refused at boot. A server that stops offering STARTTLS gets neither the password nor the message.
7. **One recipient for each email destination,** shown and audited as it is. A group's address reaches more people. *Rejected:* a list, where one refused recipient would repeat the message to all others at every try.
8. **"Sent" is all that a mail server or Teams can say.** Both answer that they took the message, not that it arrived, so the pages say "Sent" for them and "Delivered" for the others. When the message was sent and no answer came, the pages and the record say that it may still have arrived.
9. **Rate limits, counted for each server.** At most one message a second to the mail server, however many addresses there are, and to a chat's host, however many channels. Other destinations go meanwhile, so a chat slows no webhook. Only a test goes at once. A destination that answers `429` or `503` with `Retry-After` gets nothing before then, an hour at most. A mail server's refusal of a message for good (`5xx`) is not tried again; a refused sign-in is, since that is a setting to correct.
10. **A server that is dead costs a run one try, and a slow one goes last.** One job sends every alert. A server that does not answer is left alone for the rest of the minute's run with all its destinations. One that takes over 3 seconds, or has a message that failed before, comes after the others, as often as there is time. So from its second failure on a dead server delays the rest by at most one try a run. The first time, each one costs its one try, 10 seconds at most: many that die at once delay the others by a run or two. *Rejected:* a job for each destination, for the reason in ADR 0042, point 7.
11. **A rule sends at once or once a day,** at an hour of a time zone. Each group of events (ADR 0042, point 6) that the rule takes waits as an `alert_digest_entries` row, and at the hour they become one message, which counts what was over by then. Nothing collected is no message. What happened while the destination was paused is left out, also when it is resumed by then. The delivery, the end of the entries and the next time commit together. *Rejected:* one delivery for each kind held back until the hour, which would be up to six messages; and a job for each rule, where the time zone's changes of the clocks would be the scheduler's to get right.
12. **Adding or changing any destination needs the second factor,** as before. Making a rule daily does not, as no change of a rule does (ADR 0042, point 11).

## Consequences

- Host names and findings reach the operator's chat provider and mail server, and stay there under their rules.
- An email address of a destination is personal data if it is a person's. It is in the database, on the Alerts pages and in the audit log, never in the server's log.
- Slack and Teams can change their formats. A change of a formatter also changes how a message that is still waiting is written.
- The formats follow the chats' published documentation. They were not tried against a real workspace, tenant or mail provider before this was proposed.
- A digest can be a day old. A rule for what needs action now should send at once.
- `net-smtp` is named in the Gemfile. Rails brought it already; nothing new is installed.
