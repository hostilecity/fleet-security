# Alert webhooks

For a destination of the kind Webhook. Slack, Microsoft Teams and email get text for people, not this format.

What a receiver of Fleet Security's alerts gets, and how to check it (FR-6.5, [ADR 0042](../../decisions/0042-alerts.md)). Setting alerts up on the server: [alerts.md](../../operations/alerts.md).

- [`message.schema.json`](message.schema.json): the JSON Schema of the body, `schema_version` 1.
- [`examples/`](examples): one message of each kind, and a daily digest.

`server/spec/contract/alert_message_contract_spec.rb` checks the examples, the messages the server makes, and the signature below against these files.

## The request

`POST` to your URL, `Content-Type: application/json`, at most 10 seconds. Answer any `2xx` once you have stored the message; do slow work after that. Any other answer, a redirect included, is a failure and is tried again.

| Header | |
|---|---|
| `X-Fleet-Delivery` | The delivery's id, the same on every try. Also `id` in the body, where the signature covers it |
| `X-Fleet-Event` | The kind, also in the body |
| `X-Fleet-Timestamp` | When this try was sent, in Unix seconds |
| `X-Fleet-Signature` | `v1=` and the hex HMAC-SHA256 of `<timestamp>.<body>`, keyed with the destination's signing secret |

## Check the signature

Over the raw bytes of the body, before you parse it. The key is the whole secret as it was printed, `fleet_whs_` included. Compare in constant time, and refuse a timestamp more than 5 minutes from your clock: it stops a recorded message from being played back.

```python
import hashlib, hmac, time

def verified(secret: str, headers, body: bytes) -> bool:
    timestamp = headers.get("X-Fleet-Timestamp", "")
    if not timestamp.isdigit() or abs(time.time() - int(timestamp)) > 300:
        return False
    expected = "v1=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, headers.get("X-Fleet-Signature", ""))
```

To test your code (the secret is made up):

<!-- signature example -->
```text
secret: fleet_whs_EXAMPLE-not-a-real-secret
timestamp: 1798365962
body: {"schema_version":1,"kind":"test"}
signature: v1=0ed948e388d1e6884edc3b1d9b01b87952f7af1db262623d0dfea917afea39e1
```

## What to expect

- **At least once.** A message can arrive twice: when your answer was lost, or the server stopped before it stored it. Keep the ids you have handled, for at least 2 days, and answer `2xx` to one you know. One that an operator sends again has a new id.
- **No order.** A retried message can arrive after a newer one. Use `first_event_at` and `last_event_at`.
- **Not at once.** Events of one kind are collected for 5 minutes from the first one, so a message comes 5 to 7 minutes after it. A long fleet-wide change can send several, one for each window.
- **Retries.** 8 tries over about a day: after 1, 5 and 15 minutes, then 1, 3, 7 and 13 hours. After that it is given up, and stays in the server's list. A `2xx` counts as soon as its status arrives, whatever becomes of the rest. While your receiver does not answer, its messages take turns, so each is tried less often; one older than 2 days is given up.
- **Lists are cut.** `hosts` and `subjects` hold at most 20 each, `subjects` of a host at most 5. The counts are complete: compare them before you say "all".
- **`cleared_count`** counts what was already over when the message was made, such as a host that came back within the window. There is no message when something ends later.
- **`exception_ended_count`** on a check: that many of its events came because an exception ended, not because the check broke. When it equals `event_count`, nothing changed on the hosts.
- **Untrusted text.** Host names are whatever someone called the machine. Escape them wherever you show them.
- **A daily digest** has the kind `digest`, and comes only from a rule that sends once a day. `alerts` holds what each kind has to say, in the form of a message about that kind alone. The counts and `hosts` beside it are of all kinds together; `subjects` is empty there, though `subject_count` counts them.
- **New fields** can appear in version 1. Ignore the ones you do not know.
