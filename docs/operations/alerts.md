# Alerts

Fleet Security can tell your own tools when something needs attention, through signed webhooks (FR-6.5, [ADR 0042](../decisions/0042-alerts.md)). Nothing is sent, or recorded, until you add a destination and a rule. Both are managed under **Alerts** in the dashboard, or with commands on the server.

Writing the receiver: [docs/api/alerts/README.md](../api/alerts/README.md).

## Set it up

1. **Alerts > Destinations > Add destination.** Type a name, the webhook's address and a code from your authenticator app. The signing secret is shown **once**: give it to the receiver.
2. **Send test**, and read the result.
3. **Alerts > Rules > Add rule**, or turn on one of the ready-made ones.

Everything that changes a destination needs the second factor: a new code each time to add or change one or to replace its secret, and at most every 5 minutes to pause, resume or delete one. Pausing or deleting a rule needs it too. Afterwards only the address's host and port are shown.

### From a shell

Run these on the server VM. The URL is read without being shown, because it often holds a token:

```sh
read -rs URL && export URL       # paste https://hooks.example.com/… and press Enter
docker exec -e URL -e NAME="Chat relay" fleet-cmdb bin/rails alerts:create_destination
docker exec -e DESTINATION=1 fleet-cmdb bin/rails alerts:test
docker exec -e NAME="Everything" -e DESTINATION=1 -e KINDS=all fleet-cmdb bin/rails alerts:create_rule
```

The first command prints the signing secret **once**. Give it to the receiver.

## What raises an alert

| Kind | When | Severity | Over when |
|---|---|---|---|
| `vulnerability.known_exploited` | A host has a finding that CISA lists as exploited, and had none for that advisory. Not for an Ignorable one, such as a kernel that is not running | critical | It is fixed, or no longer listed |
| `host.offline` | A host turns Offline | high | It is heard from again |
| `cis.failed` | A CIS-aligned check that passed or did not apply now fails, also when it could not be read in between. Or an exception to it ended while it still fails | the check's | It passes, or no longer applies |
| `advisory_data.stale` | Advisory data, CISA's list or EPSS is older than its limit, or was never downloaded though it is needed | high | It is refreshed |
| `rollout.halted` | An agent rollout halts, or someone halts it | high | It is resumed or cancelled |
| `job.failed` | A background job failed every retry. Once for each kind of job | high | That kind has not failed for an hour |

- **Once.** Each is told once, and again only after it was over. There is no message when it ends.
- **What a new rule tells you.** Only what changes after you made it, except stale data and jobs that failed within the last hour, which it finds within 5 minutes. Those two it learns of only if no other rule was told already. Look at the dashboard once for what is already wrong.
- **After the server was down** for more than 5 minutes, hosts that turn Offline are told only once they had time to report again: the stale threshold, 15 minutes by default, and at most an hour, so a server outage does not look like a fleet outage.
- **New checks.** Rules can be imported before every agent reports what they need. The check is then "not readable", and the first real result after the agent's update raises nothing, however late it comes. The same holds for a check that was unreadable for longer than history is kept (`retention.days`).
- **Exceptions.** When an exception ends, passes its last day or is suspended, each check it covered that still fails is told, within minutes, also if it was told before the exception. The message says how many of a check's failures came that way (`exception_ended_count`). A host that only loses the exception's tag is not told of.
- **CISA's list.** The first one ever loaded raises nothing for findings you already have. Clearing it ends nothing.
- **Not told:** what a new host's first evaluation finds, the first readable result of a new or newly enabled check on a host, and what an upgrade finds by going over old data (unless new advisories or a new list arrive meanwhile). The dashboard shows them. Nor a failure that an [exception](cis-rules.md#exceptions) covers.

## Rules

A rule takes kinds, and can narrow them:

```sh
docker exec -e NAME="Critical checks" -e DESTINATION=1 -e KINDS=cis.failed -e MIN_SEVERITY=critical fleet-cmdb bin/rails alerts:create_rule
docker exec -e NAME="Production down" -e DESTINATION=1 -e KINDS=host.offline -e TAGS=prod,web fleet-cmdb bin/rails alerts:create_rule
```

`TAGS` means hosts with **any** of them. A rule that could never send something it names is refused: tags on a kind that is about no host, or a minimum above a kind's severity. Two rules that take the same event send two messages. At most 20 destinations and 50 rules.

## When it is sent

Events of one kind are collected for 5 minutes from the first, then sent as one message with the counts and the first 20 hosts. So a message comes 5 to 7 minutes after its first event, and a new entry in CISA's list sends one message, not one for each host. A change that takes longer than that to reach the fleet sends one for every 5 minutes.

A message that is not answered with a `2xx` within 10 seconds is tried 8 times over about a day, then given up. It can arrive twice, and out of order.

## See and change

In the dashboard, open a rule or a destination to change, pause or delete it. A destination can be deleted once no rule uses it. **Alerts > Deliveries** shows what was sent, where, the result and the next try. **Send now** tries a waiting message at once. **Send again** sends a finished one as a new message with a new id: not while a copy of it is waiting, and at most 20 in 15 minutes.

On the server:

| Command | |
|---|---|
| `alerts:list` | Destinations and rules, and when each destination was last tried |
| `alerts:deliveries` | The newest deliveries, their result and next try. `DESTINATION=1`, `STATE=failed`, `LIMIT=100` |
| `alerts:pause`, `alerts:resume` | `DESTINATION=1` or `RULE=1` |
| `alerts:replace_secret` | A new signing secret, shown once. The old one stops at once; messages the receiver refuses meanwhile are tried again |
| `alerts:delete` | `RULE=1`, or `DESTINATION=1` once no rule uses it. A destination's deliveries go with it |

The commands cannot change a rule or a URL: use the dashboard. Every change is in the audit log, as the operator, or as **System** for a command, with a destination's host and port but never its URL or secret.

**Paused.** What happens while a rule or its destination is paused is not sent later either. What a destination was already waiting for when it was paused is kept, and sent when it is resumed within 2 days. Pausing a rule drops what it was still collecting.

Deliveries and events that are over are kept for the retention window (`retention.days`).

## Where alerts can go

`https://` to a public or private address. Never the server itself (loopback), link-local, cloud metadata, multicast or reserved addresses; a name is refused if any of its addresses is one. This is checked when you add the destination and again at every try, and the connection goes to the address that was checked. Redirects are not followed, and proxy settings (`https_proxy`) are ignored. The server's firewall has to allow the destination ([configuration.md](configuration.md#outbound-access)).

A receiver with a certificate from your own authority: put the authority's PEM file where the container can read it and set `FLEET_ALERTS_CA_FILE`. One without TLS: `FLEET_ALERTS_ALLOW_HTTP=true`, on a network you trust, since anyone on the way can read the messages.

## When nothing arrives

1. **Send test**, or `alerts:test`, says what goes wrong: `could not connect in time`, `TLS failed: certificate verify failed (…)`, `HTTP 403`.
2. `alerts:list`: is the rule or its destination paused, and does the rule take that kind, severity and tag?
3. `alerts:deliveries STATE=failed`: was it tried and given up?
4. No delivery at all: the event may be one that is not told (above), or already told and not over. Check that jobs run (`job_liveness` in [`/health`](health-and-jobs.md#get-health)).

"The destination cannot be decrypted" means `FLEET_ENCRYPTION_KEY` changed. Add the destination again, change its rules to the new one, and delete the old one.
