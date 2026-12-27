# ALERT-CHANNELS: Slack, Microsoft Teams and email destinations with daily digests

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- One formatter per channel over the same event payload.
- SMTP settings from the environment; TLS required unless turned off explicitly.

## Rules and edge cases

- A digest with nothing to say is not sent.

## Tests

- Golden-message specs per kind and channel; hostile names.

## Open questions

- Whether email should be sent through your own SMTP relay only.
