# SELF-HOST-AIRGAP: run without internet access

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Built on the existing offline import tasks.

## Rules and edge cases

- Signed with a key separate from the release key.
- Installing an agent offline is covered: the bundle carries the release public key, and the guide says how to check it by another route than the server.

## Tests

- Truncated, tampered and old bundles.

## Open questions

- Who holds the bundle key.
