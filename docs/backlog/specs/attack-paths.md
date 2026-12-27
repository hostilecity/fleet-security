# ATTACK-PATHS: show how exposures combine

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- Combinations as data, in the rule format of CIS-LOGGING. SSH trust between hosts needs a new agent fact: key fingerprints only.

## Rules and edge cases

- Not a reachability proof: the page says possible, not proven.

## Tests

- A fixture fleet with known chains and near misses.

## Open questions

- Whether the agent may report authorised key fingerprints.
