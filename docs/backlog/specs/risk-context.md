# RISK-CONTEXT: asset context in the exposure score

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** This changes the score published in ADR 0032: the ADR is approved by the owner before it merges.

## Scope

- An ADR extending 0032 with the multipliers. Scores recomputed in batches by the existing re-triage run.

## Rules and edge cases

- No context lowers a score below today's: low criticality is a factor of 1.

## Tests

- Table-driven score specs; parity for unset hosts.

## Open questions

- The multipliers (proposed: high 1.5, critical 2, internet-facing 1.5).
