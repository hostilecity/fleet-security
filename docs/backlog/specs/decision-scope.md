# DECISION-SCOPE: record a vulnerability decision for a tag or many hosts at once

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** Decisions that cover future hosts amend ADR 0032: the owner approves the ADR before it merges. A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- `finding_decision_scopes` create and end per-host `finding_decisions`, so rules, audit and suspension work as they do now.

## Rules and edge cases

- The limits of ADR 0032 stay: 90 days, 30 for a known exploited CVE.
- Applying to hosts affected later is new: the ADR says so.

## Tests

- Hosts joining and leaving a tag; new hosts; suspension of one host only; batches of 10,000.

## Open questions

- Whether a control may be stated for a tag at all (ADR 0032 confirms each host).
