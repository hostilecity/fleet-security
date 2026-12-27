# KEV-DETAILS: use KEV due dates and ransomware use in triage and pages

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** Changing the order within a tier amends ADR 0032: the owner approves it before that part merges. A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- Read from `kev_entries` at read time; the sort needs one flag on the finding, set by the triage run as `kev` is.

## Rules and edge cases

- The tier does not change. CISA's date binds US federal agencies: the page calls it CISA's due date, never the operator's deadline.

## Tests

- Triage and re-triage specs when an entry's flag changes.

## Open questions

- Whether ransomware use should add points or only sort first (default: sort only).
