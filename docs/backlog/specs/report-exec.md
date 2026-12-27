# REPORT-EXEC: printable posture report and scheduled delivery

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- An HTML report with a print stylesheet, stored as a self-contained file.

## Rules and edge cases

- Not evaluated hosts are named in the report. No claim of compliance is made: CIS-aligned, as DEC-10 says.

## Tests

- Parity spec against the page's query objects.

## Open questions

None.
