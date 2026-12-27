# CIS-EXCEPTIONS: per-host and per-tag exceptions for CIS rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The engine and API may merge first. A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- Table `cis_exceptions`, following `finding_decisions`: never deleted, ended with a reason.
- `HostComplianceSummary` gains the count of excepted failures, kept by a trigger on `cis_exceptions` beside the existing ones, and by a scheduled recount at expiry, as the passing of a date fires no trigger.
- The engine, summaries and operator API (`cis.excepted`) come first; the pages follow the mockups.

## Rules and edge cases

- An exception never changes a stored result. It is not applied to a rule version whose severity rose after it was made: it is suspended and shown as due.
- A tag exception follows the tag: hosts gain and lose it as their tags change.
- More than 10 in 15 minutes needs the second factor, as decisions do.

## Tests

- Specs for tag changes, expiry, suspension, summary counts against a recount, and the statement count of the Compliance page.

## Open questions

- Whether 365 days is the right maximum.
