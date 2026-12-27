# CIS-FRAMEWORKS: map checks to PCI DSS, NIST 800-53, SOC 2 and ISO 27001

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- `docs/api/rules` gains optional `controls: [{framework, id}]`. Control ids only, with titles in our own words: framework text is copyrighted.

## Rules and edge cases

- Controls no rule covers are listed as not covered.

## Tests

- Import, versioning and parity specs.

## Open questions

- Which framework to finish first (proposed: NIST 800-53, which is public domain).
