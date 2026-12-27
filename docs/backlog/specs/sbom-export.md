# SBOM-EXPORT: CycloneDX and SPDX inventory per host

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Streams from the host's package set. Schemas vendored for tests with their licences.

## Rules and edge cases

- An unreadable or unsupported package report is an error, never an empty SBOM.
- The document names the report's time, not the request's, as its timestamp.

## Tests

- Schema validation, purl corpus for both distributions, names with `+` and epochs.

## Open questions

None.
