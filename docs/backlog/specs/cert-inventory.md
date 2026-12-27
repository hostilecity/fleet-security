# CERT-INVENTORY: TLS certificates in use and their expiry

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- Certificates only, parsed in the agent; files that hold a private key as well are read and only the certificate part kept in memory after parsing.

## Rules and edge cases

- The system CA bundle is not reported.

## Tests

- Parser fuzz corpus; combined PEM files.

## Open questions

None.
