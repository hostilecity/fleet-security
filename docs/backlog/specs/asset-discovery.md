# ASSET-DISCOVERY: find machines without an agent

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- The server never scans a network and holds no hypervisor password: small collectors, starting with ESXi and CSV, push lists in.

## Rules and edge cases

- Matches are suggestions when only a hostname agrees.

## Tests

- Matching corpus: clones, renames, several addresses.

## Open questions

- Which source to build first (proposed: ESXi, then OPNsense Kea leases).
