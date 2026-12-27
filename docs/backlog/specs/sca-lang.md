# SCA-LANG: language packages and binaries on hosts

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** An ADR extending 0011 and 0028, and the privilege of the scan unit, are approved by the owner before the agent part merges.

## Scope

- Sliced: (1) ADR, contract and storage; (2) Go and Rust binaries; (3) Python and Node.js; (4) Java and Ruby; (5) pages.
- The scan runs in its own short-lived unit without network, like the library scan (VT-A02), so that parsing hostile archives, and the memory it takes, stay out of the network-facing agent.
- Storage reuses content-addressed chunks (ADR 0028) with a `source` per package.

## Rules and edge cases

- Vendored copies owned by a dpkg package are attributed to that package and not reported twice.
- Paths under home directories are excluded unless enabled on the VM.
- A package a language feed does not name is not known to be safe.

## Tests

- Version-order corpora per ecosystem; hostile archives (zip bombs, traversal names); peak memory.

## Open questions

- Whether the scan may read home directories when enabled (default: no).
