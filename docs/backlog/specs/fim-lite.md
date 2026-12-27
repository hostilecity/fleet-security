# FIM-LITE: file integrity monitoring for sensitive paths

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- Compared with dpkg's md5sums and conffiles, and with the previous report. Hashes only, never contents.

## Rules and edge cases

- The server cannot add paths: only a local setting on the VM can.

## Tests

- Upgrade, conffile edit, deletion and rename scenarios.

## Open questions

None.
