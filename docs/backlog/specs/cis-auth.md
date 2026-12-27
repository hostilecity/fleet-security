# CIS-AUTH: PAM, sudo, SSH access and account facts and rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

## Scope

- Parsers for `/etc/pam.d/common-*` with `@include`, `/etc/security/*.conf`, and `sudoers` with `@includedir`: only named settings are reported.

## Rules and edge cases

- Account names reported are those the users facts already report.

## Tests

- Fixtures from both images; hostile and unreadable files.

## Open questions

None.
