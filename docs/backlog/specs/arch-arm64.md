# ARCH-ARM64: ARM64 agents

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The fleet profile is an owner decision (DEC-01).

## Scope

- The release manifest names an architecture per artifact, with the signature scheme unchanged.
- GitHub's ARM64 runners are free for public repositories.

## Rules and edge cases

- Agents already installed must still accept manifests: the x86_64 entry stays where they read it.

## Tests

- Cross-architecture refusal; old agent against new manifest.

## Open questions

None.
