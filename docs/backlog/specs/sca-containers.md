# SCA-CONTAINERS: container images and running containers

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** An ADR on container access is approved by the owner before the agent part merges. A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- Debian, Ubuntu and Alpine images first. Each digest is scanned by one host and stored once.

## Rules and edge cases

- Access to the Docker socket is root access: the agent reads the storage directories in the scan unit instead, or the feature is off.

## Tests

- Fixtures for overlay2 and containerd layouts; whiteout files; distroless.

## Open questions

- How the agent may read images (proposed: read-only storage directories in the scan unit).
