# SELF-HOST-AIRGAP: run without internet access

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md). Decisions and the reasons: [ADR 0049](../../decisions/0049-self-hosted-install.md), "What this means for SELF-HOST-AIRGAP".

**Approval.** The owner accepted ADR 0049 on 2026-12-28: each organisation signs its own bundles. Built on SELF-HOST, and after ACCESS-OIDC, because Google cannot be reached offline.

## Slice 1: build and import

- **`fleet bundle keygen`,** once, on the connected machine: a minisign key pair with a password. The public key is copied to the server by hand, into its settings. It cannot be changed in the dashboard.
- **`fleet bundle build`,** on the connected machine: downloads each source from its configured address over HTTPS and writes one signed file:
  - Debian and Ubuntu advisories, Debian and Ubuntu triage, KEV and EPSS;
  - the starter rule files;
  - an agent release with its own manifest and signature;
  - a manifest: format, build time, each source's address, download time, size and SHA-256.
- **`fleet bundle import FILE`,** on the server: signature, then checksums and limits of every part, then the import. Built on the existing import tasks and their limits. No dashboard upload: the server accepts at most 64 MiB in a request, and the four large sources alone are about 310 MiB.
- Data sources (mockup approved first) shows the bundle's date and warns when it is stale.
- With a bundle key set, the scheduled downloads are off, and the doctor says so rather than reporting a failure.

## Slice 2: server and agent offline

- **Server upgrade:** `fleet save` on the connected machine packs the release archive with its images, and checks the archive's provenance there. `fleet load` compares each image with the ID in the archive's manifest, since loading a file can lose the registry digest.
- **First agent install offline:** the bundle carries the release public key for convenience. The guide says to compare it by another route than the server or the bundle: the key printed in `docs/releases.md`, read on another machine. `ca.pem` is handled the same way. The Ansible role carries both.

## Rules and edge cases

- Signed with the organisation's own key, never the release key. The agent release inside is still checked against the release key, so a stolen bundle key cannot bring an agent of its own.
- A stolen bundle key can falsify advisory data. The existing guards against mass withdrawal still apply, and are confirmed by an operator, not by the bundle.
- **All or nothing.** The parts are imported in one transaction. If measurements show that it holds locks too long, this rule is taken to the owner and not quietly weakened.
- **Older is refused:** the build time must be later than the last imported one, and at most a day in the future, so that a wrong clock cannot block later bundles.
- **Age is the download's, never the import's.** Fresh import of old data is still old data. A source missing from a bundle keeps its own date.
- Rules are offered as the import page does today. A bundle never changes an operator's rules by itself.

## Tests

- Truncated, tampered, unsigned, wrongly signed, older, and dated in the future: nothing changes.
- One bad part among good ones, and a kill in the middle of the import: nothing changes.
- A withdrawal above the limit is held back.
- On a network without internet access: install, sign in, enroll an agent, import a bundle, upgrade the server. No attempt to reach the internet.

## Open questions

- None. Question 5 of ADR 0049, each organisation holding its own bundle key, was answered yes (owner, 2026-12-28).
