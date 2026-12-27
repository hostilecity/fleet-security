# ADR 0040: Direction: a best-in-class self-hosted enterprise product

- Status: Accepted for the direction, the backlog and its order (asked for by the owner, 2026-12-27). The choices listed under "Needs the owner" are not decided here
- Decision issue: the milestones "Enterprise 1" to "Enterprise 5"
- Requirements: `FR-6.1` to `FR-6.18`

## Context

The owner wants Fleet Security to compete with the best enterprise tools as a self-hosted product. A comparison with the public documentation of Tenable, Qualys, Rapid7, Microsoft Defender Vulnerability Management and Wazuh (2026-12-27) found the matching, triage, update channel and task model strong. The gaps are:

- **First impression.** The pages are correct and accessible but wordy, with nine filters and long notes before the first host, and no overview.
- **Getting findings to people.** No alerts, exports, findings API, owners or deadlines, and no way to look a CVE up across the fleet.
- **Coverage.** dpkg packages only. About 70 CIS-aligned checks a distribution, where a commercial audit of the Debian 13 Level 1 Server benchmark lists about 263 items. Two distributions, one architecture.
- **Enterprise access.** One sign-in provider and one level of access.
- **Installing it.** The only documented deployment is GitHub Actions over SSH behind Cloudflare, which another organisation cannot reuse.

## Decision

1. **Position:** the most trustworthy and explainable exposure and hardening platform for Linux servers that an organisation runs itself. Not matched: Windows and macOS agents, cloud posture management, and endpoint detection and response.
2. **The scope limits stay** (requirements, section 1): no multi-tenancy, no hosted service, no arbitrary commands, no automatic remediation without an operator. The operator API stays on the private hostname (ADR 0033).
3. **What makes it different stays:** a verdict has a readable reason, unknown is never shown as safe, scores are published, and the main agent unit gains no privilege.
4. **Priority.** Within a step, issues run in parallel where nothing blocks them.

| Step | Issues | Why now |
|---|---|---|
| 1 | UX-DESIGN, UX-DEMO, API-FINDINGS, ALERT-CORE, CIS-KERNEL | Mockups start the approval early. The rest unblock later work and need no approval |
| 2 | UX-SHELL, UX-OVERVIEW, CVE-SEARCH, CIS-MOUNTS, CIS-EXCEPTIONS, ASSET-CONTEXT | The new look, and the most asked question: are we affected? |
| 3 | UX-HOST, UX-FLEET, UX-DARK, UX-WORDS, ALERT-UI, EXPORT-CSV, KEV-DETAILS, OPS-METRICS, SBOM-EXPORT, CIS-AUTH | Completes the look and the ways out |
| 4 | SELF-HOST, ACCESS-ROLES, ACCESS-OIDC, SLA-POLICY, SCA-LANG, ALERT-CHANNELS, TRUST-PACK | What an organisation needs before it can adopt it |
| 5 | SCA-CONTAINERS, CIS-LOGGING, CIS-FRAMEWORKS, OS-OLDER, ARCH-ARM64, AUDIT-STREAM, RISK-CONTEXT, UX-PALETTE, UX-FIRSTRUN | Breadth |
| 6 | Everything else in the five milestones | |

5. **How it is run.** AGENTS.md applies unchanged: mockups are approved before views merge, each pull request is reviewed independently before it merges, and specs, requirements and ADRs change in the same pull request.

## Needs the owner

Work that reaches one of these stops there, and the issue says so:

- the mockups of UX-DESIGN and of each later view;
- a new task type, unattended tasks and reboots (DEC-14): PATCH-SECURITY, PATCH-WINDOWS;
- a distribution or architecture in the fleet profile (DEC-01): OS-OLDER, OS-RPM, ARCH-ARM64;
- a new privilege for any agent unit: SCA-LANG, SCA-CONTAINERS;
- the permission table of ACCESS-ROLES, and any endpoint on the public hostname (ACCESS-SCIM);
- publishing images publicly (SELF-HOST).

## Consequences

- Fifty-one issues. Specs of later steps are outlines: the one who starts an issue completes its spec first, in the same pull request.
- ADR 0039 is taken by the load test design (#534), which is proposed.
