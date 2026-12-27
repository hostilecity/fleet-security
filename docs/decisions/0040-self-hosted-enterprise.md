# ADR 0040: Direction: a best-in-class self-hosted enterprise product

- Status: Accepted for the direction, the backlog and its order (asked for by the owner, 2026-12-27). The choices listed under "Needs the owner" are not decided here
- Decision issue: the milestones "Enterprise 1" to "Enterprise 5"
- Requirements: `FR-6.1` to `FR-6.18`

## Context

The owner wants Fleet Security to compete with the best enterprise tools as a self-hosted product. A comparison with the public documentation of Tenable, Qualys, Rapid7, Microsoft Defender Vulnerability Management and Wazuh (2026-12-27) found the matching, triage, update channel and task model strong. The gaps are:

- **First impression.** The pages are correct and accessible but wordy, with eight filters and long notes before the first host, and no overview.
- **Getting findings to people.** No alerts, exports, findings API, owners or deadlines, and no way to look a CVE up across the fleet.
- **Coverage.** dpkg packages only. About 70 CIS-aligned checks a distribution, where Tenable's audit file for the CIS Debian 13 Level 1 Server benchmark has an [estimated 263 items](https://www.tenable.com/audits/CIS_Debian_Linux_13_v1.0.0_L1_Server). Two distributions, one architecture.
- **Enterprise access.** One sign-in provider and one level of access.
- **Installing it.** The only documented deployment is GitHub Actions over SSH behind Cloudflare, which another organisation cannot reuse.

## Decision

1. **Position:** the most trustworthy and explainable exposure and hardening platform for Linux servers that an organisation runs itself. **Proposed, for the owner to confirm:** do not chase Windows and macOS agents, cloud posture management, or endpoint detection and response. No issue is created for them.
2. **The out-of-scope list in requirements section 1 stays as written**, including no multi-tenancy, no hosted service, no arbitrary commands, no physical devices and no automatic remediation of findings. The operator API stays on the private hostname (ADR 0033). An issue that would need a limit changed is listed under "Needs the owner" and starts only after that.
3. **What makes it different stays:** a verdict has a readable reason, unknown is never shown as safe, scores are published, and the main agent unit gains no privilege.
4. **Priority.** Within a step, issues run in parallel where nothing blocks them.

| Step | Issues | Why now |
|---|---|---|
| 1 | UX-DESIGN, UX-DEMO, API-FINDINGS, ALERT-CORE, CIS-KERNEL, CIS-TREND | Mockups start the approval early. The rest unblock later work and need no approval. History starts when collection does |
| 2 | UX-SHELL, UX-OVERVIEW, CVE-SEARCH, CIS-MOUNTS, CIS-EXCEPTIONS, ASSET-CONTEXT | The new look, and the most asked question: are we affected? |
| 3 | UX-HOST, UX-FLEET, UX-DARK, UX-WORDS, ALERT-UI, EXPORT-CSV, KEV-DETAILS, DECISION-SCOPE, OPS-METRICS, SBOM-EXPORT, CIS-AUTH | Completes the look and the ways out |
| 4 | SELF-HOST, ACCESS-ROLES, ACCESS-OIDC, SLA-POLICY, SCA-LANG, ALERT-CHANNELS, AGENT-DEPLOY, TRUST-PACK | What an organisation needs before it can adopt it |
| 5 | SCA-CONTAINERS, CIS-LOGGING, CIS-FRAMEWORKS, OS-OLDER, ARCH-ARM64, AUDIT-STREAM, RISK-CONTEXT, UX-PALETTE, UX-FIRSTRUN | Breadth |
| 6 | Everything else in the five milestones | |

5. **How it is run.** AGENTS.md applies unchanged: mockups are approved before views merge, each pull request is reviewed independently before it merges, and specs, requirements and ADRs change in the same pull request.
6. **No phase gate.** Phase 3's acceptance (#39) is open and waits for checks on the owner's VMs. The owner asked for this work to begin now, so these milestones are not blocked by it, as the operator API and Ubuntu milestones were not. New agent facts and API fields are still added compatibly, so the waiver in NFR-5 is not relied on.

## Needs the owner

Work that reaches one of these stops there, and the issue says so. Each replacement of an accepted decision has an ADR of its own, as [ADR 0019](0019-scale-direction.md) asks for its known limits.

| What | Issues |
|---|---|
| The mockups, before any view merges | UX-DESIGN and every issue with a view |
| Automatic remediation (requirements, section 1), unattended tasks and reboots (DEC-14) | PATCH-WINDOWS |
| A new task type (DEC-14) | PATCH-SECURITY |
| A distribution or architecture in the fleet profile (DEC-01) | OS-OLDER, OS-RPM, ARCH-ARM64 |
| A new privilege for any agent unit | SCA-LANG, SCA-CONTAINERS, and any relaxing of the main unit |
| Sign-in other than the Google allowlist (ADR 0006), and the permission table | ACCESS-OIDC, ACCESS-ROLES |
| An endpoint on the public hostname | ACCESS-SCIM |
| Another way to deploy, another certificate source (ADRs 0005, 0023, 0024), public images | SELF-HOST |
| The published score and its order (ADR 0032) | RISK-CONTEXT, KEV-DETAILS |
| Decisions that cover future hosts (ADR 0032) | DECISION-SCOPE |

## Consequences

- Fifty-four issues. Specs of later steps are outlines: the one who starts an issue completes its spec first, in the same pull request.
- ADR 0039 is taken by the load test design (#534), which is proposed.
