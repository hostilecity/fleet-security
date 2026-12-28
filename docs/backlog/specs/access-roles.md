# ACCESS-ROLES: roles and host groups for operators

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md). Decisions, the permission table and the reasons: [ADR 0048](../../decisions/0048-operator-roles-and-sign-in.md), part A.

**Approval.** ADR 0048 is **proposed**. No slice starts before the owner accepts it. A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Slice A1: permissions, with everyone an administrator

- `Permissions`: the ADR's table in code, with each permission's roles and what a limit does to it (`theirs`, `refused`, `no host data`). `docs/operations/permissions.md` publishes it, and a spec compares the two.
- `requires_permission "name", only: [...]` in every dashboard controller. `ApplicationController` checks it right after `require_operator!`, so before the second factor and any lookup. An action without a declaration is 403.
- `operator_allowlist_entries` gains `role`. The migration makes every entry an administrator.
- `OperatorSession.authenticate` and `.still_valid?` read the entry instead of asking whether it exists: same number of statements. The role is on `Current` for the request.
- `operators:allow` takes `ROLE`; `operators:role` is new; `operators:list` shows the role.
- The trigger for the last administrator, with its advisory lock.
- Audit actions `operator.role_changed` and `access.refused`.

## Slice A2: the operators page

- Mockup first: the list, adding someone, changing a role, removing someone (with the live service credentials they made), and the 403 page.
- Every change asks for a new code (`change_operators` in `SecondFactors::PURPOSES`, `fresh: true`). Not on oneself.
- Menus and buttons leave out what the person cannot do, from the same table. "Your second factor" needs a way in for those without Settings.
- Notices on every page follow the permission of the page they lead to (failed jobs, expiring credentials, partitions).

## Slice A3: limits by tag

- The entry gains `host_scope` (`all` or `tags`) and `host_tags`. Check constraints: `tags` is never used by an administrator, and `host_tags` is empty with `all`. `tags` with an empty list means no hosts. `TAGS` is refused on the command line until this slice is complete.
- One method returns the hosts for a person and a permission. Controllers and page models take it as an argument; `Host.find` leaves the dashboard.
- Class names below are those of `enterprise-ui-next`.
- The page models that sum summaries (`FleetList`, `FleetCompliance`, `FleetRisk`, `FleetOverview`, `FleetCveHosts`, `FleetDecisionsDue`, `LikelyTerminated`, `RuleResults`, `TaskList`) join the limit. Precomputed fleet figures are left out: `VulnerabilityDailyTotal`, `ComplianceDailyTotal`, `ExposedCve`, `VulnerabilityQuickWin`, `FailingChecks`, `CisRuleCounts`, `FleetActivity`.
- Where one record reaches several hosts, the others are left out: a batch's targets and excluded hosts, an exception's hosts, a decision's other candidate hosts, a host named in another host's warnings.
- Writes repeat the check under the host's row lock: `TaskBatches`, `FindingDecisions`, `CisExceptions`, `LikelyTerminated.retire!`, `Host#edit!` and the host actions.
- `Host#edit!` refuses to add or remove a tag that limits someone unless an administrator asks.
- Mockup: the overview and the fleet list for someone limited, with the words that say so.

## Rules and edge cases

- Denied is 403 for a page and 404 for a host outside the limit, the same 404 as for a host that does not exist.
- Role and limit changes apply on the next request, and to open live connections within 30 seconds.
- A limited person's zero, or "not affected", always says it covers only their hosts.
- A confirmation page opened before a demotion is refused when it is submitted.
- A host that loses its tag between a page and its submit is outside, and a task's confirmation is drawn again.
- Tasks already queued run on when their author is demoted.
- EXPORT-CSV stores the role and limit with each export and refuses the download if they changed.
- A trigger function, not application code alone, holds the last-administrator rule, so it also holds for plain SQL.

## Tests

- **Routes:** each has one known permission. An action added without one fails the spec.
- **Matrix:** every role against every route, from the table.
- **Outside host:** as a limited person, every route, with one host inside and one outside. The outside host's name is in no response, Turbo stream or export, and each address naming it is 404.
- **Figures:** each computed total equals the sum of the visible hosts, and none of the left-out figures is drawn.
- **Tags:** escalation by editing, by a task or exception on another's tag, and by a filter.
- **Live updates:** only refreshes are broadcast, never content.
- **Last administrator:** two removals at once, plain SQL, the command line, and one who never signed in.
- **Cost:** statement counts unchanged for an unlimited person; `bin/benchmark` with limits of 1, 10 and 50 percent at 100,000 hosts.

## Open questions

- Questions 1 and 2 of ADR 0048.
