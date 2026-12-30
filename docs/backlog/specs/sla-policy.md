# SLA-POLICY: remediation deadlines by severity and exposure, with overdue tracking

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Decided in [ADR 0051](../../decisions/0051-deadlines.md). Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The owner approved the ten deadline screens in `docs/mockups/enterprise/`, the recommended days, the place of overdue work, the rule for a late listing and a form that opens with the recommended days on 2026-12-29 (PR #665, [ADR 0051](../../decisions/0051-deadlines.md)).

## Slices

1. **Built (#551):** the policy, the deadlines, their history, the audit, the commands and the operator API.
2. **Built:** the pages the mockups draw: Settings, the overview, the host list's filter, a host's Vulnerabilities tab, a CVE's page.

## Rules

| What happens | What the deadline does |
|---|---|
| A fix appears | It starts, whole. A decision on the finding ends in the same moment |
| The fix moves to another version, or from "install the kernel" to "reboot" | Nothing |
| The fix is taken back, or the finding becomes Ignorable | It ends, without an outcome. A fix that comes again starts a new one |
| The severity, CISA's list or the host's tags change | The day moves, counted from the same start. If there are no days for it any more, it ends |
| A decision is made, or ends | Nothing: none can be made on a finding with a fix |
| A new policy | Open ones move. Ended ones, and since when an open one was overdue, stay |
| The finding is fixed or its package removed | Met by its day, missed after it, by the days that held then. `unknown` when that cannot be said, also when they changed in the minute before |
| The finding returns | A new one. The old one stays as it ended |
| The host is retired, the advisory withdrawn, or deadlines are turned off | It ends, without an outcome |
| Data is old or missing | A day to come is not known, nor is that there is no fix. Overdue stays overdue |

## As built (slice 1)

| What | Where |
|---|---|
| The policy: set, turned off, audited, queues the fleet | `Deadlines`, `DeadlinePolicy` (append-only) |
| Since when a finding has a fix | `vulnerability_findings.fix_since`, by the trigger `finding_fix_since` |
| Which hosts to work out | `deadline_queue`, by `finding_deadlines_queue()` on findings, advisories and hosts |
| Working them out | `Deadlines::Sync`, `DeadlineJob` (at most 40 s a minute), `DeadlineSweepJob` |
| Each deadline, ended ones for the retention window | `finding_deadlines` |
| Counts of a host, and of the fleet | `host_deadlines`, `Deadlines::Totals` |
| What can be said of a finding | `Deadlines::State` |
| History, one row a day, 400 days | `deadline_daily_totals`, `Deadlines::DailyTotals` |
| Commands | `bin/rails deadlines:set`, `deadlines:off`, `deadlines:show` |
| Operator API | `deadline` on a finding, `GET /findings?overdue=true`, `GET /deadlines` |

- **The outline had the due date and the overdue counts on the findings and the summaries.** They have tables of their own: ADR 0051, point 9. The recount runs every minute, not every hour.
- **Why findings are not known** is counted by reason (`Deadlines::Totals`), in the order of `Deadlines::State::UNKNOWN`, and a spec holds the two together.
- **A day in the history is missing** when the policy changed between midnight and the run at 00:15, or when a change of the day is still not worked out when the next day ends.
- **Tags can only shorten,** so a tag never gives more time.
- For operators: [deadlines.md](../../operations/deadlines.md).

## As built (slice 2)

| What | Where |
|---|---|
| Settings: Deadlines | `DeadlinePoliciesController`, `DeadlineForm`, `FleetDeadlines` |
| "Do next", one order for the overview and a host | `NextActionOrder`, `FleetNextActions`, `HostNextActions` |
| The overview's counts, and why some are not known | `FleetDeadlines`, `DeadlinesHelper` |
| The host list's filter and its "overdue" tag | `FleetList`, `Deadlines::Totals::UNKNOWN_HOSTS`, `NO_DATA_HOSTS`, `HostDeadlines.overdue` |
| A host's column and filter | `HostFindingDeadlines` |
| A CVE's column | `CveDeadlines` |

- **Second factor:** every change of the policy asks for it (`change_deadlines`), as the task limits do. Longer days, or none, make overdue work disappear, which is what pausing an alert rule does too.
- **The form opens with the recommended days** (`DeadlineForm::RECOMMENDED`) while there are none. The page says that deadlines are off and that nothing is due until they are turned on.
- **A row says the most pressing thing about its findings:** overdue, then not known, then the first day due. Not known goes before a day to come, since that finding may be late already.
- **Counts wait for the whole fleet.** While hosts that were there when the policy was set are not worked out, there is no count and no action, only how far it is. A host that came later is named as a new host beside the counts, and `DeadlineSweepJob` queues it within a minute (`Deadlines.queue_missing!`), also when it has nothing to fix.
- **A filter never says "none" of what is not worked out.** The host list and a host's tab then say how far it is. An export of overdue findings of a host that is not worked out is refused, and one of overdue hosts names those whose deadlines are not known, so its name says that it is not complete.
- **A list by deadline while there are none** says that they are off and lists no host.
- **Two operators:** the form holds the policy it was drawn with. When there is another by then, nothing is saved and the form shows the new one (`Deadlines::Changed`).
- **"Not known" as a filter** has the findings with a fix only, as every count has.
- **The pages ask `Deadlines::State`.** The one filter that needs SQL (not known, on a host) is compared with it over random states in `spec/models/host_finding_deadlines_spec.rb`.
- **Open pages are refreshed** when a batch changed a host's deadlines, not by the daily look.

## Left out

- A deadline as a column of an export. The exports of the host list and of a host's findings follow the new filters.
- A deadline on a host's page for one package. It is not drawn.
- An alert when a finding becomes overdue: this spec never asked for one. `finding_deadlines.overdue_since` is set once, so it is easy to add.
- The daily history through the operator API. REPORT-EXEC reads the table.
- Setting the policy through the operator API.

## Tests

- `spec/services/deadlines/`: every rule above through real reports and imports, the policy, the counts, the history. `spec/requests/api/operator/deadlines_spec.rb`, `spec/tasks/deadlines_rake_spec.rb`. The pages: `spec/requests/deadline_pages_spec.rb`, `spec/models/host_finding_deadlines_spec.rb`.

## Open questions

None.
