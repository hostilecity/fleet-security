# SLA-POLICY: remediation deadlines by severity and exposure, with overdue tracking

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Decided in [ADR 0051](../../decisions/0051-deadlines.md). Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The deadline screens in `docs/mockups/enterprise/` are approved by the owner before any view is merged. So are the days, and where overdue work stands under "Do next".

## Slices

1. **Built (#551):** the policy, the deadlines, their history, the audit, the commands and the operator API. No page shows any of it.
2. **Waits for the owner:** the pages the mockups draw: Settings, the overview, the host list's filter, a host's Vulnerabilities tab, a CVE's page. Changing the policy there needs its own decision on the second factor.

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

## Left out

- Every page, and exports with deadlines.
- An alert when a finding becomes overdue: this spec never asked for one. `finding_deadlines.overdue_since` is set once, so it is easy to add.
- The daily history through the operator API. REPORT-EXEC reads the table.
- Setting the policy through the operator API.

## Tests

- `spec/services/deadlines/`: every rule above through real reports and imports, the policy, the counts, the history. `spec/requests/api/operator/deadlines_spec.rb`, `spec/tasks/deadlines_rake_spec.rb`.

## Open questions

For the owner, each with a recommendation, also in the mockups' index:

1. The days. Proposed: known exploited 7, critical 15, high 30, medium 90, low none.
2. Whether overdue work comes second under "Do next", after known exploited flaws. Recommended: yes, and it changes no other order.
3. Whether a finding that CISA lists later counts from the fix (as built, recommended) or from the listing.
