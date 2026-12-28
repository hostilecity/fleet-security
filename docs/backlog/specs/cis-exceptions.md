# CIS-EXCEPTIONS: per-host and per-tag exceptions for CIS rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The engine and API may merge first. A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- **Slice 1 (built):** tables, engine, summaries, expiry, audit, the operator API and rake tasks.
- **Slice 2 (next, on the new shell, #539; mockups approved by the owner on 2026-12-27, #594):** the Exceptions page and form, the marks on Compliance, Checks and the host, and "due" in the menu.

## Rules and edge cases

- An exception never changes a stored result, and an excepted failure still counts as failing.
- It names a rule, one host or one tag, a reason (10 to 1,000 characters) and a last day (UTC, inclusive).
- A tag exception follows the tag: hosts gain and lose it as their tags change.
- It covers only failures: never a check that is not readable, not applicable or not evaluated.
- It is suspended when the rule's severity rises, in the edit's transaction, and shown as due. It does not come back when the severity falls. An operator replaces or ends it.
- It is due when suspended, or within 7 days of its last day.
- It ends once: by an operator, replaced, past its last day, or with its retired host.
- It lasts at most 365 days (owner decision 2026-12-27), counted from the day it was made. A change stays within that. Longer takes a replacement.
- More than 10 in 15 minutes by one operator need the second factor, as decisions do. Replacements count. The command line does not ask.

## As built (slice 1, #550)

The decisions and their reasons are in [ADR 0044](../../decisions/0044-cis-exceptions.md).

| Part | Where |
|---|---|
| Making, changing, replacing, ending; the second factor's count | `CisExceptions` |
| Expiry, suspension, a retired host | `CisExceptions::Lifecycle`, `CisRule#revise!`, `CisExceptionExpiryJob` (hourly, minute 1) |
| What one covers | `cis_excepted_failures(host_ids)` in SQL, used by all below |
| Counts per host, by severity | `host_compliance_summaries.cis_excepted_*` |
| Hosts per exception and per rule | `cis_exception_hosts`, `CisExceptionHost.counts_by_exception` and `.counts_by_rule` |
| Recount after a change of an exception | `cis_exception_recounts`, `CisExceptions::Recount`, `CisExceptionRecountJob` |
| The day's excepted failures | `compliance_daily_totals.excepted_*`, not written while a recount is queued |
| Operator API, `compliance:read` | `excepted`, `excepted_rules` and `score_with_exceptions` in `GET /hosts/:id/compliance`; `excepted` and `excepted_by_severity` in the daily totals; `GET /cis-exceptions` |
| Command line | `bin/rails cis_exceptions:record`, `list`, `change`, `replace`, `end` |
| Audit | `rule.exception_recorded`, `_changed`, `_ended`, `_expired`, `_suspended`, on the rule |

**For slice 2.** The mockups' numbers come from: the pass rate with exceptions, `(passed + excepted) / counted`, as sums of the summaries' columns (`FleetCompliance` does not read them yet, so no page pays for them); "N excepted" by check, `counts_by_rule`; a list's hosts, `counts_by_exception` (`nil` is "being counted"); the hosts a new one would cover, `CisExceptions.failing_hosts`; "due", `CisException.due`. "Extend" is `change!` within the limit, and `replace!` past it; "Review" is `replace!` or `end!`.

## Measured

At 100,000 hosts with 7,100,000 results, on PostgreSQL 16 with two CPUs shared with other work, so rough. The exception is on a tag that every host has and covers a failure on each.

| What | Time |
|---|---|
| Making it, or ending it | 6 to 32 ms |
| Counting its 100,001 hosts afterwards | 6 to 20 s |
| The same for nine made at once | 44 to 64 s |
| Counting again after one of ten ends | 13 to 53 s |
| Hosts of ten exceptions (1,000,010 rows, 134 MB) | 80 to 510 ms |
| Excepted failures of the fleet, from the summaries | 95 to 260 ms |
| A commit that changes a result on 1,000 hosts, no exception anywhere | 0.33 to 0.38 s; 0.30 to 0.36 s before |
| The same, nine exceptions on each host | 0.58 s |

The first version took 7 s for each 1,000 hosts, because the planner chose a nested loop. The function now plans at each call and joins nothing whose size it cannot know.

## Tests

- `spec/services/cis_exceptions_spec.rb`: tags, expiry, suspension, the guard, and the counts against a count made again in Ruby over a random fleet and history.
- `spec/services/cis_exceptions_concurrency_spec.rb`: a tag that changes while an exception is made, a severity raised meanwhile, two requests at once, two replacements by one operator.
- `spec/requests/api/operator/cis_exceptions_spec.rb`, `spec/tasks/cis_exceptions_rake_spec.rb`.
- Slice 2: the statement count of the Compliance page.

## Open questions

None. The longest time was decided: 365 days. The dashboard's description of the `compliance:read` scope waits for the owner's wording (#598).
