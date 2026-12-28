# CIS-EXCEPTIONS: per-host and per-tag exceptions for CIS rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The engine and API may merge first. A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

- **Slice 1 (built):** tables, engine, summaries, expiry, audit, the operator API and rake tasks.
- **Slice 2 (built, on the new shell, #539; mockups approved by the owner on 2026-12-27, #594):** the Compliance page, the Exceptions page and form, the marks on the rule's and the host's pages, and the number due in the menu.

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

## As built (slice 2, #550)

From the mockups `compliance.html`, `exceptions.html` and `exception-new.html` in `docs/mockups/enterprise/`.

| Page | What it shows | Where |
|---|---|---|
| `/compliance` | The pass rate, with exceptions beside it; failures by severity; the 8 worst failing checks; the 6 hosts with the lowest pass rates | `ComplianceController#index`, `FleetCompliance.cis_totals`, `FailingChecks` |
| `/compliance/hosts` | The list of hosts with its filters, as it was, with excepted and not readable beside the failures | `ComplianceController#hosts`, `FleetCompliance` |
| `/compliance/exceptions` | Current (those that need a decision first) and Ended, 50 a page by keyset, or one rule's with `?rule=` | `CisExceptionList` |
| `/compliance/exceptions/new` | The form. `rule`, `tag` and `host_id` fill it in from where it was opened | `CisExceptionForm` |
| `/compliance/exceptions/effect` | What the choices would cover, as the form changes. It writes nothing and is never sent the reason | `effect_controller.js` |
| `/compliance/exceptions/:id` | Change, renew or end one | `CisExceptions.save!` |

- **Old links.** `/compliance` with the list's filters redirects to `/compliance/hosts` with the same ones.
- **One form for "Change", "Extend" and "Review".** `CisExceptions.save!` changes the exception while the last day is within its limit and it is not suspended. Otherwise it makes a new one in its place, which needs the second factor like any other past 10 in 15 minutes.
- **A host is typed**, by its name or hostname. When several hosts have the name, the form says so and saves nothing, unless it was opened from the host's page.
- **"of N"** beside a failing check is the hosts it can fail on: those where it passed, failed or was not readable. By check counts hosts in the fleet, as the rules list does. The totals count active hosts.
- **Silent hosts** are active hosts not seen for 24 hours. They stay in the counts as last known, and the page says how many.
- **While exceptions are counted again**, the Compliance page says so and a list's number reads "Counting", never 0.
- **Cost.** The Compliance page runs 15 statements and the hosts list 11, whatever the size of the fleet. The menu's number is one more on every page, an index count of the exceptions that have not ended.
- **Left to others:** "N excepted" on the host's overview and the fleet list (UX-HOST, UX-FLEET), and exporting (EXPORT-CSV).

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
- `spec/requests/cis_exceptions_spec.rb` (the pages, the form, the marks), `spec/requests/compliance_spec.rb` (both rates, the lists, the statement counts), `spec/requests/hostile_input_spec.rb`.

## Open questions

None. The longest time was decided: 365 days. The dashboard's description of the `compliance:read` scope waits for the owner's wording (#598).
