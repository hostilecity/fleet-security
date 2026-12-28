# ADR 0044: Exceptions to CIS-aligned rules, counted beside the failures they cover

- Status: Proposed (built with #550; the owner confirms it by merging). The 365 days are decided
- Decision issue: [#550](https://github.com/hostilecity/fleet-security/issues/550) (CIS-EXCEPTIONS)
- Requirements: `FR-6.6`, `FR-2.2`, `FR-S.3`
- Extends: [ADR 0026](0026-dashboard-summaries-and-keyset-pages.md) with one more recount. Follows the finding decisions of [ADR 0032](0032-vulnerability-triage-buckets.md) in how an exception is made, ended and kept

## Context

Some rules do not fit some hosts: a web server runs nginx. Until now the only answer was to switch the rule off for the whole fleet, which hides it where it does matter. An exception has to say where, why and until when, and must never make a host look better than its results.

## Decision

1. **A failure stays a failure.** No result, count, severity or pass rate changes. An excepted failure is counted a second time, as excepted. The pass rate with exceptions is `(passed + excepted) / (passed + failed + not readable)`, and is only ever given beside the one without.
2. **Only a stored failure can be excepted.** A check that could not be read or has not run is not known, so an exception never covers it, and covers it from the moment it is known to fail.
3. **One exception is for one rule, and for one host or one tag.** A tag exception follows the tag: a host gains and loses it at the commit that changes its tags, hosts added later included. One current exception for each rule and place. A failure that two cover counts once.
4. **It ends by itself.** It applies through its last day (UTC), at most 365 days from the day it was made (decided by the owner on 2026-12-27). `FLEET_CIS_EXCEPTION_MAX_DAYS` can lower that, and nothing can raise it. A change cannot pass that limit. Going on for longer takes a new exception in its place, on that day's severity. It also ends when its host is retired. Ended is final, and nothing is deleted.
5. **A higher severity suspends it.** Each exception keeps the rule's severity from when it was made. An edit or import that raises the severity suspends the rule's exceptions in the same transaction. A suspended one covers nothing, stays on the list as due, and does not come back when the severity falls: an operator replaces it or ends it. As a second guard, no exception ever covers a failure counted at a higher severity than its own.
6. **One database function says what is covered** (`cis_excepted_failures`). The summaries, the counts per exception and per rule, and the operator API read it, so they cannot disagree.
7. **The counts are derived and kept by the database.** `host_compliance_summaries` gains four columns, the excepted failures by severity. `cis_exception_hosts` has a row for each host and exception that covers a failure on it, so an exception's or a rule's number of hosts is an index count and not a scan of the results. Both are recounted for a host at the commit that changes its results, tags or state.
8. **A change to an exception is recounted after it commits.** A tag can be on every host. So the transaction only queues the exception, and `CisExceptionRecountJob` recounts its hosts 1,000 at a time. Until then the number of hosts reads "being counted" (`null` in the API), never 0.
9. **No recount is missed.** A commit that recounts a host holds an advisory lock shared until it ends. The job takes the same lock alone, for a moment, before it looks up an exception's hosts. So it sees every host whose commit could not see the exception, and every later commit sees it.
10. **More than 10 in 15 minutes by one operator need the second factor**, counted under the operator's lock. That is the count of finding decisions with two differences: an exception on a tag counts as one, however many hosts have it, and no kind of exception always asks for a code.
11. **The daily compliance totals keep the excepted failures** by severity, from the first day exceptions exist, since which hosts failed on a past day cannot be counted again. A day is not written while an exception's hosts are being recounted: the next hourly run writes it.
12. **The operator API lists exceptions under `compliance:read`** with the tag and the reason, which are what an exception is, and a host by its id. A host's name stays with `hosts:read`. The read of a host's results marks each excepted failure.
13. **No alert while it covers a failure, and one when it stops.** An excepted failure is known, so it raises no `cis.failed` ([ADR 0042](0042-alerts.md)). When the exception ends or is suspended and the check still fails, the alert is raised then, also if the failure was told before the exception was made: the reason for silence is over. The recount's job does it, a batch of hosts at a time, holding the hosts as an evaluation does. A tag that a host loses ends no exception, so it raises none.

Rejected:
- **A mark on `cis_results`.** It would write to the evidence, and rewrite a wide row for each host.
- **Working it out when a page is read.** One exception on a tag of 100,000 hosts reads 100,000 results, for each exception on the page.
- **Leaving excepted checks out of the pass rate.** The divisor would then change with each exception, and a host with every failure excepted would have fewer checks than its neighbour. The two rates could not be compared.
- **A suspension that ends when the severity falls again.** Nobody would have looked at it.
- **Counting in the exception's own transaction.** It would hold the summary rows of the whole fleet while evaluations wait.

## Consequences

- **Cost, measured** at 100,000 hosts with 7,100,000 results (PostgreSQL 16, two CPUs shared with other work, so rough). Making an exception on a tag that every host has took about 10 ms, and its hosts were counted 6 to 20 s later. Nine more at once took 44 to 64 s. No transaction held more than 1,000 hosts, for 20 to 60 ms in most, and about 0.6 s with 37 exceptions on each host.
- **A commit that recounts 1,000 hosts** took 0.33 to 0.38 s instead of 0.30 to 0.36 s with no exception anywhere, which is within the noise. With nine exceptions on each host it took about 0.25 s more.
- **Between midnight UTC and the job a minute later**, the summaries still count the exceptions that ended with the day. The host's own read in the API does not. `compliance_summaries:check` may name those hosts if it runs in that minute.
- An exception on a host survives its re-enrollment: it is about the host's purpose, not its machine.
- The rules list counts hosts in the fleet, and the Compliance page counts active ones, its failing checks included. The number of hosts of an exception is of hosts in the fleet.
- **The dashboard never shows the rate with exceptions alone.** The Compliance page and the host's page lead with the pass rate and give the other beside it. A check keeps its Fail and gains a mark, and the failure counts include the excepted ones. The owner approved the mockups (#594) on 2026-12-27.
- The number of exceptions due is in the menu, so every page counts them: one statement over the exceptions that have not ended.
