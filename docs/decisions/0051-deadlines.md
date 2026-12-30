# ADR 0051: Remediation deadlines: one rule for when a finding is due, worked out in the background, and never on time when it is not known

- Status: Accepted for what the owner decided on 2026-12-29 (PR #665): the ten mockup screens, the recommended days, overdue work second, a late CISA listing counted from its fix, and a form that opens with the recommended days. The other points were not put to him one by one
- Decision issue: #551 (SLA-POLICY)
- Requirements: `FR-6.8`, `FR-6.4`
- Changes nothing in [ADR 0032](0032-vulnerability-triage-buckets.md): no bucket, points, tier or order depends on a deadline

## Context

An operator wants to say "a critical finding is fixed within so many days" and see what is late. Severity, CISA's list, tags and the policy itself all change while a finding is open, data can be old or missing, and the fleet can have 3 million findings on 10,000 hosts.

## Decision

1. **A finding has a deadline while it is in Fix available.** Without a fix, or with one the host does not need (a kernel that is not running), there is none.
2. **It counts from when the finding entered Fix available,** stored as `vulnerability_findings.fix_since` by a trigger from the upgrade on, with or without a policy. A fix that moves to another version keeps it. A fix that is taken back ends the deadline, and one that comes again starts a new one.
3. **Due = that time + the days its severity, CISA's list and the host's tags give now.** The shorter of two applies; an unknown severity counts as medium, as in rule N4. A changed severity, listing, tag or policy moves the day of an open deadline, always from the same start. *Rejected:* giving a shorter period from the moment of the change. The day would then depend on the order of the changes, could not be worked out again from what is stored, and taking a tag off and on would give more time.
4. **Nothing pauses it.** A decision cannot: none can be made on a finding with a fix, and one made before ends when the fix appears, which is when the time starts.
5. **What ended stays as it was.** Policies are rows that are only added. A deadline that ended keeps its day, its policy and its outcome. An open one that was overdue keeps since when and by which policy, also when a later change moves its day. A finding is judged by the days that held when it was fixed, however late the server works it out. Where they are not known any more (its severity, CISA's list, a tag or two policies changed in the minute before), it is met only within the shortest days there are, and `unknown` after them. A finding that returns gets a new deadline.
6. **Met is a claim, so it needs proof:** the finding was fixed or removed by its day, since when it counts is known, and where a listing would have given less time, CISA's list was current and did not name it. Otherwise the outcome is `unknown`. A withdrawn advisory, a retired host or a policy without days for it gives `none`.
7. **Not known is never on time.** Whether a day to come can be relied on is asked when it is read (`Deadlines::State`): it is `unknown` while the host is not evaluated, its report or the advisories are old, CISA's list is old or missing where that matters, the host has not been worked out since something changed, CISA's list names it and no triage run has flagged it yet, or the start is not known. "No days" and "no fix" are not said either where old data leaves them open. Each count of what is not known comes with its reasons. A triage run in progress says nothing of the other findings, and a routine look at the fleet changes no count. A day that has passed is overdue on any data.
8. **A fix that was there before the upgrade has no known start.** It is not guessed. The deadline counts from the latest time it can be, is `unknown` until that day passes, and overdue after it. Turning deadlines off and on again keeps that time. On an existing installation this is most findings at first, so the count is named wherever "not known" is shown.
9. **A table of its own, worked out by a job.** Triggers append the hosts a change can move to `deadline_queue`, and `DeadlineJob` brings 100 hosts at a time in line in a fixed number of statements. *Rejected:* a due date on the finding, since every new policy would rewrite up to a third of the largest table with its indexes and the triggers of the summaries, and tell every API client that each finding changed. *Rejected:* working it out when read, since the fleet's count would read every finding.
10. **There is no default.** Without a policy there are no deadlines, and the triggers read one row. The form opens with the recommended days filled in, and says that deadlines are off until they are saved.
11. **CISA's dates take no part.** They bind US agencies and stay in `kev`.

## Decided by the owner (2026-12-29)

- **The recommended days:** known exploited 7, critical 15, high 30, medium 90, low none. The form opens with them filled in, and nothing is on until it is saved. The screen `deadlines-off.html` was changed to show that.
- **Order:** overdue work comes second under "Do next", after known exploited flaws. No other order changes (ADR 0032).
- **A flaw that CISA lists later** counts from its fix, as point 3 says.

## Consequences

- Up to a minute or two after a change a host's deadlines are `unknown`, and after a new policy until the whole fleet is worked out. A fix in that minute can stay `unknown`.
- A finding that CISA lists late can be overdue at once. The fix was there.
- A gap in a host's reports can make a fix look late: the server counts when it saw it.
- Loosening the policy lowers the number overdue. It is audited, the daily totals name their policy and are never rewritten, and each deadline keeps that it was overdue.
- A trigger cannot see everything (a change that commits in the same moment as the first policy), so the fleet is worked out again once a day.
- **Measured** with 10,000 hosts, 3,000,000 findings and 787,500 deadlines (PostgreSQL 16, two CPUs shared with other work, so rough). The first policy: 17 s for the fleet. A policy that moves every day: 29 s, one that takes days away 45 s. Turning it off: 12 s. The daily look with nothing to do: 17 s. A batch of 100 hosts takes 0.1 to 0.5 s and at most 0.7 s, and locks nothing that a report or a page waits for. Its statements are not compiled (`jit`): that took longer than running them. The fleet's counts: about 30 ms, 0.6 s while a triage run is in progress, and some seconds in the worst case that every host has a day that just passed. A page of 500 overdue findings: about 60 ms for its keys and 50 ms for its deadlines. A re-triage of 3,000 findings: 190 to 290 ms without a policy, 290 to 340 ms with one. The table: 340 MB after all of this.
