# ADR 0041: Findings, packages, CIS results and CVEs through the operator API, and how a client follows changes

- Status: Proposed (built with #553; the owner confirms it by merging)
- Decision issue: [#553](https://github.com/hostilecity/fleet-security/issues/553) (API-FINDINGS)
- Requirements: `FR-6.4`, `FR-6.7`, `FR-S.6`
- Extends: [ADR 0033](0033-operator-api.md) with two read scopes, and `hosts:read` with a list of the fleet. Everything else there stands.

## Context

The operator API gives counts for a host whose id is known. A SIEM, a ticket system or a report needs the findings themselves, for every host, and then only what changed.

Following changes by a time does not work. `updated_at` is set while a transaction runs, so a reader that asks for "everything after 10:00:05" at 10:00:06 never sees a finding stamped 10:00:04 whose transaction commits at 10:00:07. Matching commits batches of up to 100 hosts, so this would happen daily. Retention also deletes resolved findings, and nothing records it.

## Decision

1. **Scopes.** `findings:read` reads findings and looks up a CVE. `packages:read` reads installed packages. CIS results need `compliance:read`. None implies another, and no existing credential gains one.
2. **Any host.** Like the other reads, not limited to the credential's own hosts, and not audited. Findings carry the host's hostname, or they could not be used without a second scope.
3. **A list of the fleet.** `GET /hosts?all=true`, under `hosts:read`. A holder of that scope could already walk the ids. A request with neither `hostname` nor `all=true` is still refused, so a script with an empty hostname never gets the fleet.
4. **The position in the changes is a transaction id.** `vulnerability_findings.changed_tx` is the 64-bit id of the transaction that last changed what the API shows of a finding, written by a trigger. A read returns the changes from the client's position up to the oldest transaction still running (`pg_snapshot_xmin`), and that is the next position. Whatever commits late has an id at or above it. So nothing is missed, and no two follow-ups give the same change.
5. **Deletions are told.** A trigger leaves the id of each deleted finding in `finding_deletions`, with the same stamp. Those rows are kept 31 days, and a position can be followed for 30. After that the answer is `409 resync_required`, and the client lists again.
6. **A position names the database's history** (a digest of the cluster, its timeline and the database). Transaction ids mean nothing in another one, so after a restore a client gets `409` instead of a wrong answer.
7. **One kind of repeat is allowed.** A finding that changes while a client lists the fleet can be in the listing and again, once, in a later follow-up. So can one that changed just before, if a transaction older than that change was still open when the listing began. Leaving it out of the listing would hide it from a client that only lists.
8. **Only a filter that a change cannot move a finding out of can be followed** (`package`, and the host in the path). With `state=open`, a finding that resolves would just stop appearing.
9. **A page has a bounded cost.** With a filter, a page looks at no more than 20,000 findings, so it can be short or empty and still have a next one. No index is added for each filter.
10. **A CVE has three answers** (`FleetCve`): affected, not affected, not known. "Not affected" needs every package that every active host reported to have been compared with current advisories that name the CVE for its distribution. So a host is "not known" when a run or its own matching waits or failed, its report is old, not matched yet or left a package out, a pair could not be compared, or it has a backport that no data covers.
11. **Old or unreadable advisory data makes the answer "not known", not "not affected" with a warning.** This is the default that follows FR-6.4 (unknown is never shown as safe), and the dashboard withholds its badges on stale data for the same reason. A record that could not be read is ruled out when its id says that it is another CVE's own (`DEBIAN-CVE-…`, `UBUNTU-CVE-…`). The price: any other one, such as a DSA or a file that is not JSON, leaves every CVE of that distribution "not known" where no host is affected, until an import reads it. The owner can choose the warning instead.
12. **Software that is never compared is counted beside the answer** (`not_affected_besides`), not made "not known". Otherwise one host with a snap would leave every CVE without an answer.

Rejected:
- **`updated_at` with an overlap** (ask again for the last few minutes). It repeats a lot, and still misses a transaction longer than the overlap.
- **A sequence.** Numbers are taken before commit, so it has the same gap, and the oldest number still in flight is harder to know.
- **A table of change events.** One more row for each change, and a re-triage changes hundreds of thousands. A client needs the current state, not each step.
- **Logical decoding.** It needs a replication slot and more privilege, and a client that stays away fills the disk.

## Consequences

- **A long transaction that has written something holds changes back** until it ends, in any database of the same PostgreSQL server. Changes are then late, never lost, and the answer says so (`changes_waiting`). An advisory import is one such transaction, of up to 30 minutes for Ubuntu's data. A session left "idle in transaction" can hold them back for hours; [troubleshooting](../operations/troubleshooting.md#the-operator-api-reports-no-changes) says how to find it. `pg_dump` writes nothing and holds nothing back.
- **Four things a finding shows are read now, and their change alone is not a change of the finding:** its installed version (an upgrade that leaves it affected writes no finding, ADR 0028), its advisory's severity and CVE ids, and what CISA's catalog says of those CVEs (`kev`, #557). The contract says so, and tells clients to list everything again on a schedule.
- **A virtual machine rolled back to a snapshot keeps the same history.** A position it has not reached is refused, but one it has passed again cannot be told apart. The restore guide says to have each client start again.
- **Cost, measured** at 3,000,000 findings on 10,000 hosts (PostgreSQL 16, two CPUs shared with other work, so rough). The index is 90 MB beside 340 MB of others, and built in 2 s. An update of a finding took about 0.055 ms instead of 0.03 ms, most of it for the index. Deleting 5,000 findings took about 60 ms instead of 8. Every endpoint's median was under 300 ms with 500 rows on 500 hosts, but for a CVE that affects none of 10,000 hosts: 0.7 s, most of it reading their config reports for item 12 (#614 stores what that needs as a report arrives: 0.3 s). Following one host stays fast with 3,000,000 deletions kept.
- `FleetFindings` and `FleetCve` are the query objects for CVE-SEARCH and EXPORT-CSV.
