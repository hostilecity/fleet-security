# KEV-DETAILS: use KEV due dates and ransomware use in triage and pages

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** Changing the order within a tier amends ADR 0032: the owner approves it before that part is built. A mockup in `docs/mockups/enterprise/` is approved by the owner before any view is merged.

## Scope

Two slices:

1. **Built:** the due date and ransomware use on the host tab, the CVE page and the operator API, and a filter by due date in the API. Read from `kev_entries` at read time.
2. **Waits for the owner:** known ransomware use sorts first within a tier. The sort needs one flag on the finding, set by the triage run as `kev` is, and an entry whose flag changes must then start a run.

## Rules and edge cases

- The tier, the score, the buckets and every order are unchanged by slice 1.
- **CISA's date is CISA's.** It binds US federal agencies. Each place that shows it says so, and nothing is called late or overdue: overdue work is drawn with [SLA-POLICY](sla-policy.md), whose deadlines are the operator's own.
- **Not known is never no.** The catalog's words for ransomware use are "Known" and "Unknown". Everything but "Known" is shown as not known, and is `null` in the API, never `false`. So is a missing or empty due date.
- A due date that is there and cannot be read, of any type, still makes the entry malformed, as before (VT-S02): it is skipped and counted.
- **An advisory that names several listed CVEs** (a USN) shows their earliest due date, called the earliest, and ransomware use as known when it is for one of them. The API gives each CVE apart.
- **Feed text.** Only two dates, a flag and the CVE id reach a page or the API. The catalog's notes, required action and links are still not stored.

## As built (#557, slice 1)

| What | Where |
|---|---|
| What a stored entry says; the names of the CVEs due before a day | `KevEntry` |
| The words | `CvesHelper#kev_facts`, `HostVulnerabilitiesHelper#kev_note` |
| The API's `kev` | `OperatorApi::V1::Evidence#kev_json`; `FindingsController`, `CvesController` |
| `cisa_due_before` | `FleetFindings`, as a condition on the advisories of the rows a page looks at |

- **No migration, and nothing to import again.** Both facts have been stored since VT-SIGNALS, and every import that stores the catalog writes all of them again. The import does the same work as before.
- **Shown in every bucket**, under a finding's reason, on the tab and the package page, also for a host that is not evaluated now.
- **Statements.** The pages take as many as before. A page of findings in the API takes one more, with `cisa_due_before` or without.
- **`cisa_due_before` does not depend on the state of the advisories' index or statistics** (review of #646). Only the advisories of a page's rows are looked at. A first version looked the catalog up among all advisories, which took from 50 ms to a minute.
- **Measured** with 68,000 advisories, 1,800 due entries and 612,000 findings, each page of 20,000 rows holding 20,000 different advisories, on two shared CPUs:

| State of the database | A page's keys | Its 500 findings | All 31 pages when nothing matches |
|---|---|---|---|
| Just imported, no statistics | 225 to 286 ms (203 to 255 ms by severity) | 66 to 75 ms | 5.8 s |
| 8,000 advisories updated since | 92 to 158 ms | 57 to 78 ms | 2.8 s |
| A further 2,700 updated | 89 to 99 ms | 45 to 76 ms | 2.8 s |
| Vacuumed and analysed | 104 to 143 ms | 43 to 86 ms | 2.6 s |

- **`known_ransomware` in `GET /cves/:id` was `false` for not known.** It is `null` now. The endpoint had not been released.

## Left out

- The order within a tier and the published score table: slice 2.
- A filter and a count of findings past CISA's due date on the dashboard: no approved mockup draws them, and the enterprise mockups leave overdue work to SLA-POLICY. Until then `GET /findings?state=active&cisa_due_before=<today>` lists them.

## Tests

- `spec/models/kev_entry_spec.rb`, `spec/services/signals/kev_reader_spec.rb`, `kev_import_spec.rb`; the operator API's `findings_spec.rb` and `cves_spec.rb`; `spec/requests/cves_spec.rb`, `host_vulnerability_triage_spec.rb`, `host_package_findings_spec.rb`.
- Slice 2: triage and re-triage specs when an entry's flag changes.

## Open questions

- Whether ransomware use should add points or only sort first (default: sort only).
- Whether the dashboard should filter and count by CISA's date before SLA-POLICY.
