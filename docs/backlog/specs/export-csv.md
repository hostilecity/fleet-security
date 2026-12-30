# EXPORT-CSV: CSV and JSON exports of hosts, findings, compliance and audit

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The mockups were approved by the owner on 2026-12-27 (#594). What they do not draw is listed under "For the owner".

## Scope

- `exports` (kind, filters, state, rows, operator, expires at), written by a job in batches by keyset, downloaded by the operator who asked, deleted after 24 hours.
- Kinds: hosts; the fleet's open findings, a host's findings, a CVE's hosts; CIS results; exceptions; the audit log.
- CSV and JSON Lines, with the filters of the page they are asked from.

## Rules and edge cases

- At most 3 unfinished an operator, the newest 10 that ended are kept, 512 MB compressed a file, and 2 GB for the server. What is over a limit is refused or fails with its reason, early where the first rows tell the size: a file is whole or there is none.
- The file name says when its reading began, `filtered` when filters narrowed it, and `incomplete` by the rule below. The CSV header stays the first line.
- **`incomplete` means that something that belongs in the file is, or may be, missing** (`Exports::Source.incomplete?`). Findings: a host that is not evaluated, silent, or with an old package report or none counts, since findings can be missing, and so do findings that a filter cannot tell. Hosts, CIS results and a CVE's hosts: only a host that is left out because a filter or the CVE's answer cannot tell (by a filter of findings also one that is silent or has an old package report, since it was judged by old packages; one not triaged yet, unless its severities already say no; and, by "Nothing to install" and "Reboot waiting", one whose reboot state is not known), and for CIS results a host with no result, unless those were asked for. A host that is in the file as last known never makes these incomplete: its rows are marked, and it is named beside the file.
- Each row about a host carries its evaluation time, when it was last heard from, when its packages were reported, whether it is silent for over a day, and whether its package report is older than the CVE page's limit (`FleetCve::REPORT_OLD_SQL`; empty when it has sent none, which is said in those words; not in CIS results, which rest on the configuration report). Exceptions and audit entries say nothing of a host's state, so they do not.
- What a row says is from one moment: each batch is one snapshot.
- A filter the page would ignore is dropped, so the exports page never claims it. Filters are shown in the pages' words.
- **A filter that cannot be applied gives no file**, never an empty one: no current scan of the host's listeners, KEV or EPSS data never imported, or a distribution's triage missing or out of date. The button is hidden, asking is refused, and an export for which it becomes so fails.
- Not known is never 0 or none: empty cells for what was not evaluated, `not_evaluated` for a check without a result, a row at the end of a findings file for each host that is not evaluated, is silent, or has an old package report or none, and names beside the file. The Exports page and the audit entry count these rows apart from the findings. Findings that a filter cannot tell (not triaged, no vector, no score) are counted there and in the host's row.
- An export whose job was lost goes on by itself, within about 2 minutes of the job being marked failed (up to about 12 minutes after the whole server was killed), and fails after 3 tries without progress. One whose job waits is left alone. One whose job failed every retry fails.

## As built (#556)

Storage, slices and limits, and why: [ADR 0047](../../decisions/0047-exports-in-the-database.md). For operators: [exports.md](../../operations/exports.md).

| Part | Where |
|---|---|
| Asking, limits, writing, pruning | `Exports` (`request!`, `write`, `prune!`), `Exports::Writer`, `ExportJob`; `ExportPruneJob` every 2 minutes, which also takes up lost ones (`resume_lost!`); `config/initializers/exports.rb` |
| The file | `Export`, `ExportChunk`, `Exports::Gzip`, `Exports::Download` |
| A host's evidence and its age | `Exports::Evidence` |
| CSV and JSON Lines, formula safety | `Exports::Format` |
| Rows | `Exports::Source` (with `unknown?` and `gaps`) and one class a kind, over the pages' own queries: `FleetList`, `FleetFindings`, `HostFindingFilter`, `FleetCveHosts`, `FleetCompliance`, `CisExceptionList`, `AuditLog` |
| Pages | `ExportsController`; `app/views/exports/_button.html.erb` on each page; `/exports` |
| Audit | `export.requested` with what is in it and its filters, `export.downloaded` |

- **The host tab's filters moved** from its controller to `HostFindingFilter`, so the tab and its export cannot drift apart.
- **The button** is one partial: `render "exports/button", kind:, filters:, label:`. Inside another form, as on the host tab's toolbar, it takes `outside: true` and `exports/forms` is rendered after that form. A page gives its own filter parameters, and what the kind does not take is dropped.
- **Backups** leave `export_chunks` out.

## For the owner

To approve before this merges. Not drawn in the mockups: the menu under Export (CSV, JSON Lines, Your exports), the Exports page (under Settings), and the button on Exceptions, the Audit log, Compliance by host, Findings, the host list and a host's Vulnerabilities tab.

The host list's button came with #542's list. Its filters go by that list's names, and the file says them in the words of its chips (`fleet_chip_words`). "Known exploited, or exposed with no fix" is refused, as "Known exploited" is, while CISA's list was never imported.

## Tests

- `spec/services/exports/format_spec.rb` (formulas, whatever separator splits the file), `sources_spec.rb` (each kind against its page's filters), `spec/services/exports_spec.rb` (slices, lost jobs, limits, expiry, audit), `spec/services/exports/writer_snapshot_spec.rb` (one snapshot a batch), `spec/requests/exports_spec.rb` (buttons, download, other operators).
- `bin/benchmark exports`: 1,080,450 findings with at most 131 MB beyond the loaded app ([benchmark.md](../../operations/benchmark.md)).

## Open questions

None.
