# Exports

Operators can take what a page shows out as a file (FR-6.7, [ADR 0047](../decisions/0047-exports-in-the-database.md)). Press **Export** on the page and choose **CSV** (for a spreadsheet) or **JSON Lines** (one JSON object a line, for a script). The file has everything the page's filters keep, not only the page you see. The **Exports** page shows how far it is and has the download.

| Export on | What is in it | Its rows |
|---|---|---|
| **Hosts** | The hosts in the filters, whatever the page | One a host |
| **Findings** | Every open finding of the active hosts | One a finding |
| A host's **Vulnerabilities** tab | The host's findings in the tab's filters | One a finding |
| A **CVE** | The hosts of the list you see, such as the affected ones | One a host |
| **Compliance results**, and **by host** | Every check on the hosts in the filters | One a check and host |
| **Exceptions** | The current or the ended ones | One an exception |
| **Audit log** | The entries in the filters, newest first | One an entry |

## Rules

- **Only you** can see and download your exports. Asking for one and each download are in the audit log.
- **24 hours** after it was made, a file is deleted. The newest 10 of each operator are kept.
- **3 at a time** for each operator. The rest of the server's work goes first, so an export can wait while an import runs. If its worker is killed, it goes on by itself, usually within a few minutes. When the whole server was killed or lost power, that can take up to about 12 minutes: 10 until the lost job is noticed, and 2 for the next check.
- **512 MB** compressed is the most a file can have. A larger one fails and says so, soon after it starts when it is findings or CIS results. No file is cut short. Export it in parts, such as one tag at a time. The fleet's findings have no filter: read them with the [operator API](../api/operator/README.md), or host by host. By our figures 512 MB holds the CIS results of about 170,000 hosts.
- **2 GB** is the most all files together may take in the database, whoever asked for them ([`FLEET_EXPORT_STORAGE_MB`](configuration.md)). When it is full, asking is refused until a file's 24 hours are over. Count on that much disk, and as much again passing through the write-ahead log on a busy day.
- **Backups leave the files out.** After a restore, export again.

## Reading a file

- **The file's name says when its reading began**, in UTC: `open-findings-2026-12-28-0410Z.csv`. `filtered` means that filters narrowed it, and `incomplete` that something is, or may be, missing from it. The Exports page says what:
  - **Findings** are incomplete when a host is not evaluated, is silent, or has an old package report or none, since it can have findings nobody knows of, and when a filter cannot tell some findings.
  - **Hosts and a CVE's hosts** are incomplete when a host is left out because a filter, or the CVE's answer, cannot tell. A filter of findings cannot tell for a host that is not evaluated, nor for one that is silent or has an old package report, which may match by now. For one that is not triaged yet only a severity can be told. "Nothing to install" and "Reboot waiting" cannot tell for a host that does not know whether it needs a reboot. **CIS results** also when a host has no result yet, unless you asked for the hosts that are not evaluated.
  - A silent host whose rows are in one of those three does not make it incomplete. Its rows are marked, and it is named on the Exports page.
- **A file is not one moment.** A large one takes minutes. What one row says belongs together, but the first and the last row can be minutes apart.
- **The evaluation's time is not the data's age.** `host_evaluated_at` says when the host's packages were last compared with the advisories, which also happens for a host that has gone quiet. How old the packages are is in `packages_reported_at`, and `last_seen_at` says when the host was last heard from. `silent` is `true` after a day without either. `package_report_old` is `true` when the package report is older than 3 days, or than `vulnerabilities.badge_report_max_age_days` when that was changed, though the host may still be heard from, and empty when it has sent none yet. Either way the row is as last known. A CVE's page uses the same limit. CIS results have no `package_report_old`, since they rest on the configuration report: see `config_reported_at`.
- **An empty cell is not known or does not apply, never 0.** `host_evaluated` is `false` where findings are kept from an earlier evaluation.
- **The last rows of a findings file have no finding.** There is one for each host that is not evaluated, is silent, or has an old package report or none yet, with `state` `not_known` and the reason in `note`: what is open there now is not known. A host's own file has one too when its filters left out findings that they cannot tell, such as those not triaged yet. The Exports page and the audit log count these rows apart from the findings. Leave out rows with no `finding_id` when you count findings yourself.
- **CIS results:** a check with no result yet is `not_evaluated`. A check that cannot apply to a host's distribution has no row. `excepted` is `true` for a failure an exception covers: it still fails.
- **An apostrophe before `=`, `+`, `-` or `@` in a CSV** was added so that a spreadsheet does not run the text as a formula. JSON Lines has the text as it is.
- Lists, such as `cves`, are separated by `; ` in CSV and are arrays in JSON Lines. Times are ISO 8601 in UTC.

**In Excel.** The file is UTF-8 without a byte order mark, so names such as "Zürich" can look wrong when you open it with a double click. Use **Data > From Text/CSV** and choose UTF-8. A sheet holds 1,048,576 rows with the header. Excel leaves out the rest, so narrow a larger file.

New columns can be added at any time, so read columns by name.

## When one fails

| It says | What to do |
|---|---|
| Too large | Export it in parts, such as one tag at a time |
| No room was left | Wait until older files are deleted, or raise `FLEET_EXPORT_STORAGE_MB` |
| A filter cannot be applied | What it looks at is not known now: no current scan of the host's listeners, a source that was never imported, or a distribution's triage that is out of date. Export without it. An empty file would have read as "none" |
| It stopped before it was done | Its worker was killed 4 times without progress. Look at the job workers' memory ([scaling.md](scaling.md)), then export again |
| It could not be made | The job failed 5 times. **Failed jobs** has the error |
