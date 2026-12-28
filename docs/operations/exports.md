# Exports

Operators can take what a page shows out as a file (FR-6.7, [ADR 0047](../decisions/0047-exports-in-the-database.md)). Press **Export** on the page and choose **CSV** (for a spreadsheet) or **JSON Lines** (one JSON object a line, for a script). The file has everything the page's filters keep, not only the page you see. The **Exports** page shows how far it is and has the download.

| Export on | What is in it | Its rows |
|---|---|---|
| **Findings** | Every open finding of the active hosts | One a finding |
| A host's **Vulnerabilities** tab | The host's findings in the tab's filters | One a finding |
| A **CVE** | The hosts of the list you see, such as the affected ones | One a host |
| **Compliance results**, and **by host** | Every check on the hosts in the filters | One a check and host |
| **Exceptions** | The current or the ended ones | One an exception |
| **Audit log** | The entries in the filters, newest first | One an entry |

## Rules

- **Only you** can see and download your exports. Asking for one and each download are in the audit log.
- **24 hours** after it was made, a file is deleted. The newest 10 of each operator are kept.
- **3 at a time** for each operator. The rest of the server's work goes first, so an export can wait while an import runs.
- **256 MB** compressed is the most a file can have. A larger one fails and says so. Narrow it with filters.
- **Backups leave the files out.** After a restore, export again.

## Reading a file

- **The file's name says when its reading began**, in UTC: `open-findings-2026-12-28-0410Z.csv`. `filtered` in the name means that filters narrowed it.
- **A file is not one moment.** A large one takes minutes, and each row is as it was when it was read. `host_evaluated_at` (findings, a CVE's hosts), `vulnerabilities_evaluated_at` and `cis_evaluated_at` (hosts) and `evaluated_at` (CIS results) say when the row's facts were last checked.
- **An empty cell is not known or does not apply, never 0.** `host_evaluated` is `false` where findings are kept from an earlier evaluation.
- **A host that is not evaluated has no findings to list.** The Exports page says how many such hosts there are beside the file. Read it before you call a fleet clean.
- **CIS results:** a check with no result yet is `not_evaluated`. A check that cannot apply to a host's distribution has no row. `excepted` is `true` for a failure an exception covers: it still fails.
- **An apostrophe before `=`, `+`, `-` or `@` in a CSV** was added so that a spreadsheet does not run the text as a formula. JSON Lines has the text as it is.
- Lists, such as `cves`, are separated by `; ` in CSV and are arrays in JSON Lines. Times are ISO 8601 in UTC.

New columns can be added at any time, so read columns by name.

## When one fails

| It says | What to do |
|---|---|
| Too large | Narrow it with filters |
| It stopped before it was done | Nothing moved for an hour. Check that the job workers run ([health-and-jobs.md](health-and-jobs.md)), then export again |
| It could not be made | The job failed 5 times. **Failed jobs** has the error |
