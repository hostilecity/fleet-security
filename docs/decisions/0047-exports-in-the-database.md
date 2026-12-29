# ADR 0047: Exports are made by a job and kept in the database for a day, as slices of one gzip file

- Status: Proposed (built with #556; the owner confirms it by merging)
- Decision issue: [#556](https://github.com/hostilecity/fleet-security/issues/556) (EXPORT-CSV)
- Requirements: `FR-6.7`, `FR-S.3`, `FR-S.4`, `NFR-1`

## Context

Operators take hosts, findings, CIS results, exceptions and the audit log out as CSV or JSON Lines. A fleet has a million findings, which take one to two minutes to read, and a server has three web threads a process by default. So a file is made by a job and kept somewhere until it is downloaded. The web server and the jobs may be different containers on different machines ([scaling.md](../operations/scaling.md)), and a deploy or a restart can stop a job anywhere. A file holds much of what the server knows about a fleet, and text that agents, advisories and operators wrote.

## Decision

1. **The file is in PostgreSQL,** in rows of about 5,000 lines (`export_chunks`), as uploaded advisory files are. Every container reaches it, it is written in one transaction with how far the export is, and the web server has no directory to serve by mistake.
2. **It is one gzip stream, made in slices.** Each batch is compressed by itself and ends on a byte without ending the stream. The checksum so far is kept with the export. The stored slices are sent as they are, one in memory at a time, and the browser saves the plain file. A client that does not take gzip gets the text.
3. **A job works for 15 seconds, then queues itself again** behind every other waiting job. Each batch is committed with the place the next one starts, so a stopped export goes on where it was, and two jobs for one export cannot both write. A killed worker leaves its job failed and tells nobody, so every 2 minutes an export whose job is lost gets a new one, at most 3 times without progress, and then fails. One whose job only waits is left alone, however long.
4. **A batch is one moment, a file is not.** Each batch is read in one `REPEATABLE READ` transaction, 1.7 seconds at most in the benchmark, so what a row says of a finding and of its host's evaluation belongs together. Holding one snapshot for the whole file, for minutes, would keep PostgreSQL from cleaning up behind every agent report meanwhile. Batches follow the ids, so each row is there once. The file's name says when the reading began.
5. **Only the operator who asked sees or downloads it.** Asking and each download are audited, with the filters. It is deleted 24 hours after it was made. Backups leave the files out, so a deleted one does not live on in them.
6. **Limits:** 3 unfinished exports an operator, the newest 10 kept, 512 MB compressed a file, and 2 GB for the whole server (`FLEET_EXPORT_STORAGE_MB`), checked when an export is asked for and with every batch. Each is refused or fails with its reason. A file is never cut short, nor split: parts would be read at different times and need putting together, and filters split it by something that means something. For findings and CIS results the first rows say how large the file would be, so one far over the limit fails within its first turn and not after hours.
7. **In CSV, text that a spreadsheet would run gets an apostrophe in front.** That covers text starting with `=`, `+`, `-` or `@`, also after spaces, control characters or a quote, their full-width and small forms, and the same after a semicolon, a tab or a line break inside a cell, since spreadsheets in many countries split at those. JSON Lines has every value as it is.
8. **What is not known is said, never shown as none.** A filter that cannot be applied, since what it looks at is not known, gives no file: the button is not offered, asking is refused, and an export for which that becomes so fails. Every row about a host has when it was last heard from, when its packages were reported, whether it is silent for over a day and, but for CIS results, whether its package report is older than the CVE page allows, beside the evaluation's time, since matching runs again on old packages. A findings file ends with a row for each host that is not evaluated, is silent, or has such an old report or none; these rows are counted apart from the findings. Such hosts, and what belongs in a file, or may, and is not in it, are named beside the file. When something is, or may be, missing, the file's name says `incomplete`: which hosts count depends on the kind ([EXPORT-CSV](../backlog/specs/export-csv.md)), so that one silent host does not put the word on every file.

Rejected:
- **Streaming the answer from the request.** It holds a web thread and a database connection for minutes, and a dropped connection starts over.
- **Files on disk.** They need a volume that all containers share, and a cleanup that survives each of them.
- **Object storage.** A self-hosted server has none.
- **Several gzip members in a row,** which need no shared checksum. Browsers stop after the first and would save part of a file as if it were whole.
- **An unlogged table.** It would spare the write-ahead log, but the schema file cannot say it, and a crash would empty it.
- **A snapshot for the whole file,** for the reason in 4.
- **A Cancel button** for an export that hangs. A lost job is found without anyone looking.

## Consequences

- A download holds a web thread while it is sent. For 1,000,000 findings that is about 10 MB in the benchmark, whose rows are alike. A real fleet's compress less.
- The slices pass through the write-ahead log and to a replica, at most 512 MB a file. Deleted ones keep their space until a vacuum, which PostgreSQL starts by itself, and which gives it back for new files, not to the disk. So the table can grow past the server's limit, by what is deleted before a vacuum has run, and stays at the size it once had.
- 512 MB holds about 25 million CIS results, or 170,000 hosts with 143 checks, at the 21 bytes a row of the benchmark and the demo. Findings were 9 bytes in the benchmark, whose rows are alike, and take several times that in a real fleet.
- Making 1,080,450 findings took 84 to 159 seconds and at most 131 MB of memory beyond the loaded app, on 2 busy CPUs ([benchmark.md](../operations/benchmark.md)).
