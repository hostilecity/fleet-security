# ADR 0047: Exports are made by a job and kept in the database for a day, as slices of one gzip file

- Status: Proposed (built with #556; the owner confirms it by merging)
- Decision issue: [#556](https://github.com/hostilecity/fleet-security/issues/556) (EXPORT-CSV)
- Requirements: `FR-6.7`, `FR-S.3`, `FR-S.4`, `NFR-1`

## Context

Operators take hosts, findings, CIS results, exceptions and the audit log out as CSV or JSON Lines. A fleet has a million findings, which take one to two minutes to read, and a server has three web threads a process by default. So a file is made by a job and kept somewhere until it is downloaded. The web server and the jobs may be different containers on different machines ([scaling.md](../operations/scaling.md)), and a deploy or a restart can stop a job anywhere. A file holds much of what the server knows about a fleet, and text that agents, advisories and operators wrote.

## Decision

1. **The file is in PostgreSQL,** in rows of about 5,000 lines (`export_chunks`), as uploaded advisory files are. Every container reaches it, it is written in one transaction with how far the export is, and the web server has no directory to serve by mistake.
2. **It is one gzip stream, made in slices.** Each batch is compressed by itself and ends on a byte without ending the stream. The checksum so far is kept with the export. The stored slices are sent as they are, one in memory at a time, and the browser saves the plain file. A client that does not take gzip gets the text.
3. **A job works for 15 seconds, then queues itself again** behind every other waiting job. Each batch is committed with the place the next one starts, so a stopped export goes on where it was, and two jobs for one export cannot both write.
4. **A file is not one moment.** Holding one snapshot for minutes would keep PostgreSQL from cleaning up behind every agent report meanwhile. Each row is as it was when its batch was read, says when its host was evaluated, and is there once, since batches follow the ids. The file's name says when the reading began.
5. **Only the operator who asked sees or downloads it.** Asking and each download are audited, with the filters. It is deleted 24 hours after it was made. Backups leave the files out, so a deleted one does not live on in them.
6. **Limits:** 3 unfinished exports an operator, the newest 10 kept, and 256 MB compressed a file. A file that would be larger fails and says so. It is never cut short.
7. **In CSV, text that a spreadsheet would run gets an apostrophe in front.** That covers text starting with `=`, `+`, `-` or `@`, also after spaces, control characters or a quote, their full-width forms, and the same after a semicolon, a tab or a line break inside a cell, since spreadsheets in many countries split at those. JSON Lines has every value as it is.
8. **What is not known is said.** A count of a host never evaluated is empty, not 0. Where hosts that are not evaluated leave no row, the exports page says how many beside the file.

Rejected:
- **Streaming the answer from the request.** It holds a web thread and a database connection for minutes, and a dropped connection starts over.
- **Files on disk.** They need a volume that all containers share, and a cleanup that survives each of them.
- **Object storage.** A self-hosted server has none.
- **Several gzip members in a row,** which need no shared checksum. Browsers stop after the first and would save part of a file as if it were whole.
- **An unlogged table.** It would spare the write-ahead log, but the schema file cannot say it, and a crash would empty it.
- **A snapshot for the whole file,** for the reason in 4.

## Consequences

- A download holds a web thread while it is sent. For 1,000,000 findings that is about 10 MB in the benchmark, whose rows are alike. A real fleet's compress less.
- The slices pass through the write-ahead log and to a replica, at most 256 MB a file.
- Making 1,080,450 findings took 84 to 159 seconds and at most 121 MB of memory beyond the loaded app, on 2 busy CPUs ([benchmark.md](../operations/benchmark.md)).
