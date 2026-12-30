# Deadlines

How long a finding with a fix may stay open, and what is overdue (FR-6.8, [ADR 0051](../decisions/0051-deadlines.md)). **Off until you set it.** Set them in **Settings > Deadlines**. They are also in the commands below and in the [operator API](../api/operator/README.md#deadlines-get-deadlines).

## In the dashboard

**Settings > Deadlines** has the days for each finding, and shorter ones for a tag. While deadlines are off it opens with recommended days (known exploited 7, critical 15, high 30, medium 90, low none), which count for nothing until you press **Turn on**. Saving and turning off ask for a code from your authenticator app, since longer days make overdue work disappear. While the server works the hosts out, the page counts them instead of showing figures.

- **Overview:** overdue findings are second under "Do next", after known exploited flaws. "Deadlines" has the three counts.
- **Hosts:** the filter "Deadline" lists the hosts with overdue findings, or with some whose deadline is not known. A host can be in both.
- **A host's Vulnerabilities tab:** each row has the most pressing deadline of its findings. The filter "Deadline" is also in the tab's export.
- **A CVE:** each affected host's deadline.

Nothing of this is shown while no deadlines are set. A saved view of overdue hosts is then empty and says why.

If another operator changed the deadlines while you had the form open, yours are not saved and you see the new ones. An export of overdue hosts names the hosts whose deadlines are not known.

## Commands: set, show, turn off

In the app container:

```sh
bin/rails deadlines:set KNOWN_EXPLOITED=10 CRITICAL=20 HIGH=40 TAGS="prod:critical=10,high=20;edge:high=15"
bin/rails deadlines:show
bin/rails deadlines:off
```

The numbers are an example. Days are from 1 to 365.

- **What you leave out has no deadline.** `deadlines:set` replaces everything set before, the tags included.
- **The shorter of two applies:** a critical finding that is known to be exploited has the shorter of both, and a host the shortest of its tags. A tag can only shorten. An unknown severity counts as medium.
- Each change is in the audit log as "Deadlines set" or "Deadlines turned off".

After a change the server works every host out again in the background: under a minute of work for 10,000 hosts. Until then their findings are in no count, and `deadlines:show` says how many hosts are left.

A name the command does not know is refused, so a typo changes nothing.

## How a deadline is counted

From when the host could first install the fix. A finding can so be overdue the moment you set deadlines. Nothing pauses it. If its severity, its tags, CISA's list or your days change, its day moves, counted from the same start. A finding that is fixed and comes back starts again.

**Fixes from before the upgrade.** The server records since when a fix is there only from the upgrade that brought deadlines. For a fix that was there already, the deadline is not known until the latest day it can be has passed. Then it is overdue. `deadlines:show` counts these findings under "Not known". Expect most of them there at first, fewer as they are fixed, and none once your longest period is over.

**CISA's dates** bind US agencies and are not used.

## Not known

A deadline still to come is only called due while the host is evaluated, its last package report is recent (3 days, the setting of the badges), and the advisories and CISA's list are current. Otherwise it is counted as not known, and `deadlines:show` says why. For old data, look at **Data sources** and at the hosts that went silent. What was overdue stays overdue.

## History

Each deadline is kept for the retention period after it ended (90 days), with how it ended: met, missed, not known, or none. A new policy never changes one that ended. The fleet's counts are kept for each UTC day, for `FLEET_DAILY_TOTALS_DAYS` (400) days, in the table `deadline_daily_totals`. A day has no row if you changed the deadlines between midnight UTC and 00:15, or if its changes were not worked out within the next day.

A fix that arrives within a minute or two of a change of the severity, CISA's list or the host's tags can be kept as "not known": the server does not guess which days held.

## When counts do not move

`DeadlineSweepJob` looks every minute and queues `DeadlineJob`. If `deadlines:show` keeps counting hosts that have not been worked out, look at the failed jobs ([health-and-jobs.md](health-and-jobs.md)).
