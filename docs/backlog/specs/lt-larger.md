# LT-LARGER: Load tests of up to 100,000 hosts

Implementation details for the GitHub issue with this key ([#660](https://github.com/hostilecity/fleet-security/issues/660)). The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

**Asked for by the owner 2026-12-29:** "i want to do larger load tests to see where it breaks, like 5k, 10k, 25k, 100k". It comes before the search for the exact number ([LT-LIMIT](lt-limit.md)).

**What the owner gets:** tests of 5,000 and 10,000 hosts first, then of up to 100,000, with a result that says how far the server got and what gave out.

## First step: up to 10,000 hosts

- **The form** offers 300, 1,000, 5,000, 10,000 and any other number up to 10,000.
- **"All at once" works with up to 1,000 hosts.** More at the same moment is more than one process of agents can send ([LT-HERD](lt-herd.md#the-numbers)), so the test would find its own limit. The page says so before the start.
- **Open requests:** at most 2,500 at once, each with a thread and a connection. A server that keeps up with 10,000 hosts has some 400 of them open if every answer takes 2 seconds, so only slow answers can fill the places. The wait for one is the server's time.
- **A page that is too long** (over 1 MB or 30,000 elements) says so. Those that list every host pass that at about 2,500 hosts, a rule's page first. The fleet list has 100 hosts a page.

## The set-up

- **PostgreSQL looks at its tables anew** (`ANALYZE`) after about 50, 200, 1,000 and 5,000 hosts. It starts with empty tables, and plans made for those stay in use until its own service comes round, once a minute.

## Disk

The page asks for 1 GB and 1.7 MB a realistic host, or 32 KB a light one.

| Hosts | Data | Used at the most | The page says |
|---|---|---|---|
| 300 | Realistic | 1.48 GB on the owner's server, 1.55 GB here | 1.5 GB |
| 1,000 | Realistic | 2.56 GB on the owner's server, 2.64 GB here | 2.7 GB |
| 10,000 | Realistic | *16.4 GB (calculated from the owner's two), 17 GB (from ours)* | 17.6 GB |
| 10,000 | Light | 1.3 GB here, set-up only | 1.3 GB |

**Not measured yet: 10,000 realistic hosts.** Both pairs give about 1 GB that does not grow and 1.54 to 1.56 MB a host. The prototype's 10,000 Debian hosts took 15.6 GB ([ADR 0039](../../decisions/0039-load-test.md#measurements)). The owner's own run confirms it, and this point of the issue stays open until then.

## How far it got

- **The most hosts online at once** are kept, beside those at the end.
- **What gave out first** is said only when it was seen in a whole minute in which the server fell behind (`lib/load_test/busy.rb`):

| Seen | The page says |
|---|---|
| all of the test used at least 0.95 of the cores it may use | "All processor cores that a test may use were busy." |
| otherwise, every web process of the copy was at work, or ready to be, each time it was looked at (every 2 seconds) | "Its web process was busy all the time." |
| neither | nothing |

A web process can use one core at the most. Its processor time does not tell when it is full: with requests waiting for over a minute it used 0.71 of a core, since its threads take turns. But it was at work in 99% of 792 looks. The copy runs as many as the real server.

## Test notes

- Specs for each line of the table on both sides, for a place in the queue and whose time that is, and for both limits of the form.

## Open questions

None.
