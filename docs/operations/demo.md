# The demo server

`server/bin/demo` (FR-6.3, UX-DEMO) starts Fleet Security on your machine with the servers of an invented mail-order shop: 40 hosts on Debian 13 and Ubuntu 26.04 LTS with 60 days of history. It is for looking at the product, for working on its pages, and for the README's screenshots.

```sh
cd server
bin/demo
```

Then open <http://localhost:3100> and press **Open the demo**. No Google account is needed.

You need what [running it locally](running-locally.md#before-you-start) needs: Ruby and PostgreSQL. No `.env` is needed.

**How long it takes:** about a minute on 2 CPUs (65 seconds measured, of which 62 make the fleet). Busy machines need two or three.

| Command | Effect |
|---|---|
| `bin/demo` | Makes the demo's databases afresh, then serves them |
| `bin/demo --keep` | Serves the demo made last time, with what you changed in it |
| `bin/demo --seed-only` | Makes it and stops |
| `bin/demo --remote` | Allows a PostgreSQL server that is not this machine. With `--keep` too, for a demo made there |

| Variable | Default | |
|---|---|---|
| `PORT` | `3100` | So it can run beside `bin/dev` |
| `FLEET_DEMO_DATABASE` | `cmdb_demo` | The first of its four databases (`_cache`, `_queue`, `_cable`). It must hold the word `demo` |

It uses the PostgreSQL server of your `DATABASE_URL` (in the environment or `server/.env`), or libpq's own defaults, and says which. Making a demo drops the last one, so it checks first, and stops when:

- the server is not this machine (a socket, `localhost` or a loopback address), unless you add `--remote`;
- the address names a database or a service after its `?`, or `PGSERVICE` is set, since that could be another database than the one checked;
- any of the four databases, as Rails itself reads its settings, is not the demo's.

Files go to `server/tmp/demo`, in a folder for each `FLEET_DEMO_DATABASE`.

## What is in it

| To see | Look at |
|---|---|
| A known exploited advisory with no fix, and a control that was suspended because of it | Shop worker 1 and 2 |
| Fixes that wait | Shop web 1 and 2, Company website, ERP application |
| Nothing to do | Bastion, Payments gateway, DNS 1 |
| Ubuntu Pro | Shop app 1 and 2, Reports. The shop workers lack a fix that only Pro has |
| Hosts outside their baseline | Build runner 2, ERP application |
| A host that is not evaluated (Debian 12) | Old CRM |
| Silent: for hours, and likely terminated | Warehouse gateway hall B, Summer campaign |
| Stale most of the time | Warehouse gateway hall A |
| An agent in recovery mode, one restarted again and again, a cloned machine id | Staging database, Build runner 1, Staging app |
| An agent rollout that waits for a host that went silent | Agents |
| Waiting to be enrolled or approved | Shop web 4, and two installers |
| Exceptions: near the last day, suspended, past it, ended | Backup server, Print server, ERP application, Company website |
| Checks that fail for what a host is | Build runners (Docker), VPN (forwarding), and the hosts on one partition, such as the Print server |
| Settings that came undone after they were hardened | Build runner 1, Shop worker 2, File server |

Besides: tasks in every state, a finished agent rollout and one under way, finding decisions (active, near their last day, ended, suspended), service credentials, a disabled rule, exceptions for the web servers and the build runners, three alert rules with what they sent, and the audit log of all of it.

The people, hosts, addresses and advisories are invented. Names are under `example.lan` and `example.com`, addresses in the documentation ranges. Every page says **Demo data** in its header, screenshots included.

**The advisories describe no real vulnerability**, though they name real packages: their ids run from `CVE-2026-9900001`, far past any real one, and each record says it is invented. Ubuntu's package names and versions are those of its archive; Debian's are close to trixie's.

The same command gives the same fleet every time. Only random ids and the dates differ: the last day is always today.

To try creating a task, add the key that `bin/demo` prints to an authenticator app. The demo's agents only send heartbeats, so a new task waits until it expires. The one that is running at the start is timed out after its hour. **Refresh now** on Data sources fails: the demo's feeds do not exist, so real advisories never mix with the invented ones. Agents can still look for a release on GitHub, but refuses it: the demo trusts only a key of its own.

The demo sends no alert outside your machine. Its two receivers do not exist, so the demo answers for them, also when you send one yourself. A destination with any other address is told that the demo sends nothing. It answers for a mail server too, so an email destination can be tried.

A command that a page names, such as `bin/rails advisories:refresh`, acts on your development server's databases, not the demo's.

## How it is made

`script/demo` leaves the results to the application. It moves the clock from 64 days ago to today, and on each day the hosts report through the same code as the agent API, the advisory data of that day is imported, and the application's own jobs match, evaluate, triage and count. So a chart, a count and the findings behind them always agree. The hosts are in `script/demo/data/hosts.yml` and the advisories in `advisories.yml`, both explained at the top.

Tasks go through the service behind the agent's task requests, so each result comes from its host, and a host that says it was upgraded reports the new packages. Two shortcuts: a nightly report in which nothing changed only moves the report's times, and the operators' work calls the services behind the pages, not the pages.

## It is never on a real server

- The sign-in and the heartbeats are added by `config/environments/development.rb`, and only when `bin/demo` sets `FLEET_DEMO=1`. Production never reads that file, and the production image does not hold `script/demo`.
- Everything in it refuses to run outside development, or on a database without `demo` in its name.
- The demo listens on `127.0.0.1` only.

`spec/script/demo` checks this with a production server started for the purpose.

## Screenshots

With a demo running:

```sh
npx playwright@1.66.1 install chromium   # once
bin/demo-screenshots                     # into tmp/demo/screenshots
bin/demo-screenshots ../docs/images      # or another folder
```

It needs Node.js. Playwright is not a dependency of the application: `npx` keeps it in its own cache. `CHROMIUM=/path/to/chromium` uses a browser that is there already, and `DEMO_URL` another address. `--dark` takes each page in dark too (the demo's operator follows the system until you choose a theme in the account menu).

## Not a load test

The demo is small and varied. For many plain hosts that report over HTTP, see the [fleet simulator](fleet-simulator.md); for how many hosts a server can keep, the load test on a separate copy of the server ([#534](https://github.com/hostilecity/fleet-security/pull/534)).
