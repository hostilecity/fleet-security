# UX-FIRSTRUN: first-run guide from empty server to first evaluated host

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The owner approved `docs/mockups/enterprise/first-run.html` on 2026-12-27 (PR #594). He approved `first-run-left.html`, what is left once the first host is evaluated, on 2026-12-29 (PR #675). This issue builds both.

**Changed by [OVERVIEW-STRIP](overview-strip.md) (2026-12-31):** the empty panel above the steps is gone, and with a host that is not evaluated yet the overview's list of hosts is in its place.

## Scope

- State is derived from existing tables; only the dismissal, and whether the server is from before the steps, are stored.
- The steps take the overview's place (`GET /`) until the first host is evaluated.

## Rules and edge cases

- Importing rules uses the existing preview and audit.
- An empty or half set-up server never says that all is well: no figure of a page without a host reads as good news.

## Decided

- **Each step's state is a fact.** *Advisory data*: every distribution whose feed is on has a full import. *Starter checks*: a rule is on for each distribution. *First agent*: an installer waits for approval or was approved, or a host has joined. *First report*: a host's vulnerabilities are evaluated. *Second factor*: this operator has one. *Backup*, the last one (owner, 2026-12-29): the server knows of a completed one; that they stopped is for `/health` to say. Pressing a button changes no state by itself.
- **"Under way"** is a fourth state, not drawn: an import that was started within the hour and has no result yet, or a report that is waited for, for an hour at most from the last thing that came (the host, its packages, the data). The filled button is then on the next step. After the hour the step says what is missing, with the next thing to do: the agent was never heard from, sent no packages, was not checked, cannot be evaluated, or this server gets no data for its distribution. With several hosts it speaks of the newest.
- **Every step gives way to the overview with the first evaluated host,** for everyone and for good. Whether a host was ever evaluated is read from the evaluations, the findings kept from one, and the daily totals.
- **What is then left,** a second factor and a backup, is the section "Finish setting up" between the panel and "Do next", until each is there or the operator dismisses it.
- **Only servers set up from now on show any of this** (owner, 2026-12-29). The migration that brings it marks a server that has an operator, a host or an audit entry (`set_up.existing_server` in `settings`). A new server's database is empty then, or made from the schema.
- **With a host that is not evaluated yet** the panel is the overview's own, with that host's lamp.
- **An installer that waits** is said by the steps before the first host, and by the overview's notice from then on, since its request expires.
- **Dismissing is each operator's own** (`operators.set_up_dismissed_at`), is not audited, as the theme, and puts away both the steps and what is left.
- **One press adds the starter checks**: the files of all releases as one preview, applied as an uploaded file is (each rule audited with the operator). Rules offers the same while there is no rule. Its audit source is "file upload", as the preview's.
- **One press imports the advisories** of every feed never imported, each as "Refresh now" on Data sources: cool-down, audit entry, triage and signals after it. No page asks first: there is nothing yet that an import could withdraw.
- **The panel's zeros are drawn, not said.** Before the first host they are hidden from screen readers and lead nowhere.
- **A server without an agent release** says so and leads to Agents, since the install page has no command to show.
- **The load test's copy** never shows the steps, nor does the demo: its company has long been set up.
- **A backup is set up on the server,** so its step leads to the guide on GitHub. "No backup is known yet", not "No backup yet" as drawn: the server cannot see one that is made another way.

## Not drawn

For the owner, all minimal: the words of each step before it is done, under way and failed; "Add the starter checks" on Rules; "No active hosts to show" on CVEs and Decisions, as on Findings; "Install an agent" on an empty host list. Advisory data that is old counts as imported, with its age; the navigation says that it is out of date.

## As built

- `FirstRun`, `FirstRunHelper`, `FirstRunsController`, `app/views/first_runs/`, `RuleImportsController#starter`, `CisRules.starter_set`.
- Migrations `20261229545001` (`operators.set_up_dismissed_at`) and `20261229545002` (`set_up.existing_server`).
- The overview of a server from before the steps costs no statement more: the mark comes from the copy of the settings each process keeps for 10 seconds. CVEs reads one row more while no open finding names a CVE.
- Looked at in every state at 1440, 768 and 390 pixels, light and dark; axe-core clean there and at 320, nothing scrolls sideways. Done from start to dismissal in a browser without scripts at 390 pixels.

## Tests

- `spec/requests/first_run_spec.rb`: each step in each state, what is left after them, a server from before them, two operators, the other pages without a host.

## Open questions

None.
