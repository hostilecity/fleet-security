# UX-FIRSTRUN: first-run guide from empty server to first evaluated host

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md).

**Approval.** The owner approved `docs/mockups/enterprise/first-run.html` on 2026-12-27 (PR #594). This issue builds it. `first-run-left.html` is drawn for the owner to approve and is not built.

## Scope

- State is derived from existing tables; only the dismissal is stored.
- The steps take the overview's place (`GET /`) until the first host is evaluated.

## Rules and edge cases

- Importing rules uses the existing preview and audit.
- An empty or half set-up server never says that all is well: no figure of a page without a host reads as good news.

## Decided

- **Each step's state is a fact.** *Advisory data*: every distribution whose feed is on has a full import. *Starter checks*: a rule is enabled. *First agent*: an installer waits for approval, or a host has joined. *First report*: a host's vulnerabilities are evaluated. *Second factor*: this operator has one. Pressing a button changes no state by itself.
- **"Under way"** is a fourth state, not drawn: an import that was started within the hour and has no result yet, or a host that joined within the hour. The filled button is then on the next step. An import that failed, a host that is silent after an hour, and one that cannot be evaluated say so, with the way to the reason.
- **The steps end with the first evaluated host,** for everyone and for good, though a second factor can still be missing. So a server with evaluated hosts is exactly as before, also for an operator who joins it later. Whether a host was ever evaluated is read from the evaluations, the findings kept from one, and the daily totals. What is still missing then is drawn in `first-run-left.html`.
- **With a host that is not evaluated yet** the panel is the overview's own, with that host's lamp.
- **Dismissing is each operator's own** (`operators.set_up_dismissed_at`), is not audited, as the theme, and leaves the overview as it is without a host.
- **One press adds the starter checks**: the files of all releases as one preview, applied as an uploaded file is (each rule audited with the operator). Rules offers the same while there is no rule. Its audit source is "file upload", as the preview's.
- **One press imports the advisories** of every feed never imported, each as "Refresh now" on Data sources: cool-down, audit entry, triage and signals after it. No page asks first: there is nothing yet that an import could withdraw.
- **The panel's zeros are drawn, not said.** Before the first host they are hidden from screen readers and lead nowhere.
- **A server without an agent release** says so and leads to Agents, since the install page has no command to show.
- **The load test's copy** never shows the steps.

## Not drawn

For the owner, all minimal: the words of each step before it is done, under way and failed; "Add the starter checks" on Rules; "No active hosts to show" on CVEs and Decisions, as on Findings; "Install an agent" on an empty host list.

## As built

- `FirstRun`, `FirstRunHelper`, `FirstRunsController`, `app/views/first_runs/`, `RuleImportsController#starter`, `CisRules.starter_set`.
- Migration `20261229545001` (`operators.set_up_dismissed_at`).
- No statement more on a server with an evaluated host.
- Looked at in every state at 1440, 768 and 390 pixels, light and dark; axe-core clean there and at 320, nothing scrolls sideways. Done from start to dismissal in a browser without scripts at 390 pixels.

## Tests

- `spec/requests/first_run_spec.rb`: each step in each state, the end of the steps, two operators, the other pages without a host.

## Open questions

1. What is left after the first evaluated host (`first-run-left.html`): show a missing second factor and backup on the overview until they are there or dismissed? Recommended: yes, on servers set up from now on only.
2. Should the backup be a step at all? Recommended: yes, last, since it is set up on the server and not from the dashboard.
