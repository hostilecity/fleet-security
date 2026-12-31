# OVERVIEW-STRIP: the overview leads with a strip, not a panel of lamps

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md). Replaces the panel of [UX-OVERVIEW](ux-overview.md) and [UX-DESIGN](ux-design.md) on the overview.

## Decided by the owner (2026-12-31)

He asked for the top of the overview to be drawn again. Of three directions shown (a strip, a list of the exploited hosts, one bar of all hosts) he chose the strip, "A. strip", and for every fleet size: "at every size, the dot panel just doesnt work for me". This reverses his decision of 2026-12-27 that the panel is the first thing on the overview.

Why it is drawn again: with every host in one group the panel was a column of names beside five large zeros. It said the same number three times (the sentence, the figure, the first action), and not what fixes it.

## Screens

In `docs/mockups/enterprise/`: [every host known exploited](../../mockups/enterprise/overview-strip.html), [9 hosts](../../mockups/enterprise/overview-strip-9.html), [no fix yet](../../mockups/enterprise/overview-strip-no-fix.html), [148 hosts](../../mockups/enterprise/overview-strip-148.html), [data out of date](../../mockups/enterprise/overview-strip-stale.html), [none known exploited](../../mockups/enterprise/overview-strip-none.html) and [10,000 hosts](../../mockups/enterprise/overview-strip-10000.html). Those of 7, 9 and 10,000 hosts end after Since yesterday; the sections below it do not change.

## The strip

- **The sentence** is `exposure_sentence` (`panel_sentence` before), unchanged: it counts over the evaluated hosts.
- **Under it,** what fixes it, in the words of the first known exploited action, and which hosts that leaves out. Then what `exposure_note` says about CISA's list, when it says something. The size of the fleet is not repeated.
- **At its end,** that action's button: the update for the hosts that can take it, or the list of hosts when there are more than one update takes, when none can take it, or when nothing fixes it yet.
- **That action leaves Do next,** which starts with what follows it. The order stays as published, and "How this is ranked" says that what is known exploited is at the top of the page.
- **With no known exploited flaw** there is no tint, mark or button: the sentence alone. It still never calls the fleet safe. "Not evaluated yet" and "not checked against CISA's list" are said the same way.

## The hosts under it

- **Up to 24 hosts, by name,** worst first and the silent last in each group. Each name leads to its host, with its group's name beside it, except for known exploited, which the strip says.
- **Above that, a count for each group,** leading to the list it counts. A group with no host is left out. Silent hosts are said in words beside the count, at every size, as no lamp shows them any more.
- Not evaluated is a group of its own, never counted as low.
- **Old or missing data** is one line under the groups, in the words of `exposure_warnings`.
- The mark beside a name or a count is a disc, a thick ring while silent, a thin ring while not evaluated. The words always say it too.

## To build

- `overview/_panel` and its lamps, scale and rows go, with `panel_rows_class`, `lamp_count`, `scale` and their styles, unless the first run still uses them (below). `FleetOverview` reads the hosts' names only up to 24 hosts.
- FR-6.2 in `docs/requirements.md` says that every active host is on the panel: change it with the build to say that every active host is counted by exposure tier.
- Everything comes from what the page reads today, in no more statements.

## Tests

- `spec/requests/overview_spec.rb`: the strip with a fix, with none, above one update's hosts, and with hosts that cannot take it; the action is not repeated in Do next; names at 24 hosts and counts at 25; no empty group; silent hosts in words; none known exploited, not evaluated, never checked against CISA's list, and old data.
- axe-core in both themes at 1440, 768 and 390 pixels.

## As built

- `overview/_exposure`, `OverviewHelper` (`exposure_sentence`, `flaw_reasons`, `flaw_link`), `FleetNextActions#urgent` and `#following`, `FleetOverview#names`. The names are one statement, which only a fleet of up to 24 hosts needs; before, one of up to 200 did.
- **An update is named for what it does** (FR-6.2): "An update of all packages has the fix for ... in samba", where the mockups have "An update has the fix".
- **A flaw that is under a control everywhere** has no action. The strip says "It is under a control" and leads to the hosts, but only while that is known. When it is not, as while a re-check against CISA's list waits, it says "What fixes it is not known yet."
- **A reboot or a new kernel that fixes the flaw:** "A reboot finishes the fix for a known exploited flaw: 4 hosts wait for one." Those may be more than the known exploited ones, as all that wait are listed.
- **Hosts that the action does nothing for** are counted beside it: "2 more are not fixed by it", apart from those with no fix yet. Beside a reboot or a new kernel, whose hosts are not only the known exploited ones, it is "1 known exploited host is not fixed by it"; where nothing has a fix, "1 is under a control already". Above one update's hosts they are not looked at one by one, and the strip says how many hosts the button lists.
- **With nothing after the strip's action,** Do next says "Nothing else to suggest" and what is still open, "what is at the top included".
- **"How to enable updates"** stays at the end of Do next, for the strip's hosts too.
- **A new server's empty panel is gone too,** by the recommendation below: its page opens on the set-up steps, whose words speak of the first report and not of a lamp.

## Open questions

- The empty panel on a new server was removed as recommended, not by a decision of the owner. He was asked on 2026-12-31.
