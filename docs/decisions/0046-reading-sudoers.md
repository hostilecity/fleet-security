# ADR 0046: The agent reads sudo's rule files, and reports only words and counts of them

- Status: Proposed (#564). **The owner decides.** #630 does not merge before that
- Decision issue: #564 (CIS-AUTH)
- Requirements: `FR-6.9`, `FR-2.1`; touches `NFR-1` and P2-A03, which kept these files closed; follows [ADR 0003](0003-agent-privilege.md) and [ADR 0043](0043-one-fact-per-kernel-setting.md)

## Recommendation

**Yes, accept it.** The agent could open these files before, so nobody gains access. What leaves the host is two words, a number of minutes and two counts. In return, five checks of the benchmark are answered, and two of them are among the most useful on a server: who needs no password for root's rights is where an intruder looks first.

A "no" costs those five checks and nothing else.

## Context

The benchmarks ask five things about sudo: a pseudo-terminal, a log file, how long a password counts, `NOPASSWD`, and `!authenticate`. All five are in `/etc/sudoers` and the files it includes, mostly in `/etc/sudoers.d`.

Until now the agent only looked at that file's mode and owner. Its code listed sudo's rules with the files it never opens, beside password hashes and private keys, and a test held it to that. The plan for #564 asked for a parser of these files. It did not say that this reverses the guard, so the decision is made here.

The files hold no password. They name accounts, groups, hosts and commands: a map of who can do what on the host. Only root can read them.

No program of the system gives the answers instead. sudo does not start in the agent's unit (`NoNewPrivileges=yes`), and `cvtsudoers` reads the same files, prints every rule, and is not on every host.

## Decision

**The agent parses `/etc/sudoers` and every file it includes.**

What reaches the server, for each host:

| Fact | Value |
|---|---|
| `sudo.use_pty`, `sudo.logfile` | One word of `set`, `not_set`, `off`, `exceptions`, `ignored` |
| `sudo.timestamp_timeout` | A number of minutes, `never` or `default` |
| `sudo.nopasswd_rules`, `sudo.no_authenticate_lines` | A count |
| When they cannot be told | A reason. It can give a line's number, and calls every file but `/etc/sudoers` "a file that /etc/sudoers includes" |

Never an account, group, host, command, path, file name or line.

Limits:

- **One reader.** `agent/src/facts/sudo.rs` alone can open these files, through a function of its own. Every other reader is still refused, and the server cannot ask for the contents: it names a fact, not a path.
- **Only for these facts.** When the server's manifest has no `sudo.*` fact, the files are not opened.
- **Never a file on the list of known credential files,** also when an include or a link leads to one: password hashes, private keys by their usual names, apt's passwords, Ubuntu Pro's token. A secret file that is not on the list is not refused (third risk).
- **Nothing of the files is logged.** VM scenario 317 searches the agent's journal for the names, commands and paths that it wrote into them, after reports that succeed and reports that fail.
- **At most 256 files and 512 KiB.** Above that the facts are not readable.

Each has a test. Nor is anything of the files kept once the facts are made, which is by reading the code and has none.

The agent's unit is unchanged. It already has `CAP_DAC_READ_SEARCH`, which lets it read any file.

## Risks

My estimate is that the risk is low. What is new:

- **The rules pass through the memory of a process that talks to the network.** A later mistake in the agent, a log line or a crash dump could give away who may run what. An attacker who already runs code in the agent gains nothing: they could read the files before.
- **The server learns which hosts let somebody use sudo without a password.** Whoever takes over the server gets a list of the easier targets. It does not say which account. Everybody who can sign in to the dashboard sees the same on a host's Configuration tab, and so does whoever can read the operator API's results of the checks.
- **An include can name any file,** and the guard is a list of names. A secret file that is not on it would be opened and parsed, and nothing of it reported. Only root can write such an include.

The threat model has these as C19 and C20.

## Alternatives

- **No `sudo.*` facts.** The five recommendations are then listed as not covered. This is the answer if the owner says no. Nothing else needs these files.
- **Without the two counts.** `use_pty`, `logfile` and the timeout say little to an attacker. The files are still read, so only the second risk goes away.
- **An operator switch on each host** that allows it. It is one more setting to explain and support, and most hosts would then show five checks as not readable.
- **Running `cvtsudoers`.** The same content passes through the agent, with a program more and every rule in its output.
- **Accept, and set `LimitCORE=0` in the agent's unit.** An option beside the decision, for the owner. The unit does not set it today. The kernel would then write no core file of the agent, which is one of the ways in the first risk. A collector that the kernel starts for a crash (systemd-coredump, apport) has to be checked apart, since it is not bound by that limit alone. It changes the unit, which #630 does not, so it would be a change of its own, also good for the agent's other data (its credential).
- **A helper program outside the agent's process** that prints only the words. It takes away the first risk, at the price of a second program with root's rights to install, update and sign.

## Consequences

- If accepted: the status here becomes Accepted, and #630 can merge once its review is closed.
- If refused, the sudo parts are taken out of #630, and this ADR stays with the status Rejected. This was done once in a scratch copy on 2026-12-28, 32 files: the agent's tests and the server's rule, manifest, seed and evaluation specs pass without them. The parts:
  - **Agent:** `src/facts/sudo.rs`. In `facts/mod.rs` the module, the `Sudo` source (enum, list and its length, keys, read), two passages of its documentation, `read_sudoers` and `is_file`. The same two functions in `host.rs` and `fake.rs`, with `with_sudo`, `with_sudoers_d` and the program's path in `fake.rs`. The sudo line in `ubuntu_tests.rs`, and the number of facts in `tests.rs`. Sudo's rules stay on the list of files that no reader opens.
  - **Agent's fixtures and VM test:** `tests/fixtures/facts/sudoers/`, `tests/fixtures/facts/debian13/sudo/`, `tests/fixtures/ubuntu/sudo/` and its README's line, `scripts/sudo-host-words.py`, scenario 317.
  - **Server:** the block "sudo" of `fact_manifest.yml` and of both rule files, and the count in the head of `ubuntu-26.04.yml`. In `spec/fixtures`: `frozen_facts.yml` (five lines, and 18 becomes 13), both files of rule values, `ubuntu-26.04-stock-facts.json`, `debian-13-stock-sudo-facts.json`. `spec/rules/sudo_rules_spec.rb`. The counts in the seed spec, `cis_evaluation_skip_spec.rb` and `cis_evaluation.rb`. The count and the list of keys in `ubuntu_2604_rules_spec.rb` and `ubuntu_2604_stock_host_spec.rb`.
  - **Docs:** the sections "sudo" of `cis-rules.md` and `agent-config-facts.md` with the lines that point to them, the sudo part of step 10 in `ubuntu-acceptance.md`, the counts of rules (161 becomes 156, 163 becomes 158) there, in `cis-rules.md` and in `docs/api/rules/README.md`, C19, C20 and Q15 in the threat model, and the spec of CIS-AUTH.
- Removing them later, after a release, is harder: a fact of a released manifest stays in it ([config-facts.md](../operations/config-facts.md)).
