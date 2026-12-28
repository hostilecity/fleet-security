# CIS-AUTH: PAM, sudo, SSH access and account facts and rules

Implementation details for the GitHub issue with this key. The issue states only the goal and acceptance criteria; this file is the source of truth for everything else. Goal, requirement IDs, acceptance criteria, and blockers live in [`../issues.yml`](../issues.yml).

Direction and priority: [ADR 0040](../../decisions/0040-self-hosted-enterprise.md). Shape of the facts: [ADR 0043](../../decisions/0043-one-fact-per-kernel-setting.md). Whether the agent may read sudo's files at all: [ADR 0046](../../decisions/0046-reading-sudoers.md), which the owner decides.

## Scope

- Parsers for `/etc/pam.d/common-auth` and `common-password` with every kind of include, `/etc/security/faillock.conf` and `pwhistory.conf`, and `sudoers` with its includes: only named settings are reported. This spec first said `common-*`: the other three files hold nothing that these facts need.
- Which of sshd's four access lists are set, from `sshd -T`.
- Rules for both systems, in our own words (DEC-10).

## Rules and edge cases

- Account names reported are those the users facts already report. No `sudo.*` or `pam.*` value or reason holds a name, a command, a path from a rule, or a line. A reason calls an included sudoers file just that, because such files are often named after a person.
- **A module that is named is not one that works.** `state` is `enforced`, `not_enforced` or `not_used`, and is found by following every path through the stack by libpam's own rules. Where it cannot be shown to hold for every account but root, it is not `enforced`: options that leave accounts out, that no number of failures can meet, or that differ between lines (review of #630).
- **An option on the line wins over the file.** Lines of one module that differ make the fact not readable.
- **Where "it is not used" is the answer, the value is a word.** So the numbers are strings, and the rules compare them with `matches`. An integer could only have been not readable there, which hides the failure.
- **What the program would refuse or drop is not readable:** a PAM line that fails the service, a sudoers line with a mistake, a file that others can write.
- **sudo's settings for some users, hosts or commands** are not the setting: `exceptions`, or the longest timeout.
- **sudo-rs** (Ubuntu 26.04) reads the same files. It does not know `logfile` (`ignored`) or `authenticate`, and reads `/etc/sudoers-rs` instead where that exists.

## Tests

- Fixtures from both images; hostile and unreadable files; random stacks and sudoers files with what libpam and `cvtsudoers` did with them; a VM scenario that tries passwords.

## As built (#564)

- **18 facts and 18 rules in each file,** manifest version 6: 12 `pam.*`, 5 `sudo.*`, `sshd.access_lists`. Readers: `agent/src/facts/pam.rs`, `pam_stack.rs`, `sudo.rs`, `sshd.rs`. No program is run that was not run before.
- **The agent now reads sudo's rules: [ADR 0046](../../decisions/0046-reading-sudoers.md), for the owner.** The sudo facts, rules, fixtures, spec and scenario are apart from the others, so they can be taken out alone. Until this issue `/etc/sudoers` was among the files that no reader may open (P2-A03), and a test said so. The facts need it. The guard stays for every other reader: `Ctx::read` still refuses these files, and only `Ctx::read_sudoers`, which `sudo.rs` alone calls, opens them. That one still refuses password hashes, keys and the other credential files, also through an include or a link. The test now says exactly which files are opened, by which operation. The unit is unchanged.
- **What the real programs do,** measured with libpam 1.5.3 (Ubuntu 24.04) and 1.7.0 (both images), sudo 1.9.15 to 1.9.17 and sudo-rs 0.2.13. The three libpams gave the same answers throughout.
  - `root_unlock_time` without `even_deny_root` does not lock root out, though pam_faillock(8) says that it does. The rule asks for `even_deny_root`.
  - `admin_group` makes its members as exempt as root. A time over 604800 is ignored. `deny` wraps at 65536. With a `fail_interval` of 0, or `dir` on one line only, nobody is locked out.
  - `pam_unix` answers `maxtries`, not `auth_err`, to the third wrong password of one login.
  - `pam_pwhistory` refuses one password fewer than `remember` says. `remember=` on `pam_unix` cuts the same file.
  - libpam takes the brackets off an option: `[nullok]` is `nullok`. `pam_deny` answers a password change with `authtok_err`.
  - A directory and a dead link in `sudoers.d` are passed over by both sudos.
  - `required pam_pwhistory.so` and a `pam_unix.so` without `use_authtok`: the change is reported as failed, and the old password is stored.
  - Without a method on its line, `pam_unix` takes the first `ENCRYPT_METHOD` of `login.defs`, and DES when there is none it knows.
  - sudo-rs refuses a negative and a quoted `timestamp_timeout`, and warns of `logfile`, `authenticate`, `exempt_group` and `timestamp_type`.
- **Compared with a second source:**
  - 420 random PAM stacks, with nested includes and substacks, end as libpam ends them (`tests/fixtures/facts/pam-dispatch`).
  - 1,044 stacks of the judged modules, each with whether passwords tried with libpam got in (`tests/fixtures/facts/pam-outcomes`), the cases of the review of #630 among them: none where somebody got in is called `enforced`. Random stacks kept finding mistakes, two of them in that review and two more while it was answered, so this is evidence and no proof. After the last correction, 1,000 fresh ones showed none.
  - 900 random sudoers files say what `cvtsudoers` says of them (`tests/fixtures/facts/sudoers`). About one in twenty valid ones is not readable, and a few count one rule more, where a comment may be part of a command.
  - VM scenario 316, on both stock images under the unit as installed: first a fifth of those stacks, with that system's libpam (1.7.0). Then passwords are tried through the host's own stacks until an account is locked, a used one is set again, and the stored hash is looked at. The same again with the profiles of [cis-rules.md](../../operations/cis-rules.md#account-lockout-password-history-and-ssh-access), with `admin_group`, and with settings that look right and do not hold.
  - VM scenario 317: the sudoers files as `cvtsudoers` reads them, and what sudo and sudo-rs do with them.
- **On stock images** 5 of the 18 pass on both systems. op-works' image was not measured: [the acceptance runbook](../../operations/ubuntu-acceptance.md) captures it.
- **Stricter than the benchmark's search for a line** in three places, all in cis-rules.md: `state`, `even_deny_root`, and `exceptions`.
- **Bounded:** a PAM stack has at most 256 lines from 32 files, and 50,000 states; the sudoers files hold at most 512 KiB in 256 files. Above that the facts are not readable.
- **Section numbers.** The CIS documents were not available. 3 Debian rules (5.3.3.1.3, 5.3.3.3.1, 5.3.3.4.1) and 1 Ubuntu rule (5.3.3.3.2) name a recommendation whose number and title a web search of Tenable's public audit index showed for that benchmark's v1.0.0 on 2026-12-27. The others name the section.
- **Cost:** not measured again. Each host has 18 more results, and an evaluation chunk still holds 6 hosts.
- **Left out:** account facts beyond the users facts; a fact for `fail_interval`; `pam_pwquality`, which has facts of its own; whether each service includes the common files; `su` (5.2.7).
- **Not decided here:** the PAM and sudo facts and checks show under "Other" on the Configuration tab, like the kernel's and the mounts'. "Login and password policy" would fit them: for the owner.

## Open questions

None.
