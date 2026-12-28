# Agent configuration reports: what the agent reads and how to check it

The agent sends a configuration report ([FR-2.1](../backlog/specs/p2-agent-facts.md), `POST /api/v1/reports/config`) to the server: the value of each configuration fact in the server's manifest ([config-facts.md](config-facts.md)), or the reason it could not give one. This page says what the agent reads for each fact, how to see what it reported, and what the states mean.

The agent runs as root under the systemd sandbox ([`agent/contrib/README.md`](../../agent/contrib/README.md)): it can read configuration files, but it has no network administration capability, writes nothing outside its state directory, and never reads password hashes, private keys, or file contents beyond the settings listed here. It reads sudo's rules for the `sudo.*` facts, and reports nothing of them but words and counts. A configuration file that is a symlink to a secret file (such as a drop-in linked to `/etc/shadow`) is refused rather than opened, and that fact is `unreadable`.

## When it reports

- once at startup; after a restart it first waits a random delay of up to 10 minutes, so a fleet restarted together does not report together (a newly installed agent reports at once);
- every 6 hours, less up to 10% (set `[config_report] interval_seconds` in `/etc/fleet-agent/config.toml`; allowed 300 to 86400 seconds);
- once when an operator asks for a report from the dashboard (the server puts `report_request` in the heartbeat responses; the agent sends one report, not one per heartbeat);
- once more, at once, when the server's answer names a newer manifest than the report used.

Each report starts with a conditional fetch of the manifest (`GET /api/v1/manifest/config` with the previous `ETag`). If the server cannot be reached for that, the agent uses the manifest it has; with none, it waits and retries. A report that fails to send is retried with the same `report_id`, so the server discards a duplicate. A report the server rejects for its content is logged with the server's message and not retried.

The agent never runs anything the manifest names. The manifest lists keys, file paths, and unit names; the agent has a fixed reader for each key it knows, and it reports every other key as `unsupported`.

**Stopping.** `systemctl stop fleet-agent` takes at most about 40 seconds, inside systemd's default 90 second stop timeout: the inventory loop's collection and send (about 40 s) are the longest; a heartbeat, config report, or package report in flight takes at most 30 s, a package listing at most 20 s. A config report being collected stops after the one command or file read in flight and is dropped, not sent; so is a package listing ([agent-packages.md](agent-packages.md)). The agent sends startup reports when it starts again.

## What each fact is read from

| Facts | Read from | Notes |
|---|---|---|
| `sshd.*` (21) | `sshd -T` (`/usr/sbin/sshd`), 10 second limit; `sshd -G` when `-T` says `/run/sshd` is missing (below); `systemctl show` of the SSH units, for options outside the configuration (below) | The effective values, not the file. Lists are split on commas; `without-password` is reported as `prohibit-password`. Without `sshd`, all are `unreadable`. |
| `login_defs.*` (5), `useradd.inactive` | `/etc/login.defs`, `/etc/default/useradd` | The last assignment wins, as in `shadow`. A setting that is not set is `unreadable` ("not set") rather than a guessed default; `useradd.inactive` is `-1` when absent, which is `useradd`'s own default. |
| `pwquality.*` (8) | `/etc/security/pwquality.conf.d/*.conf` by name, then `/etc/security/pwquality.conf`, then the `pam_pwquality.so` line in `/etc/pam.d/common-password` | As libpwquality reads them, a later setting wins: a PAM option over the files, the main file over every drop-in, a later drop-in over an earlier one. `retry` comes from the PAM line only. A `conf=` option makes them all `unreadable`, since the agent does not follow it. Without `pam_pwquality` set up, they are `unreadable`. |
| `auto_updates.installed`, `.enabled` | `/usr/bin/unattended-upgrade` exists; `apt-config dump`; `systemctl show` of `apt-daily.timer` and `apt-daily-upgrade.timer` | `enabled` needs `APT::Periodic::Enable` not `0`, `Update-Package-Lists` and `Unattended-Upgrade` set to run (`always`, or above 0 with an optional `s`, `m`, `h`, or `d`), and both timers active and enabled (`UnitFileState=enabled`; `enabled-runtime` and `static` do not count). |
| `firewall.backend`, `.enabled` | `systemctl show` of `ufw`, `firewalld`, `nftables`, `iptables`; `/etc/ufw/ufw.conf` | The first mechanism that is present and enabled, else the first present, else `none`. See "Firewall" below. |
| `services.running`, `services.enabled` | `systemctl list-units`, `systemctl list-unit-files` | Service units only, sorted, bounded. Names are kept as systemd prints them (escaped names included); the manifest's item limits apply. |
| `users.*` (3) | `/etc/passwd`, `/etc/group` | Names only; a line that does not parse makes all three `unreadable`. A shell of `nologin`, `false`, `sync`, `shutdown`, or `halt` is not login-capable. |
| `apt.sources` | `/etc/apt/sources.list`, `/etc/apt/sources.list.d/*.list` and `*.sources` | Debian and Ubuntu. Each enabled `deb` entry as `<host> <suite> <components>`. See "Package sources" below. |
| `apt.vendor_packages` | The package indexes apt keeps in `/var/lib/apt/lists/` of the repositories the manifest names (Docker and PGDG, `config/baselines/`), and the `dpkg-query` listing | Debian and Ubuntu. Installed packages whose exact version such a repository offers, as `<name> <arch> <version> <repository>`. See below. |
| `pro.attached`, `pro.services`, `pro.contract_expires` | `/var/lib/ubuntu-advantage/status.json` | Ubuntu only. The three fields and nothing else of the file; the client's `private/` directory, which holds the machine token, is never opened. `not_present` when the file gives no expiry date. Without the file: not attached when the client is not installed, otherwise `unreadable`. |
| `livepatch.state` | `/sys/kernel/livepatch`, `systemctl show` of the client's unit | Ubuntu only. `applied`: a live patch is in effect in the running kernel. `enabled`: the client runs. `disabled`: it is installed and does not. `absent`. |
| `snaps.count` | The file names in `/var/lib/snapd/snaps` | Ubuntu only. Snaps, not revisions. snapd's `state.json` holds credentials and is never opened. |
| `needrestart.mode` | `/etc/needrestart/needrestart.conf`, its `conf.d`, `/etc/apt/apt.conf.d/99needrestart` | Ubuntu only. The mode that is in effect after an apt upgrade: `a`, `i` or `l` where it is set, else `ubuntu_auto` when the apt hook passes `-m u`, else `i`; `absent` without needrestart. The files are Perl: a line about the restart mode that is not a plain `$nrconf{restart} = 'l';` makes it `unreadable`. |
| `kernel.metapackage` | The `dpkg-query` listing | Ubuntu only. The packages of source `linux-meta` that pull in a kernel (`linux-generic`, `linux-generic-hwe-26.04`). |
| `services.telnet_rsh_servers` | The `dpkg-query` listing; `systemctl show` | Which of the packages `inetutils-telnetd`, `rsh-redone-server`, `rsh-server`, `telnetd` and `telnetd-ssl` dpkg has, in any state but removed, and which of `telnet.socket` and `rsh.socket` is active or enabled. An empty list means none of them. When either half cannot be read, or the listing is empty or has a package the agent cannot name, the fact is `unreadable`. |
| `sysctl.*` (33) | `/proc/sys` | The running value, a number. An IPv6 setting is a string, and `not_present` when the kernel has no IPv6. See "Kernel settings and modules" below. |
| `sysctl_files.differences` | `*.conf` in `/etc/sysctl.d`, `/run/sysctl.d`, `/usr/local/lib/sysctl.d` and `/usr/lib/sysctl.d` | The settings above that run with another value than these files give them, each with both values and the file. |
| `kernel_module.*` (13) | `/proc/modules`, `/proc/filesystems`, `/boot/config-<release>`; `*.conf` in `/etc/modprobe.d`, `/run/modprobe.d`, `/usr/local/lib/modprobe.d` and `/usr/lib/modprobe.d` | One word, explained below. `modprobe` is not run. |
| `mount.*` (26) | `/proc/1/mountinfo` | For `/tmp`, `/dev/shm`, `/home`, `/var`, `/var/tmp`, `/var/log` and `/var/log/audit`: whether the path is a file system of its own, and whether `nodev`, `nosuid` and `noexec` are set there. See "Mounts" below. |
| `pam.*` (12) | `/etc/pam.d/common-auth`, `common-password` and what they include; `/etc/security/faillock.conf`, `pwhistory.conf`; `/etc/login.defs` | Account lockout, password history and the options of `pam_unix`. See "PAM and SSH access" below. |
| `sudo.*` (5) | `/etc/sudoers` and what it includes; where `/usr/bin/sudo` leads; `/etc/sudo.conf`, `/etc/nsswitch.conf` | Words and counts, and nothing of a rule. sudo is not run. See "sudo" below. |
| `file:<path>` | `stat` only | `{mode, owner, group}`; `null` for a file that does not exist. `/etc/shadow`, `/etc/gshadow`, and other secret paths are never opened, and the test suite asserts it. Paths that are not canonical absolute paths are `unsupported`. |
| `service:<unit>` | `systemctl show` | `{active, enabled}`; `null` for a unit that does not exist. Unit names are validated before use and passed after `--`. |

**SSH started by a socket.** Ubuntu 26.04 enables `ssh.socket`, and `ssh.service` starts on the first connection. Until then `/run/sshd` does not exist, and `sshd -T` stops with "Missing privilege separation directory". After that failure, and no other, the agent runs `sshd -G`, which prints the same settings without the check, so a host nobody has logged in to since it booted still reports them. Any other `sshd -T` failure (no host key, a bad line in the configuration) leaves the facts `unreadable`: that sshd would not start.

**SSH stopped.** The same happens on a Debian or Ubuntu host whose `ssh.service` is stopped: `/run/sshd` goes with the service, and the `sshd.*` facts are then the settings sshd **would start with**, not those of a running server. `service:ssh.service` says whether it is running (with `ssh.socket`, "inactive" only means that nobody has connected yet).

**Options outside sshd's configuration** (#491). An option on the service's command line overrides `sshd_config`, and neither `sshd -T` nor `-G` shows it. The agent does not apply such options. When it finds one, all 21 `sshd.*` facts are `unreadable`, so no SSH check passes or fails on a value sshd is not using.

- **Where it looks:** the command line systemd has loaded for `ssh.service`, `sshd.service`, `ssh@.service` and `sshd@.service`, drop-ins included, and each variable on it (`$SSHD_OPTS`) in the unit's environment files, the unit's environment and systemd's own.
- **What is allowed:** `-D`, `-e`, `-i`, `-4`, `-6` and a port (`-p 2222` or `-p2222`), which change no reported setting; and on the command line `-o AuthorizedKeysFile`, which no fact reports and which Ubuntu 26.04's systemd passes for `sshd@.service`. Everything else counts. So a host with Ubuntu's `ec2-instance-connect` package has unreadable SSH facts: its drop-in for `ssh.service` passes `-o AuthorizedKeysCommand` and `-o AuthorizedKeysCommandUser` (26.04's 1.1.17-0ubuntu2, read 2026-12-22).
- **What it cannot follow** also makes the facts `unreadable`: another program, an environment file that is not only comments and plain `NAME=value` lines, a file that cannot be read, or one that may be hidden from the agent. Its sandbox gives it a `/tmp`, `/var/tmp` and `/dev` of its own and hides parts of `/proc`, `/sys`, `/lib/modules` and `/run/credentials`, so a file there, or a broken link, is never taken as absent. Homes are visible to it. Nothing in them is run or expanded, and a reason names the unit, the variable, the file and the line, never a value.
- **An sshd that another unit starts** (#506) also makes them `unreadable`, with "another unit starts sshd: `<unit>`", whatever its options are and whether or not it runs now. Its options and its configuration file are its own. The agent asks systemd once for every command of every loaded service, idle ones too, and looks for the full path of an `sshd` in it, also behind `sh -c` or `ip netns exec`. An instance of `ssh@.service` or `sshd@.service`, one for each connection a socket hands over, is not another unit while it runs its template's command. A second sshd in a packaged unit, for example in `ExecStartPost=`, gives "ssh.service does not start sshd with one plain command".
  - **A service that only names such a path counts too,** since the agent cannot tell: a container whose command is `/usr/sbin/sshd`, a volume `/srv/ssh:/config/sshd`, or an exporter told to watch `/usr/sbin/sshd`.
  - Remove or disable such a unit and run `systemctl daemon-reload`: the facts are readable again with the next report.
- **To make the facts readable again** after options were found, move the options to `sshd_config` or a file in `sshd_config.d`, run `systemctl daemon-reload` if a unit changed, and restart `ssh`.
- **Not seen, so an SSH check can still pass on values the listening sshd is not using:**
  - An sshd that was started by hand, or that a service starts through a script of its own, under another file name, by a variable or a substitution (`${SSHD} -D`), or from below `/etc`, `/run` or `/var` behind another program such as `sh -c` (one in a `bin` or `sbin` directory there is seen).
  - A socket with `Accept=yes` and a template of its own (`tunnel.socket` with `tunnel@.service`), until its first connection.
  - An sshd in a user's own systemd (`systemctl --user`), in a scope (`systemd-run --scope`), or started by cron, another supervisor or a container engine.
  - A packaged unit that a drop-in gives other files with `BindPaths=` or `RootDirectory=`: its `sshd_config` is then not the one the agent reads.
  - Options that were removed while sshd kept running with them. As for an edited `sshd_config`, the facts say what sshd starts with next, so restart it after a change. The agent's sandbox hides sshd's own process from it.

## Package sources

- A source that is not fetched over HTTP(S) or FTP is named by its method (`file:`, `cdrom:`, `mirror+file:`). A port is part of the host (`mirror.example.lan:3142`). A user name or password in a URI is never reported.
- A file that cannot be read or parsed makes `apt.sources` and `apt.vendor_packages` `unreadable`: an entry might be in it.
- `apt.vendor_packages` is `unreadable` when an allowed repository is switched on but has never been fetched (run `apt-get update`), when its index is kept compressed (`Acquire::GzipIndexes`), or when the index is over 64 MiB. PGDG's was 1.3 MB compressed in December 2026. The index is read as a stream, and only the package names, versions and architectures are kept.
- A package whose repository has been removed from the sources and whose index is gone is not named: nothing on the host says where it came from.

**How much it stores.** A stock Ubuntu host's config snapshot grows from 3.6 to 4.0 KB as PostgreSQL stores it, to 4.1 KB with 4 vendor packages and to 8.5 KB with 512, the most the manifest allows. A vendor package upgrade is a change, so it writes a snapshot. Docker's packages are usually upgraded together, so a host with its repository writes about one more snapshot per Docker release: an estimate of one to three a month, not a measurement.

## Kernel settings and modules

**A module's word** (`kernel_module.*`):

| Word | Meaning |
|---|---|
| `blocked` | Not loaded, and an `install` line of `false` or `true` stops `modprobe` |
| `not_in_kernel` | The running kernel was built without it |
| `not_blocked` | Not loaded, and nothing stops it |
| `blacklisted` | Not loaded, and only a `blacklist` line: `modprobe` still loads it when asked by name |
| `loaded` | Loaded now |
| `loaded_but_blocked` | Loaded now, and not again after it is removed or the host restarts |
| `built_in` | Part of the running kernel: no setting removes it |

**What makes one `unreadable`:**

- `/boot/config-<release>` is missing or cut short, and the module is not loaded. It may be built in. Only a file system can then still be judged, from `/proc/filesystems`.
- An `install` line runs a command of its own, or names modules with a `[`. The agent does not judge it.
- A file of the `modprobe.d` directories cannot be read, or they hold more than 512 KiB together. It could change the answer. (The same goes for the `sysctl.d` directories and `sysctl_files.differences`.)

**What the sandbox hides.** The unit's `ProtectKernelModules=yes` hides `/usr/lib/modules`, so whether a module's file is on the disk is not known. `not_in_kernel` is about the kernel's build; a module from elsewhere (DKMS) with such a name is seen only once it is loaded. A module that the kernel's configuration names and whose package is not installed reads `not_blocked`. `/proc/sys`, `/proc/modules`, `/boot` and the network settings are the host's own: the VM test compares every one with `sysctl`, `lsmod` and `modprobe` on both systems.

**Check one by hand:** `sysctl net.ipv4.ip_forward`; `lsmod | grep cramfs`; `modprobe -n -v cramfs` (its last line says `install /bin/false` when it is blocked).

## Mounts

Each path has a `mount.<path>.partition` fact and one for each option the benchmarks ask for there. The path is written with `_`: `mount.var_log_audit.nodev`.

| Fact | Word | Meaning |
|---|---|---|
| `.partition` | `separate` | A mount of a file system that holds nothing outside the path, as far as the mounts show |
| | `same_filesystem` | A mount whose file system also holds something outside the path: a directory above it, another of the seven paths, or the rest of a disk of which only one directory is mounted here. A btrfs subvolume counts so when another part of the same file system is mounted outside the path. The mount can have options of its own, but shares the space |
| | `not_mounted` | An ordinary directory, or no directory at all |
| `.nodev`, `.nosuid`, `.noexec` | `set`, `not_set` | Whether the mount in effect at the path has the option |
| | `not_mounted` | The path is not a mount, so it has no options of its own |

**What makes them `unreadable`:**

- The path, or a directory above it, is an automount (`x-systemd.automount`, autofs) with nothing mounted now. The agent does not look inside, since that would mount it. Two kinds behave differently:
  - One that is unmounted when idle goes in and out of `unreadable`, by what a report happens to find. Each time, the checks change their result and the history gets a line for each.
  - With an indirect autofs map, where only `/home/<user>` is mounted, `/home` itself never is. Its facts stay `unreadable`: disable the three `home-…` rules there.
- The path, or a directory above it, is a symbolic link. The agent does not follow it.
- Process 1 is hidden from the agent, or the agent has a process namespace of its own. A drop-in with `ProtectProc=ptraceable` or `PrivatePIDs=yes` does that. All 26 are then `unreadable`.

**Whose mounts.** The unit gives the agent mounts of its own: `/tmp` and `/var/tmp` are private, and `/var/tmp` has `nosuid` there even where the host's has not. So the agent reads process 1's table and never its own. With the unit as installed, `ProtectProc=invisible` does not hide it: the agent is in the root group, which that setting does not apply to. The VM test compares every answer with the kernel's own for each path (`statvfs`, device numbers, mount ids) on both systems.

**Mounted more than once.** The last mount at a path counts, and a mount that another one covers does not. `findmnt` lists both.

**Not seen:**

- **Mounts below a path.** A mount inside it has options of its own. With `/home` mounted `nodev,nosuid`, another disk at `/home/alice` without them runs set-user-ID programs. So does the root file system of a container below `/var/lib/docker`, whatever `/var` has.
- **The same disk mounted a second time elsewhere** without the option.
- **A shared pool:** separate ZFS datasets or thin logical volumes that take their space from one.
- **What `/etc/fstab` would change** at the next start.

**Check one by hand:** `findmnt -o TARGET,SOURCE,FSTYPE,OPTIONS --mountpoint /home` (nothing printed: `not_mounted`; two lines: the last counts).

## PAM and SSH access

**PAM** (`pam.*`). Each fact reads `/etc/pam.d/common-auth` or `common-password`, with every file they include. Options come from `/etc/security/faillock.conf` or `pwhistory.conf`, and an option on the module's own line wins.

| Fact | Word | Meaning |
|---|---|---|
| `pam.faillock.state` | `enforced` | For every account but root: each password that `pam_unix` refuses is counted, and a locked account does not get in with the right one |
| | `not_enforced` | A line names the module, and this does not hold on every path, or an option leaves accounts out (`admin_group` without `even_deny_root`, `local_users_only`), lets nobody reach the number (`deny` of 0 or over 1000, a `fail_interval` under 60 seconds), or differs between the lines |
| | `not_used` | No line names it |
| `pam.pwhistory.state` | `enforced` | `pam_unix` stores a new password only after `pam_pwhistory` has seen it, and not once that has refused it |
| | `not_enforced`, `not_used` | As above. `remember` of 0 or 1 is `not_enforced` too (the module refuses one password fewer than it is told), and so is `remember=` on `pam_unix`, which cuts the same file |
| `pam.faillock.deny`, `.unlock_time`; `pam.pwhistory.remember` | a number, `not_used` | The option in effect, or the module's default. `never` for an `unlock_time` of 0. With `admin_group`, the shorter of the two times, and `exempt` where its members are not locked |
| `pam.faillock.root_unlock_time` | a number, `never`, `exempt`, `not_used` | `exempt`: root is not locked out, since `even_deny_root` is missing |
| `pam.unix.hash` | `yescrypt`, `sha512`, … | The method on the `pam_unix` line of `common-password`; without one, the first `ENCRYPT_METHOD` of `login.defs`; else `not_set`, which is DES |
| the others | `set`, `not_set`, `not_used` | Whether the option is there. `pam.unix.nullok` covers both stacks |

**How `state` is found.** The agent follows every way through the stack by libpam's own rules, with each other module returning anything it could. No password is tried. The VM test tries them, on both systems, and compares.

**What makes a PAM fact `unreadable`:**

- A line that PAM would refuse, or that the agent does not understand. PAM then fails the whole service.
- A `conf=` option, or an include from outside `/etc/pam.d`.
- A time over 604800 seconds, which `pam_faillock` ignores. A `dir` that the agent cannot tell to be there and safe, or another `file` for old passwords.
- Brackets or a backslash inside an option. Brackets around a whole option are taken off, as libpam does.
- Two lines of one module that differ in the option.

**SSH** (`sshd.access_lists`): which of `allowusers`, `allowgroups`, `denyusers` and `denygroups` `sshd -T` prints. The names in them are not reported.

**Not seen:**

- A service with a PAM file of its own that does not include `common-auth` or `common-password`, and what a service has around the include.
- How long `fail_interval` is, above a minute: failures further apart than that (15 minutes by default) are not added up.
- A login by another module of a short list (`pam_sss`, `pam_fprintd`, …), which has its own rules. Where any other module lets somebody in, the state is `not_enforced`.
- Accounts that already have no password or a weakly hashed one.
- Whom an SSH list lets in (`AllowUsers *`), and one inside a `Match` block.

**Check one by hand:** `grep -v '^#' /etc/pam.d/common-auth`; `sudo faillock --user NAME`; `sudo sshd -T | grep -E '^(allow|deny)(users|groups)'`.

## sudo

The agent reads `/etc/sudoers` and every file it includes, in sudo's order. **It reports words, a number of minutes and two counts: no account, host, command, path or line.** A reason gives a line's number, and calls every other file than `/etc/sudoers` "a file that /etc/sudoers includes", because such a file is often named after somebody. `visudo -c` names it.

| Fact | Word | Meaning |
|---|---|---|
| `sudo.use_pty`, `sudo.logfile` | `set` | The last line for everybody sets it, and no line for some switches it off |
| | `exceptions` | A line for some users, hosts or commands switches it off |
| | `off`, `not_set` | The last line for everybody switches it off; no line names it |
| | `ignored` | `logfile` only: it is set, and this host's sudo is sudo-rs, which has none |
| `sudo.timestamp_timeout` | a number, `never`, `default` | The longest that a line gives anybody. `default` is 15 minutes in both systems' sudo and in sudo-rs |
| `sudo.nopasswd_rules` | a count | Rules with the tag `NOPASSWD`. A comment after a `"` or `^` in the same rule can be counted too |
| `sudo.no_authenticate_lines` | a count | `Defaults` lines with `!authenticate`. sudo-rs ignores them. On Ubuntu classic sudo is installed beside it as `sudo.ws`, and obeys |

**What makes all five `unreadable`:** sudo drops a line it cannot parse and a file that others than root can write to, and goes on without them. So a setting in one of those is not in effect. The agent does not say which: it reports none of the five. A directory and a link that leads nowhere in `sudoers.d` are passed over, as sudo does. The five are also unreadable when sudo takes rules from elsewhere too (`sudoers: files sss` in `/etc/nsswitch.conf`, a `Plugin` line in `/etc/sudo.conf`), and when `/etc/sudoers-rs` exists, which sudo-rs reads instead while `sudo.ws` reads `/etc/sudoers`.

**Why the agent may read these files,** and what that puts at risk: [ADR 0046](../decisions/0046-reading-sudoers.md).

**Not seen:** `exempt_group`, `rootpw`, `targetpw` and `timestamp_type`; what a rule without `NOPASSWD` allows. `sudo.ws` where sudo-rs is the default: `use_pty` and the timeout are the same lines for it, and it writes the log file that sudo-rs does not.

**Check one by hand:** `sudo cvtsudoers -f json`.

## The three states

- `ok`: the agent read the value, and it satisfies the manifest's type and limits.
- `unreadable`: the agent has a reader, but it could not read this now. The `reason` says why (permission denied, command missing, timed out, parse error, not set, value over the manifest's limit). A value outside the limits is reported `unreadable`, never cut to fit, because a cut value would be a wrong value.
- `unsupported`: the agent has no reader for this key (or for this type), or refused the path or unit name. Also for a fact of another distribution ("not applicable to this host's operating system"), for which nothing is read: the Configuration tab leaves those out unless asked. The server accepts it and the dashboard shows it, so adding a fact to the manifest never needs an agent release first.

No fact is ever left out. A report that is over the server's size limit turns the largest list facts to `unreadable` until it fits.

## Seeing what was reported

Server side: the server stores each report as the host's configuration snapshot ([P2-S02](../backlog/specs/p2-config-reports.md)), with every fact's state and reason. Agent side, `journalctl -u fleet-agent` shows one line per report with the reason it was sent, the manifest version, the number of facts, and how many were `unreadable` or `unsupported` (for example):

```
collected the configuration facts reason=startup manifest_version=6 facts=190 unreadable=2 unsupported=0 shrunk=0
config report sent reason=startup attempt=1 request_id=... duplicate=false
```

## Firewall

The agent's unit grants only `CAP_DAC_READ_SEARCH`, so it cannot run `ufw status`, `nft list ruleset`, or `iptables -S`, which need `CAP_NET_ADMIN`. The firewall facts therefore describe what is installed and set to start at boot, from systemd unit state (and `ufw.conf` for ufw). `enabled` for `nftables` or `iptables` means "the unit that loads the rules at boot is enabled" (`UnitFileState=enabled`; a unit enabled only until the next reboot, `enabled-runtime`, is not), not "rules are loaded right now". A host whose firewall was loaded by hand shows `none`.

## Checking a reader on a real host

The readers are tested over both systems. The Debian 13 fixtures (`agent/tests/fixtures/facts/debian13/`) are modelled on its file formats and command output; they were not captured from a running host, except `kernel/`, `mountinfo` and `auth/`, from its stock cloud image. The Ubuntu 26.04 LTS ones (`agent/tests/fixtures/ubuntu/facts/`) were captured from a VM running Ubuntu's stock server cloud image, which is not op-works' hardened image ([UB-SPIKE's results](ub-spike-results.md)).

On that stock image nine facts are `unreadable`, because the host states nothing, not because they cannot be read: `login_defs.umask` (26.04's `login.defs` has no `UMASK` line) and the eight `pwquality.*` facts (`libpam-pwquality` is not installed). Setting `UMASK` and installing and configuring pwquality makes them readable.

After changing a reader, or on a new image, compare the report with the host:

```sh
sshd -T | grep -i -E '^(permitrootlogin|passwordauthentication) '
stat -c '%a %U %G' /etc/ssh/sshd_config
systemctl show ssh.service -p ActiveState -p UnitFileState
```

and then change a setting (for example `PermitRootLogin`), restart `ssh`, ask for a report from the dashboard, and see the value change (AC-2.1).
