# CIS-aligned rules: the starter set, adding, and tuning

The server checks each host's configuration against rules that are data, not code ([DEC-12](../decisions/0012-rule-condition-format.md)). The rule format is in [docs/api/rules](../api/rules/README.md). This guide covers the starter set that ships with the server, how to add or tune a rule, and the licensing rules every change must follow ([DEC-10](../decisions/0010-cis-rules.md)).

Passing the rules makes a host **CIS-aligned**. The product never says "CIS compliant": say "passes N of M checks".

## The starter sets

There is one file per distribution and release, and each carries `platforms` (see "Several distributions" below):

| File | For | Rules | Keys | References |
|---|---|---|---|---|
| `server/config/rules/debian-13.yml` | Debian 13 (DEC-01) | 161 | as below, such as `ssh-root-login-off` | CIS Debian Linux 13 Benchmark v1.0.0 |
| `server/config/rules/ubuntu-26.04.yml` | Ubuntu 26.04 LTS (DEC-36) | 163 | `ubuntu-2604-` and the Debian key, such as `ubuntu-2604-ssh-root-login-off` | CIS Ubuntu Linux 26.04 LTS Benchmark v1.0.0 |

Each rule applies to its own release only, so a Debian host shows every Ubuntu rule as not applicable, and the reverse; not applicable rules are left out of the pass rate, which therefore does not change when the other file is imported.

`debian-13.yml`'s 161 rules for Debian 13 (DEC-01). They cover the fact areas in the fact manifest:

- **SSH server**: root login, empty and password logins, host-based trust, `.rhosts`, user environment, PAM, attempt and session limits, login grace time, log level, banner, keep-alives, weak ciphers, key exchange methods, and MACs, forwarding, and access to `sshd_config`.
- **Login and password policy**: password age limits and warning, the hashing method in `login.defs`, locking inactive accounts, default umask, and `pwquality` length, credits, character classes, and repeats.
- **Local users**: only root has user id 0.
- **Firewall and automatic updates**: a host firewall is enabled, and security updates install automatically.
- **File permissions**: `passwd`, `group`, `shadow`, and `gshadow` and their backups, `sudoers`, `grub.cfg`, `crontab` and the cron directories, and the login banners.
- **Services**: cron, auditd, AppArmor, and the journal run; mDNS, printing, SNMP, DHCP, NFS, rpcbind, Samba, FTP, web servers, telnet, and rsh do not.
- **Kernel settings**: 33 `sysctl` values for processes, IPv4 and IPv6 ([below](#kernel-settings-and-modules)).
- **Kernel modules**: 13 file systems, network protocols and USB storage that most servers do not need are switched off.
- **Mounts**: seven directories are file systems of their own, with `nodev`, `nosuid` and `noexec` where the benchmark asks for them ([below](#partitions-and-mount-options)).
- **Lockout, password history and SSH access**: what PAM does with failed and old passwords, and whether SSH has a list of who may log in ([below](#account-lockout-password-history-and-ssh-access)).
- **sudo**: what it asks for and records ([below](#sudo)).

Import them on a running server. Importing the Ubuntu file on a Debian-only fleet costs almost nothing (below):

```sh
bin/rails rules:import FILE=config/rules/debian-13.yml
bin/rails rules:import FILE=config/rules/ubuntu-26.04.yml
bin/rails rules:list
```

**What a release file costs on the hosts it is not for** (#406, [UB-CIS-SKIP](../backlog/specs/ub-cis-skip.md), ADR 0036 section 7). The evaluator stores no result where a rule cannot apply to the host's operating system (its `applies_to` names another distribution or release), and writes no history for it. Every page and the operator API work those results out from the host's os instead, so a Debian host still shows each Ubuntu rule as not applicable, and every count and pass rate is what it was. So each release file costs, on the hosts of other releases:

- no `cis_results` or `cis_result_changes` rows, and no evaluation work beyond reading the host's os;
- a chunk is sized by the rules one platform can have (163 with both starter files, so 6 hosts a chunk), not by every rule.

On a Debian host's Configuration tab, the rules for other systems are neither counted in the result chips nor listed unless asked for: the note beside the chips says how many there are, with a link to show them ("Show the 163 rules for other systems"), and a filter that only they match offers them.

On the rules list, a rule's hosts are counted from their platform: Not applicable only where the host's os cannot match the rule. A host the rule can apply to that has not been evaluated for it yet (a new rule, a widened `applies_to`, a run not finished or failed) is "Not evaluated yet", and while any are left the list never says the rule passes on all hosts.

When a host's os changes (or a rule's `applies_to` is edited), the rows that no longer apply are deleted, and the history keeps a change to not applicable only where the host had a real result (pass, fail, or not readable). The figures, measured at 100,000 hosts, are in #412 and ADR 0036 (`script/benchmark/ub_cis_skip.rb` reproduces them).

Or, in the dashboard, open **Rules**, then **Import rules file**: the file is checked as a whole and previewed (what it would add, change, enable or disable, leave unchanged, and the rules it does not list) before anything is written. The server keeps the uploaded file for 15 minutes so **Apply import** applies exactly what was previewed; if any rule changed in the meantime, nothing is applied and the file is previewed again.

Every rule in the file omits `enabled`, so new rules start enabled and a re-import never re-enables a rule you disabled. **It does replace an edit you made in the dashboard** to a rule the file lists: the file's version becomes a new version, and yours stays in the rule's history. The preview shows such rules under **Changed**, so look there first. Importing re-evaluates every host's latest config snapshot; no agent is contacted (P2-S06).

The DHCP rule reads one systemd unit, `isc-dhcp-server.service`, and its title names it (another DHCP server, such as Kea or dnsmasq, is not seen). The two SSH forwarding rules read `X11Forwarding` and `AllowTcpForwarding` as `sshd -T` reports them. `DisableForwarding yes` also stops forwarding, but `sshd -T` still reports those two settings, so set them as well. These rules' titles and remediations were made precise in DEB-CIS-WORDING (#397): importing the updated file gives each of them a new version and re-evaluates only them.

The FTP, print and SNMP rules likewise read one unit each, `vsftpd.service`, `cups.service` and `snmpd.service`, and since DEB-CIS-SERVICE-TITLES (#411) their titles name it and their remediations say what is not seen (another FTP or print server or SNMP agent, and `cups.socket`). Importing the updated file gives those three rules a new version and re-evaluates only them.

### Telnet and rsh servers

The telnet and rsh rules of both files read `services.telnet_rsh_servers`: which of five server packages dpkg has on the host, and whether `telnet.socket` or `rsh.socket` is active or enabled (#496). Until then they read the two units only, which no package of either system has, so they passed on a host that ran such a server under an inetd.

| Package | Debian 13 | Ubuntu 26.04 LTS |
|---|---|---|
| `inetutils-telnetd` | in 13 | in 26.04 (universe) |
| `telnetd` | in 13, a transitional package for the one above | the same |
| `telnetd-ssl` | in 13 | in 26.04 (universe) |
| `rsh-server` | not in 13; in 12 | not in 26.04; in 22.04 |
| `rsh-redone-server` | not in 13; in 12 | not in 26.04; in 22.04 and 24.04 |

**What this rests on.** Each distribution's own indexes, read on 2026-12-22: `Packages` (names, `Provides: telnet-server` and `rsh-server`) and `Contents` (every path that ends in `telnetd`, `rshd`, `rlogind` or `rexecd`, and every telnet, rsh or rlogin unit). Debian's were read by apt and apt-file in the `debian:13` (13.8) and `debian:12` images on a CI runner, with security and updates; Ubuntu's from archive.ubuntu.com, with updates and security. The rsh rules name packages of earlier releases because an upgraded host can still have one.

The two units still count because somebody can have made one for a server from elsewhere, and the rules caught that before.

**Not seen:** a server from anywhere else that no such unit starts, and `mactelnet-server` (in both systems), which serves MikroTik's MAC-Telnet, another protocol. Nor is `busybox-static`, whose one program includes a telnet server among its tools on both systems (`busybox` itself does not): having it does not mean that anything runs it.

**To apply the new rules:**

1. Deploy the server, then update the agents. An agent from before this fact reports it as `unsupported`.
2. Import both files again (`bin/rails rules:import`, or **Rules**, **Import rules file**). Until then the old versions stay in force and keep passing.

The import gives these rules a new version under the same keys, so a disabled rule stays disabled and history is kept. The hosts are evaluated again at once. A host whose last report does not have the fact goes from pass to **not readable**, which lowers its pass rate, until its updated agent reports (at startup, then every 6 hours). Then the rule passes or fails.

### Kernel settings and modules

46 rules in each file read the kernel (#562, FR-6.9): one for each `sysctl.*` and `kernel_module.*` fact. What the agent reads, and what each word means, is in [agent-config-facts.md](agent-config-facts.md#kernel-settings-and-modules).

**Hosts that need what a rule switches off.** Disable the rule rather than editing it to pass:

| Host | Rules it fails |
|---|---|
| Runs Docker, Podman, containerd or Kubernetes | `ip-forwarding-off`, `ip-forwarding-off-all-interfaces`, `ip-forwarding-off-new-interfaces`, `overlay-off`; with IPv6 in containers, the two `ipv6-forwarding-off-…` |
| Is a router or a VPN server | The same forwarding rules; perhaps `send-redirects-off-…` |
| Sends replies by another interface than the request came in on | `source-check-strict-…` |
| Gets its IPv6 address from a router through the kernel | `ipv6-router-advertisements-ignored-…` |
| Has snaps | `squashfs-off` |
| Runs Ubuntu's own kernel | `ubuntu-2604-squashfs-off`: squashfs is built in, and no setting removes it |
| Uses USB disks | `usb-storage-off` |

Do not fight Docker by setting `net.ipv4.ip_forward = 0`: its containers lose their network until Docker sets it again.

**A pass is about the setting in the title, not about every interface.** Each interface has a value of its own, which these rules do not read. An interface can forward packets while all three IPv4 forwarding rules pass: systemd-networkd's `IPv4Forwarding=` does just that. What the kernel goes by:

| Setting | The kernel goes by |
|---|---|
| IPv4 `forwarding` | The interface's own value. Writing `ip_forward` or `all` sets every interface, and one can be set back alone |
| IPv4 `rp_filter` | The higher of `all` and the interface's |
| IPv4 `accept_source_route` | On only if both are |
| IPv4 `accept_redirects` | On if either is; where the interface forwards, only if both are |
| IPv4 `secure_redirects`, `send_redirects`, `log_martians` | On if either is |
| IPv6 `forwarding` | `all`; in Ubuntu 26.04's kernel also the interface's `force_forwarding` |
| IPv6 `accept_ra`, `accept_redirects` | The interface's own value only |
| IPv6 `accept_source_route` | The lower of the two |

(From the source of Linux 7.0, which Ubuntu 26.04 has. IPv4 forwarding and `rp_filter` were also measured.) systemd-networkd handles IPv6 router advertisements itself on its interfaces, whatever `accept_ra` says. To see every interface: `sysctl -a -r 'net.ipv[46].conf'`. A fact that lists the interfaces that differ is planned ([CIS-KERNEL-IFACES](../backlog/specs/cis-kernel-ifaces.md)).

**To meet the settings,** put them in one file, `/etc/sysctl.d/99-local.conf`, and run `sudo sysctl --system`. Set the interfaces too, with a pattern, and put `ip_forward` first: when it goes from 1 to 0, the kernel sets `net.ipv4.conf.all.accept_redirects` back to 1.

```
net.ipv4.ip_forward = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.*.accept_redirects = 0
```

- **ufw** applies `/etc/ufw/sysctl.conf` when it starts, after these files. As shipped it switches the logging of packets with impossible addresses off, so change it there too.
- **apport** on Ubuntu sets `fs.suid_dumpable` to 2 each time it starts, so a stock Ubuntu server fails `ubuntu-2604-suid-core-dumps-off`.
- **IPv6 switched off** with `net.ipv6.conf.all.disable_ipv6` still has its settings, and the rules judge them. Only a kernel without IPv6 (`ipv6.disable=1` at boot) passes them as `not_present`.
- `sysctl_files.differences` on the Configuration tab lists each setting that runs with another value than the files give it, with the file. No rule reads it.

**To switch a module off,** write `install cramfs /bin/false` in a file in `/etc/modprobe.d`. `modprobe` uses the **first** `install` line for a module, in order of file name. A `blacklist` line stops only an automatic load, so it does not pass. If the initial RAM disk loads the module, also run `sudo update-initramfs -u`.

**On stock servers** (each system's cloud image, checked in `spec/rules/`), 23 of the 46 pass on Debian 13 and 19 on Ubuntu 26.04 LTS; the rest fail. Expect the pass rate to drop when you import them. Debian's cloud kernel is built without six of the drivers, and those rules pass with nothing done. Debian's other kernels and the op-works image were not measured.

**To apply the new rules,** in this order:

1. Deploy the server.
2. Update **every** agent, and wait until no host shows an older version.
3. Import both files again. The import adds these rules and changes no other.

Until a host's updated agent reports, the rules are **not readable** on it, never passed. So if you import first, each rule changes twice on each host: to not readable, then to pass or fail. That writes the history twice: in the review of #599, about 460,000 rows more for 10,001 hosts. A host that was offline during the update does the same when it comes back. It raises no alert once #595 is in: a check's first readable result on a host never does.

**Not seen:**

- an interface's own values;
- a module from elsewhere, such as DKMS or a vendor's package, with the name of one the kernel was built without: the rule passes (`not_in_kernel`) until that module is loaded;
- the kernel's command line (`module_blacklist=`);
- a module that somebody loads with `insmod` later.

**References.** 12 Debian rules name a recommendation; the other kernel rules name the section, because its number could not be confirmed.

### Partitions and mount options

26 rules in each file read the mounts (#563, FR-6.9): one for each `mount.*` fact. What each word means is in [agent-config-facts.md](agent-config-facts.md#mounts).

- **A missing partition and a missing option are told apart.** An option's rule fails as `not_mounted` when the path has no mount of its own, and as `not_set` when it has one without the option.
- **An option's rule fails without the partition too.** The option can still be in effect: with `/var` mounted `nosuid`, it counts for an ordinary `/var/tmp` as well. The rule does not count that, because it goes away when `/var/tmp` gets a mount of its own. So one missing partition fails three or four rules.
- **A pass is about the mount in the title.** A mount inside the directory has options of its own, and `noexec` stops no script that is given to an interpreter. [What is not seen](agent-config-facts.md#mounts).
- **A mount that shares its space fails the partition rule** as `same_filesystem`, though it can pass the option rules: a bind mount, a directory of a disk that holds others, a btrfs subvolume beside others. If two of the seven directories share one disk, both fail. A check with `findmnt` alone would accept it, so this is stricter.

**A server with one partition,** as most virtual machines have, fails 18 of the 26. If that is on purpose, disable these on their rule pages (with `ubuntu-2604-` in front for Ubuntu). Keep the eight for `/tmp` and `/dev/shm`: both can be in memory, and need no partition.

One partition for everything:

```
home-partition home-nodev home-nosuid
var-partition var-nodev var-nosuid
var-tmp-partition var-tmp-nodev var-tmp-nosuid var-tmp-noexec
var-log-partition var-log-nodev var-log-nosuid var-log-noexec
var-log-audit-partition var-log-audit-nodev var-log-audit-nosuid var-log-audit-noexec
```

Disabling is for the whole fleet. If only some servers have one partition, leave the rules on and read the failures as what they are, until a rule can be excepted for some hosts ([CIS-EXCEPTIONS](../backlog/specs/cis-exceptions.md)).

**Severity.** All are low except four:

| Rules | Severity | Why |
|---|---|---|
| A partition of its own | Low | It limits what a full disk stops, and makes the options possible. It keeps nobody out |
| `nosuid` on `/tmp`, `/dev/shm`, `/home`, `/var/tmp` | Medium | Users can write there, so a program left there with another user's rights would work, unless a mount above has the option |
| `nosuid` on `/var`, `/var/log`, `/var/log/audit` | Low | Only system accounts write there |
| `nodev` | Low | Only an administrator can make a device file |
| `noexec` | Low | It stops a program, not a script given to an interpreter |

**What the options break:** `noexec` on `/tmp` or `/var/tmp` stops installers and package scripts that start programs from there. `nodev` on `/var` stops tools that build a system there, such as `debootstrap`.

**On stock servers** (each system's cloud image, checked in `spec/rules/mount_rules_spec.rb`), 6 of the 26 pass on both: systemd mounts `/tmp` and `/dev/shm` in memory with `nodev` and `nosuid`. The 18 above and `noexec` on those two fail. The op-works image was not measured.

**To apply the new rules,** follow the three steps [above](#kernel-settings-and-modules): the server, then every agent, then the import. They are the same import as the kernel rules'. If you import first, each host writes 26 lines of history more. Until a host's updated agent reports, the rules are **not readable** on it, never passed.

**References.** 7 Debian rules name a recommendation that Tenable's public audit index shows. The others, and all of Ubuntu's, name the section. That index has the partitions of `/home`, `/var` and `/var/log/audit` at Level 2 Server.

### Account lockout, password history and SSH access

13 rules in each file read who gets in and how (#564, FR-6.9): 12 on `pam.*` facts, and `ssh-access-lists`. What each word means is in [agent-config-facts.md](agent-config-facts.md#pam-and-ssh-access). The five rules about sudo are [below](#sudo).

- **A stock server passes 2 of the 13** on both systems (each one's cloud image, checked in `spec/rules/auth_rules_spec.rb`): `pam-unix-hashing` and `pam-unix-no-remember`. Neither system switches on lockout or password history. The op-works image was not measured.
- **One missing module fails four rules.** Without `pam_faillock` or `pam_pwhistory`, its options read `not_used`. Start with `account-lockout` and `password-history`.
- **A pass is about the stack in the title.** The packaged services include `common-auth` and `common-password`. One that somebody gave a file of its own is not looked at. SSH with a key asks PAM for no password, so a locked account still gets in with its key.
- **`account-lockout` and `password-history` ask whether the module works for every account,** not whether a line names it. This is stricter than a search for the line. What a search passes and these fail:
  - `optional pam_faillock.so preauth`: failures are counted, and a locked account still gets in with the right password.
  - `admin_group` without `even_deny_root`: members of the group are never locked. `local_users_only`: accounts of a directory are not.
  - A `fail_interval` under a minute: failures are too far apart to add up. A `deny` over 1000. Lines of the module with different options.
  - `required pam_pwhistory.so` before a `pam_unix.so` without `use_authtok`: PAM says that the change failed, and the old password is stored all the same.
  - `remember=` on `pam_unix`, or `remember = 1` for `pam_pwhistory`, which refuses one password fewer than it is told.
- **Root is apart.** `account-lockout` says nothing about root. `account-lockout-root` reads the options alone, so root is locked only where both pass. It wants `even_deny_root`. The benchmark also accepts `root_unlock_time` alone, and so does the manual of `pam_faillock`. In both systems' PAM it does nothing: with `deny = 3`, root was let in after six failures.

**Hosts that people reach by key only** still have a console and sudo, so these rules apply to them.

**To switch lockout and password history on,** give `pam-auth-update` these three profiles and run it. It writes `common-auth`, `common-account` and `common-password`: do not edit those. Keep a second root session open until you have logged in again. The VM test uses exactly these on both systems.

`/usr/share/pam-configs/faillock-check`:

```
Name: Refuse accounts locked after failed passwords
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
	requisite pam_faillock.so preauth
Account-Type: Primary
Account:
	required pam_faillock.so
```

`/usr/share/pam-configs/faillock-count`:

```
Name: Count failed passwords
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	[default=die] pam_faillock.so authfail
```

`/usr/share/pam-configs/pwhistory`:

```
Name: Refuse passwords used before
Default: yes
Priority: 512
Password-Type: Primary
Password:
	requisite pam_pwhistory.so use_authtok
Password-Initial:
	requisite pam_pwhistory.so
```

Then:

1. In `/etc/security/faillock.conf`: `deny = 5`, `unlock_time = 900`, and `even_deny_root` if root is to be locked too.
2. In `/etc/security/pwhistory.conf`: `remember = 24` and `enforce_for_root`.
3. For `pam-unix-no-nullok`, take `nullok` out of `/usr/share/pam-configs/unix`. An update of `libpam-runtime` can bring it back: the rule then fails again.
4. Run `sudo pam-auth-update --package`, and look at the result: `grep -v '^#' /etc/pam.d/common-auth`.

`password-history-use-authtok` passes only once another module asks for the new password first (`libpam-pwquality`): `pam-auth-update` then writes `use_authtok` by itself. Unlock an account with `sudo faillock --user NAME --reset`.

**Lockout can be used against you:** whoever can try passwords for a name can keep it locked. That is why `unlock_time` has a value in the example and not 0.

**Not seen:** see [the facts](agent-config-facts.md#pam-and-ssh-access).

**Tuning.** The numbers of these facts are text, because `not_used` is an answer too. So a rule compares them with a pattern: `[1-5]` is 1 to 5, and `2[4-9]|[3-9][0-9]|[1-9][0-9]{2,}` is 24 or more. For 3 to 10 failures write `[3-9]|10`.

**To apply the new rules,** follow the three steps [above](#kernel-settings-and-modules): the server, then every agent, then the import. If you import first, each host writes 13 lines of history more. Until a host's updated agent reports, the rules are **not readable** on it, never passed.

**References.** 3 Debian rules and 1 Ubuntu rule name a recommendation that Tenable's public audit index shows for that version of the benchmark. The others name the section.

### sudo

5 rules in each file read the sudoers files (#564, FR-6.9, [ADR 0046](../decisions/0046-reading-sudoers.md)). What each word means, and what the agent does and does not report of these files, is in [agent-config-facts.md](agent-config-facts.md#sudo).

- **A stock server passes 3 of the 5:** `sudo-use-pty`, `sudo-timeout` and `sudo-no-unauthenticated-defaults`.
- **`sudo-use-pty` wants the line.** Both systems' sudo does this without one too, but the host then states nothing.

**Hosts that need what a rule forbids.** Disable the rule rather than editing it to pass:

| Host | Rules it fails |
|---|---|
| Keeps Ubuntu's sudo-rs | `ubuntu-2604-sudo-log-file`: sudo-rs has no log file, and only choosing classic sudo changes that. Both log to syslog, which the journal keeps |
| Is managed by Ansible or another tool that uses sudo without a password | `sudo-no-nopasswd` |
| Was made from a cloud image | `sudo-no-nopasswd`, until the rule that cloud-init wrote for the first user is changed |

They are applied with the rules above, in the same import, and cite section 5.2.

Some rules depend on what a host is for. A web server runs Apache or nginx, a file server runs NFS or Samba, a container host forwards packets and loads `overlay`, and a small virtual machine has one partition. On such hosts, disable the rule rather than editing it to pass. (Disabling one rule for some hosts only is not supported yet; disabling is fleet-wide.)

Two areas have no rule yet, because a rule inspects one fact and these need two:

- **Time synchronisation**: chrony or systemd-timesyncd, whichever the host uses.
- **The firewall in use**: ufw, nftables, or firewalld.

`firewall.enabled` covers the second in part.

### Ubuntu 26.04 LTS

`ubuntu-26.04.yml` has a rule for each Debian rule, on the same fact, with the section the Ubuntu benchmark gives it (UB-CIS, UB-S19). Where the two benchmarks agree, the condition is the same. What differs:

- **ufw.** The Ubuntu benchmark's firewall section covers ufw only, so two more rules check that the firewall the agent finds is ufw (`firewall.backend`) and that `ufw.service` is enabled and running. Ubuntu runs that unit with ufw off too, so `ubuntu-2604-ufw-service` reads less than the recommendation for the service asks and cites section 4.1. ufw is on when `ubuntu-2604-firewall-ufw` and `ubuntu-2604-firewall-enabled` both pass. `firewall-enabled` still passes for any enabled firewall. A host that uses nftables on purpose fails the two ufw rules: disable them.
- **MACs.** The benchmark also counts `umac-128-etm@openssh.com` as weak, so the MAC rule lists it, and a host on OpenSSH's stock MAC list fails until `MACs` is set.
- **Forwarding.** The benchmark asks for `DisableForwarding yes`, which the manifest does not report. The X11 and TCP forwarding rules read `X11Forwarding` and `AllowTcpForwarding`, which `sshd -T` reports as set even when `DisableForwarding` is on, so the remediation says to set both.
- **sudo-rs**, the default `sudo`, reads `/etc/sudoers` as classic sudo does, so the sudoers permission rule applies as it is.
- **SSH socket activation.** `ssh.service` can read `disabled` while `ssh.socket` starts SSH. No rule reads an SSH unit's state; the `sshd.*` facts are what sshd's configuration gives, the same either way, before the first connection too (UB-FACTS). On both systems, options outside that configuration make them not readable, and so does an sshd that another unit starts; one started by hand is not seen: [Options outside sshd's configuration](agent-config-facts.md#what-each-fact-is-read-from).
- **Wording that names a unit.** The DHCP rule says exactly what it reads (the ISC server's unit), because a Kea server is not seen. It therefore cites section 2.1, not the recommendation for Kea, whose check it does not make. The telnet rule cited 2.1 for the same reason until it read packages (#496); it now cites 2.1.16. It is stricter than that recommendation, which lets the package stay where another one needs it.
- **Password complexity.** `ubuntu-2604-password-complexity` requires `minclass` 4, as the Debian set does. The benchmark leaves the number of character classes to site policy, so this rule is stricter than it.

**On a stock server** (Ubuntu's cloud image, measured by UB-SPIKE and checked in `spec/rules/ubuntu_2604_stock_host_spec.rb`), 70 rules pass, 67 fail and 8 are not readable (45, 20 and 8 of them without the kernel and mount rules). Two results need reading with care:

- `ubuntu-2604-ufw-service` **passes while ufw is off**: 26.04 enables `ufw.service` whether or not ufw is. `ubuntu-2604-firewall-enabled` reads ufw's own setting and fails on the same host, so keep both on. The rule's title says so, and it counts as partial (below).
- `ubuntu-2604-default-umask` and the seven `pwquality` rules are **not readable** until the image sets `UMASK` in `/etc/login.defs` and installs and configures `libpam-pwquality`: the stock system states neither.

**Profile.** Of the 73 rules besides the kernel and mount ones, whose levels are not stated, 64 map to a Level 1 Server recommendation, `ubuntu-2604-firewall-ufw` among them. The other nine are marked with a comment in the file:

- **Level 2 Server:** `ubuntu-2604-auditd-running` and `ubuntu-2604-password-min-age`.
- **Ours, beyond the benchmark:** `ubuntu-2604-ssh-password-login-off`, `ubuntu-2604-firewall-enabled`, `ubuntu-2604-automatic-updates`, `ubuntu-2604-sudoers-access`, and `ubuntu-2604-rsh-not-in-use`. No recommendation makes these checks, so each cites the section it belongs to (5.1, 4, 1.2.2, 5.2, 2.1). They are our requirements, not CIS's.
- **Partial:** `ubuntu-2604-ufw-service`, which cites 4.1, and `ubuntu-2604-dhcp-server-not-in-use`, which cites 2.1 (above).

The Level 2 and our own rules are kept because `debian-13.yml` has the same rules. Disable them for a set limited to the benchmark's Level 1 Server recommendations.

**Not yet covered.** Recommendations that need a fact the manifest does not have are listed in the pull request that added the file (#390's), as candidates for new facts ([config-facts.md](config-facts.md)).

## Adding a rule

1. **Pick the fact** from the manifest (`GET /api/v1/manifest/config`, or `server/config/fact_manifest.yml`). If the fact you need is not there, add it first: see [config-facts.md](config-facts.md).
2. **Give it a key** that is lower case with hyphens, such as `ssh-max-auth-tries`. Never reuse a key for another rule, because results and history are kept by key.
3. **Write the condition** with the operators in [docs/api/rules](../api/rules/README.md#a-rule). Quote `yes`, `no`, `on`, and `off`, because YAML reads them as booleans. For a file or unit that may not exist, wrap the condition in `any: [{ absent: true }, ...]` if a missing file is fine.
4. **Write the title and remediation in your own words** (see "Licensing" below). The title is a short statement of the good state ("SSH does not accept logins as root"), not an instruction. The remediation says what to change and how to apply it.
   - A rule inspects one fact, so the title claims only what that fact shows. For example, "SSH password authentication is off", not "SSH accepts keys only", which also depends on keyboard-interactive and public key settings.
   - When the setting is only part of the story, the remediation says what else to check. For example, `ENCRYPT_METHOD` in `login.defs` is not what PAM uses for passwords changed with `passwd`.
5. **Set `reference`** to the benchmark section as a pointer only: `CIS Debian Linux 13 v1.0.0 5.1.21`, or `CIS Ubuntu Linux 26.04 LTS v1.0.0 5.1.22`. If no single section matches, name the section the rule belongs to, such as `CIS Debian Linux 13 v1.0.0 2.1`.
6. **Add fixtures**: give the rule a passing and a failing value in the fixtures file of the same name under `server/spec/fixtures/cis_rules/`, plus edge cases under `also_pass` and `also_fail`. Choose the values by hand, as a host would report them, so a wrong condition fails its own test.
7. **Run the specs**: `bundle exec rspec spec/rules`. The spec checks four things:
   - the file validates and imports;
   - every rule has fixtures that are valid values for its fact;
   - every rule passes and fails as its fixtures say;
   - the wording rules below are followed.

## Tuning a rule

Edit the rule in the file and import it again, or edit it on its page in the dashboard (**Edit**, then **Preview the effect**, which lists the hosts whose result would change, then **Save**). A rule with one comparison is edited as an operator and an expected value; any other condition is edited as YAML or JSON text, with the same checks as an import. A changed condition, title, severity, or remediation becomes a new version of the rule: old versions stay readable, results name the version that produced them, and the change is audited with before and after values. Then every host is re-evaluated. Change the fixtures with the rule.

To keep your own thresholds without editing the shipped file, keep a copy of the file and import that instead. Keys that the copy no longer lists stay as they are unless you import with `DISABLE_MISSING=1`.

## Several distributions: `platforms` and `DISABLE_MISSING`

A rule file's `platforms` header says which systems it covers ([format](../api/rules/README.md#platforms)). With `DISABLE_MISSING=1` (or "Disable rules this file does not list" in the dashboard), an import disables only missing rules that lie entirely within the file's platforms (UB-S20):

- importing `ubuntu-26.04.yml` this way never disables a Debian rule, and importing `debian-13.yml` never disables an Ubuntu one;
- a rule whose `applies_to` has an entry with no `versions` ("every release"), or names another distribution, is never disabled by such an import; the preview lists it as outside the file's platforms, left enabled;
- a file's own rules must all lie within its `platforms`, or the file is refused as a whole (a problem at `/platforms`), whatever the option: a header copied from another file must not let it disable that file's rules;
- with `debian-13.yml`'s header, `DISABLE_MISSING=1` no longer disables your own Debian rules that apply to every release or to another release (Debian 12): they are outside its platforms and are left enabled. Disable them by hand, or import a file whose `platforms` covers them;
- a file without `platforms` keeps the old behaviour (every missing rule) while all stored rules and the file name one distribution. That includes disabling across releases of that distribution, since only scoped files are limited to their releases. Once there are rules for more than one, that import is refused, with the reason in the preview, and nothing is written. Add `platforms` to your copy, or import it without `DISABLE_MISSING`.

## The rules list's fleet counts

The rules list and a rule version's page read each rule's counts across the fleet from tables the database keeps as results change ([ADR 0037](../decisions/0037-per-rule-fleet-counts.md), #415): triggers append plus-or-minus counts whenever a result is written or a host joins or leaves the fleet, changes operating system, or sends its first config report, and `CisRuleCountsFoldJob` adds them up every minute. The pages add the ones not folded yet, so they are never behind the results.

**Every day at 5:23** `CisRuleCountsReconcileJob` heals the counts in either direction (review of #424):
- it syncs any host whose key is out of date;
- in one snapshot, it adds what the counts lack or takes away what they have too much of, compared with a count from every result;
- it reports any correction to the log and Sentry (`source: cis_rule_counts`).

So drift, from a write the triggers did not see, lasts at most a day. It reads every result once: about 6 to 8 s at 100,000 hosts on an idle server (12 s under load), and about a minute at a million. Out-of-date hosts that stay locked past 2 s are left for the next night. If a backfill is still pending, it enqueues the backfill job again instead, and logs a warning.

```sh
bin/rails rules:check_counts      # compares the counts with a count from every CIS result, in one snapshot; exits 1 and lists any that differ
bin/rails rules:reconcile_counts  # heals them now, as the daily job does
bin/rails rules:rebuild_counts    # forgets the counts and counts every host again from its results
bin/rails rules:backfill_counts   # finishes counting the hosts the upgrade's backfill (or a rebuild) has not reached
```

**When to reconcile or rebuild.**
- After anything that wrote results, hosts, inventories or config reports with triggers off (`session_replication_role = replica`, `pg_restore --disable-triggers`, rows copied by hand), or when `check_counts` finds a difference, reconcile, or wait for the night's run.
- Rebuild only after a load that rewrote much of the fleet.
- A count below zero is drift too. The pages then count from the results on their own until it is healed, and it is reported, at most once every 15 minutes per process.

**While a rebuild or the upgrade's backfill runs**, the pages count from the results as before (seconds at 100,000 hosts). Two backfills, or a rebuild and a running backfill, share one cursor, so neither ends the other early.

**A rebuild locks the count tables while it empties them.** The nightly reconcile holds the backfill's cursor table for its whole recount, so a rebuild started then gives up after its tries, and says so; run it again afterwards. It waits at most 2 s for them and tries 5 times, so evaluations and agent reports never queue behind it for longer. If they stay busy it changes nothing and says so. Once it has the lock, evaluations and agent reports wait about a second at 100,000 hosts. The counting itself is in batches of 200 hosts.

**Bulk SQL writes of results must not run during a backfill or rebuild** (they can only be counted once their host has a key row; app writers are safe). The reconcile heals one that did. A backup restored with `ops/backup/restore.sh` holds the counts as they were, matching the rest of the dump, so it needs no rebuild; `check_counts` confirms it. `TRUNCATE` of the tables they are built from or kept in is refused.

## Licensing (DEC-10)

CIS Benchmarks are licensed CC BY-NC-SA 4.0, and CIS's terms for non-members restrict derivative works, reposting, and claiming a compliance level. The repository is public. So, for every rule:

- **Write everything in your own words.** Nothing is copied from a CIS document: not titles ("Ensure ..."), audit steps, rationale, impact, or remediation text. Describe the setting and how to fix it as you would to a colleague.
- **Section numbers are pointers only.** A reference names the benchmark and section, nothing more.
- **Facts, not text.** Configuration values (`PermitRootLogin no`, a file mode, a list of weak algorithm names) are technical facts about the software, not CIS text.
- **Say "CIS-aligned"**, never "CIS compliant", in the rules, the dashboard, and the docs. A spec checks the repository for the claim.
- **Review it in the PR**: each pull request that adds or changes rules records the review against DEC-10. If there is any doubt about a rule, keep it out of the repository and import it at runtime instead.

This is not legal advice; DEC-10 records the decision and its open question.
