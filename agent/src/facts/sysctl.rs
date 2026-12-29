//! Kernel settings (FR-6.9, CIS-KERNEL): `sysctl.<name>`, the running value of each setting of [`KEYS`], and
//! `sysctl_files.differences`, the ones whose running value is not what the `sysctl.d` files set.
//!
//! - **Running values** come from `/proc/sys`, one number a file. `net.*` settings belong to a network
//!   namespace: the agent's unit has none of its own, so they are the host's. The agent's unit makes `/proc/sys`
//!   read-only, not hidden. A file that is missing or is not a number makes its fact `unreadable`.
//! - **IPv6 settings** are strings, because one answer is not a number: `not_present`, where the kernel has no
//!   IPv6 at all (`ipv6.disable=1` on its command line). That takes three signs: `/proc/sys/net` lists `ipv4` and
//!   no `ipv6`, and `/proc/net/if_inet6` does not exist. One missing file is `unreadable`.
//! - **The files** are read as `systemd-sysctl` reads them at boot ([`Configured`]). A setting that no file
//!   names has no configured value, and is no difference. What sets one later (ufw from `/etc/ufw/sysctl.conf`,
//!   Docker, somebody by hand) is not looked for: it shows as the difference.
//!
//! Rules judge the running value.
//!
//! An interface's own value (`net.ipv4.conf.eth0.*`) is not read: `all` and `default` are not all there is to it
//! (`docs/operations/cis-rules.md`, "Kernel settings and modules").

use std::collections::HashMap;
use std::io;

use serde_json::json;

use super::manifest::FactType;
use super::{Ctx, Outcome, drop_ins, io_reason};

const DIFFERENCES: &str = "sysctl_files.differences";
const PREFIX: &str = "sysctl.";
const PROC_SYS: &str = "/proc/sys";
const NET: &str = "/proc/sys/net";
const IPV6_ADDRESSES: &str = "/proc/net/if_inet6";
const NOT_PRESENT: &str = "not_present";

/// Where `systemd-sysctl` looks (sysctl.d(5)). It reads no `/etc/sysctl.conf`.
const DIRS: &[&str] = &[
    "/etc/sysctl.d",
    "/run/sysctl.d",
    "/usr/local/lib/sysctl.d",
    "/usr/lib/sysctl.d",
];

pub const KEYS: &[(&str, FactType)] = &[
    ("sysctl.fs.protected_hardlinks", FactType::Integer),
    ("sysctl.fs.protected_symlinks", FactType::Integer),
    ("sysctl.fs.suid_dumpable", FactType::Integer),
    ("sysctl.kernel.dmesg_restrict", FactType::Integer),
    ("sysctl.kernel.kptr_restrict", FactType::Integer),
    ("sysctl.kernel.randomize_va_space", FactType::Integer),
    ("sysctl.kernel.yama.ptrace_scope", FactType::Integer),
    (
        "sysctl.net.ipv4.conf.all.accept_redirects",
        FactType::Integer,
    ),
    (
        "sysctl.net.ipv4.conf.all.accept_source_route",
        FactType::Integer,
    ),
    ("sysctl.net.ipv4.conf.all.forwarding", FactType::Integer),
    ("sysctl.net.ipv4.conf.all.log_martians", FactType::Integer),
    ("sysctl.net.ipv4.conf.all.rp_filter", FactType::Integer),
    (
        "sysctl.net.ipv4.conf.all.secure_redirects",
        FactType::Integer,
    ),
    ("sysctl.net.ipv4.conf.all.send_redirects", FactType::Integer),
    (
        "sysctl.net.ipv4.conf.default.accept_redirects",
        FactType::Integer,
    ),
    (
        "sysctl.net.ipv4.conf.default.accept_source_route",
        FactType::Integer,
    ),
    ("sysctl.net.ipv4.conf.default.forwarding", FactType::Integer),
    (
        "sysctl.net.ipv4.conf.default.log_martians",
        FactType::Integer,
    ),
    ("sysctl.net.ipv4.conf.default.rp_filter", FactType::Integer),
    (
        "sysctl.net.ipv4.conf.default.secure_redirects",
        FactType::Integer,
    ),
    (
        "sysctl.net.ipv4.conf.default.send_redirects",
        FactType::Integer,
    ),
    (
        "sysctl.net.ipv4.icmp_echo_ignore_broadcasts",
        FactType::Integer,
    ),
    (
        "sysctl.net.ipv4.icmp_ignore_bogus_error_responses",
        FactType::Integer,
    ),
    ("sysctl.net.ipv4.ip_forward", FactType::Integer),
    ("sysctl.net.ipv4.tcp_syncookies", FactType::Integer),
    ("sysctl.net.ipv6.conf.all.accept_ra", FactType::String),
    (
        "sysctl.net.ipv6.conf.all.accept_redirects",
        FactType::String,
    ),
    (
        "sysctl.net.ipv6.conf.all.accept_source_route",
        FactType::String,
    ),
    ("sysctl.net.ipv6.conf.all.forwarding", FactType::String),
    ("sysctl.net.ipv6.conf.default.accept_ra", FactType::String),
    (
        "sysctl.net.ipv6.conf.default.accept_redirects",
        FactType::String,
    ),
    (
        "sysctl.net.ipv6.conf.default.accept_source_route",
        FactType::String,
    ),
    ("sysctl.net.ipv6.conf.default.forwarding", FactType::String),
    (DIFFERENCES, FactType::StringList),
];

/// A setting's running value.
enum Running {
    Value(i64),
    NotPresent,
}

pub fn read(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let settings = KEYS
        .iter()
        .filter_map(|(key, ty)| Some((*key, key.strip_prefix(PREFIX)?, ty)));
    let mut outcomes = HashMap::new();
    let mut running = Vec::new();
    for (key, name, ty) in settings {
        let outcome = match value(ctx, name) {
            Ok(Running::Value(value)) => {
                running.push((name, value));
                Outcome::Ok(match ty {
                    FactType::String => json!(value.to_string()),
                    _ => json!(value),
                })
            }
            Ok(Running::NotPresent) => Outcome::Ok(json!(NOT_PRESENT)),
            Err(reason) => Outcome::Unreadable(reason),
        };
        outcomes.insert(key, outcome);
    }
    let differences = Configured::read(ctx).and_then(|files| files.differences(&running));
    outcomes.insert(
        DIFFERENCES,
        match differences {
            Ok(found) => Outcome::Ok(json!(found)),
            Err(reason) => Outcome::Unreadable(reason),
        },
    );
    outcomes
}

/// A setting's path below `/proc/sys`: `net/ipv4/ip_forward`.
fn relative(name: &str) -> String {
    name.replace('.', "/")
}

fn value(ctx: &Ctx, name: &str) -> Result<Running, String> {
    let path = format!("{PROC_SYS}/{}", relative(name));
    match ctx.read(&path, 4096) {
        Ok(bytes) => std::str::from_utf8(&bytes)
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .map(Running::Value)
            .ok_or_else(|| format!("{path} does not hold one number")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if name.starts_with("net.ipv6.") && no_ipv6(ctx) {
                Ok(Running::NotPresent)
            } else {
                Err(io_reason(&path, &e))
            }
        }
        Err(e) => Err(io_reason(&path, &e)),
    }
}

/// Whether the kernel runs without IPv6. Anything but all three signs is a no.
fn no_ipv6(ctx: &Ctx) -> bool {
    let listed = |names: &[String], name: &str| names.iter().any(|n| n == name);
    ctx.list(NET, 256)
        .is_ok_and(|names| listed(&names, "ipv4") && !listed(&names, "ipv6"))
        && ctx
            .stat(IPV6_ADDRESSES)
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

/// What the `sysctl.d` files set, as `systemd-sysctl` 255 to 259 applies it:
///
/// - `name = value` a line, `#` and `;` lines are comments, a `-` before the name only hides an error;
/// - the first `.` or `/` in a name says which of the two separates its parts;
/// - the last value of a name wins, and the one it replaces loses its place among the patterns;
/// - a name may be a pattern (`net.ipv4.conf.*.rp_filter`): it sets what no line names in full, the last
///   pattern winning;
/// - `-name` alone takes the name out of every pattern.
#[derive(Default)]
struct Configured {
    /// By name in full, and by pattern: the path below `/proc/sys`.
    names: HashMap<String, Setting>,
    patterns: HashMap<String, Setting>,
    files: Vec<String>,
    lines: usize,
}

struct Setting {
    /// `None`: taken out of the patterns.
    value: Option<String>,
    /// Which of `files`.
    file: usize,
    /// Its place among all lines.
    line: usize,
}

impl Configured {
    fn read(ctx: &Ctx) -> Result<Self, String> {
        let mut all = Self::default();
        for file in drop_ins::read(ctx, DIRS)? {
            all.add(&file.path, &file.text);
        }
        Ok(all)
    }

    fn add(&mut self, file: &str, text: &str) {
        self.files.push(file.to_owned());
        for line in text.lines().map(str::trim) {
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            let (name, value) = match line.split_once('=') {
                Some((name, value)) => (
                    name.strip_prefix('-').unwrap_or(name),
                    Some(value.trim().to_owned()),
                ),
                None => match line.strip_prefix('-') {
                    Some(name) => (name, None),
                    None => continue, // not an assignment, and systemd-sysctl ignores it
                },
            };
            let path = path_of(name.trim());
            let known = if path.contains(['*', '?', '[']) {
                &mut self.patterns
            } else {
                &mut self.names
            };
            // The same value again keeps its place.
            if known.get(&path).is_some_and(|known| known.value == value) {
                continue;
            }
            self.lines += 1;
            let setting = Setting {
                value,
                file: self.files.len() - 1,
                line: self.lines,
            };
            known.insert(path, setting);
        }
    }

    /// The value the files give `path`, and the file that does.
    fn value(&self, path: &str) -> Result<Option<(&str, &str)>, String> {
        if let Some(setting) = self.names.get(path) {
            return Ok(self.given(setting));
        }
        let mut last: Option<&Setting> = None;
        // The first in the files, so the reason is the same in every report.
        let mut unknown: Option<&Setting> = None;
        for (pattern, setting) in &self.patterns {
            match pattern_fits(pattern, path) {
                Some(false) => {}
                Some(true) if setting.value.is_none() => {}
                Some(true) => last = last.into_iter().chain([setting]).max_by_key(|s| s.line),
                None => unknown = unknown.into_iter().chain([setting]).min_by_key(|s| s.line),
            }
        }
        if let Some(setting) = unknown {
            let file = &self.files[setting.file];
            return Err(format!("{file} has a pattern this agent does not read"));
        }
        Ok(last.and_then(|setting| self.given(setting)))
    }

    fn given<'a>(&'a self, setting: &'a Setting) -> Option<(&'a str, &'a str)> {
        let value = setting.value.as_deref()?;
        Some((value, &self.files[setting.file]))
    }

    fn differences(&self, running: &[(&str, i64)]) -> Result<Vec<String>, String> {
        let mut found = Vec::new();
        for (name, now) in running {
            let Some((text, file)) = self.value(&relative(name))? else {
                continue;
            };
            match number(text) {
                Some(value) if value == *now => {}
                Some(value) => {
                    found.push(format!("{name}: running {now}, set to {value} in {file}"));
                }
                None => found.push(format!(
                    "{name}: running {now}, set to something that is not a number in {file}"
                )),
            }
        }
        Ok(found)
    }
}

/// `sysctl.d`'s way to write a name, as the path: `net.ipv4.conf.eth0/1.x` is `net/ipv4/conf/eth0.1/x`.
fn path_of(name: &str) -> String {
    if name
        .find(['.', '/'])
        .is_none_or(|at| name[at..].starts_with('/'))
    {
        return name.to_owned();
    }
    name.chars()
        .map(|c| match c {
            '.' => '/',
            '/' => '.',
            c => c,
        })
        .collect()
}

/// glob(3): a `*` does not cross a `/`.
fn pattern_fits(pattern: &str, path: &str) -> Option<bool> {
    if pattern.split('/').count() != path.split('/').count() {
        return Some(false);
    }
    let mut unknown = false;
    for (pattern, part) in pattern.split('/').zip(path.split('/')) {
        match drop_ins::fits(pattern, part) {
            Some(false) => return Some(false),
            Some(true) => {}
            None => unknown = true,
        }
    }
    (!unknown).then_some(true)
}

/// A number as the kernel takes it from a write: decimal, `0x` or octal, up to the first white space.
fn number(text: &str) -> Option<i64> {
    let word = text.split_whitespace().next()?;
    let (sign, digits) = match word.strip_prefix('-') {
        Some(digits) => (-1, digits),
        None => (1, word),
    };
    if !digits.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let hexadecimal = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"));
    let value = match (hexadecimal, digits.strip_prefix('0')) {
        (Some(digits), _) => i64::from_str_radix(digits, 16),
        (None, Some(digits)) if !digits.is_empty() => i64::from_str_radix(digits, 8),
        _ => digits.parse(),
    };
    value.ok().map(|value| sign * value)
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::super::fake::{FakeHost, server_manifest_parsed};
    use super::super::{Fact, State, collect};
    use super::*;

    const FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";

    fn facts(host: &FakeHost) -> std::collections::BTreeMap<String, Fact> {
        collect(host, &server_manifest_parsed())
    }

    fn configured(files: &[(&str, &str)]) -> Configured {
        let mut all = Configured::default();
        for (name, text) in files {
            all.add(name, text);
        }
        all
    }

    /// What `files` give `net.ipv4.conf.<which>.log_martians`.
    fn martians<'a>(files: &'a Configured, which: &str) -> Option<&'a str> {
        let path = format!("net/ipv4/conf/{which}/log_martians");
        files.value(&path).unwrap().map(|(value, _)| value)
    }

    #[test]
    fn every_setting_is_the_number_in_its_own_file() {
        // A number of its own for each, so none is read from another's file.
        let names: Vec<_> = KEYS
            .iter()
            .filter_map(|(key, ty)| Some((key, key.strip_prefix(PREFIX)?, ty)))
            .collect();
        assert_eq!(names.len(), 33);
        let mut host = FakeHost::debian13();
        for (n, (_, name, _)) in names.iter().enumerate() {
            let path = format!("/proc/sys/{}", name.replace('.', "/"));
            host = host.with_file(&path, format!("{n}\n").as_bytes());
        }
        let facts = facts(&host);
        for (n, (key, name, ty)) in names.into_iter().enumerate() {
            let expected = match ty {
                FactType::String => json!(n.to_string()),
                _ => json!(n),
            };
            assert_eq!(facts[*key], Fact::Ok(expected), "{key}");
            assert_eq!(*ty == FactType::String, name.starts_with("net.ipv6."));
        }
    }

    #[test]
    fn what_is_not_one_number_or_cannot_be_read_is_unreadable() {
        let fact = |host: FakeHost| facts(&host)["sysctl.net.ipv4.ip_forward"].clone();
        for text in ["", "\n", "1 0\n", "on\n", "0x1\n", "99999999999999999999\n"] {
            let fact = fact(FakeHost::debian13().with_file(FORWARD, text.as_bytes()));
            assert_eq!(
                fact.reason(),
                Some("/proc/sys/net/ipv4/ip_forward does not hold one number"),
                "{text:?}"
            );
        }
        // Outside the manifest's limits.
        let large = fact(FakeHost::debian13().with_file(FORWARD, b"4294967296\n"));
        assert_eq!(large.state(), State::Unreadable);
        assert_eq!(
            fact(FakeHost::debian13().without_file(FORWARD)).reason(),
            Some("/proc/sys/net/ipv4/ip_forward does not exist")
        );
        assert_eq!(
            fact(FakeHost::debian13().denying(FORWARD)).reason(),
            Some("permission denied reading /proc/sys/net/ipv4/ip_forward")
        );
    }

    #[test]
    fn an_ipv6_setting_is_not_present_only_where_the_kernel_has_no_ipv6() {
        const KEY: &str = "sysctl.net.ipv6.conf.all.accept_ra";
        let without = || {
            let mut host = FakeHost::debian13().without_file(IPV6_ADDRESSES);
            for (key, _) in KEYS {
                if let Some(name) = key.strip_prefix("sysctl.net.ipv6.") {
                    let path = format!("/proc/sys/net/ipv6/{}", name.replace('.', "/"));
                    host = host.without_file(&path);
                }
            }
            host.with_dir(NET, &["core", "ipv4", "unix"])
        };
        let off = facts(&without());
        for (key, _) in KEYS {
            if key.starts_with("sysctl.net.ipv6.") {
                assert_eq!(off[*key], Fact::Ok(json!("not_present")), "{key}");
            }
        }
        // One sign missing, or not to be read: the setting is not known.
        for host in [
            without().with_file(IPV6_ADDRESSES, b""),
            without().denying(IPV6_ADDRESSES),
            without().with_dir(NET, &["core", "ipv4", "ipv6"]),
            without().with_dir(NET, &["core"]),
            without().denying(NET),
        ] {
            assert_eq!(
                facts(&host)[KEY].reason(),
                Some("/proc/sys/net/ipv6/conf/all/accept_ra does not exist")
            );
        }
        // An IPv4 setting is never absent.
        let host = without().without_file(FORWARD);
        assert_eq!(
            facts(&host)["sysctl.net.ipv4.ip_forward"].state(),
            State::Unreadable
        );
    }

    // What systemd-sysctl 255 did with the same files in a network namespace of their own, 2026-12-27.
    #[test]
    fn the_files_are_applied_as_systemd_sysctl_applies_them() {
        let named = "net.ipv4.conf.all.log_martians = 3\nnet.ipv4.conf.*.log_martians = 5";
        for (files, all, default, lo) in [
            (vec![("a", named)], Some("3"), Some("5"), Some("5")),
            (
                vec![(
                    "a",
                    "-net.ipv4.conf.all.log_martians\nnet.ipv4.conf.*.log_martians = 5",
                )],
                None,
                Some("5"),
                Some("5"),
            ),
            // A pattern given again with another value goes last; with the same value it keeps its place.
            (
                vec![(
                    "a",
                    "net.ipv4.conf.*.log_martians = 5\nnet.ipv4.conf.*.log_martians=6\nnet.ipv4.conf.d*.log_martians=7\nnet.ipv4.conf.*.log_martians=6",
                )],
                Some("6"),
                Some("7"),
                Some("6"),
            ),
            // A later file wins, and an exclusion takes back a value.
            (
                vec![
                    ("a", "net.ipv4.conf.all.log_martians=4"),
                    ("b", "net/ipv4/conf/all/log_martians=8"),
                ],
                Some("8"),
                None,
                None,
            ),
            (
                vec![(
                    "a",
                    "net.ipv4.conf.all.log_martians=3\n-net.ipv4.conf.all.log_martians\nnet.ipv4.conf.*.log_martians=5",
                )],
                None,
                Some("5"),
                Some("5"),
            ),
            // A minus with a value only hides an error; a name alone is no line.
            (
                vec![(
                    "a",
                    " # x\n;y\n-net.ipv4.conf.all.log_martians=3\nnet.ipv4.conf.all.log_martians",
                )],
                Some("3"),
                None,
                None,
            ),
        ] {
            let read = configured(&files);
            assert_eq!(martians(&read, "all"), all, "{files:?}");
            assert_eq!(martians(&read, "default"), default, "{files:?}");
            assert_eq!(martians(&read, "lo"), lo, "{files:?}");
        }
    }

    /// The most the reader takes, of lines that cost the most: names of their own, and patterns that all fit in part.
    /// `cargo test --release facts::sysctl -- --ignored --nocapture` prints the times.
    #[test]
    #[ignore = "a measurement: run it in a release build"]
    fn the_largest_files_take_little_time() {
        let fill = |line: &dyn Fn(usize) -> String| {
            let mut text = String::new();
            for n in 0.. {
                let line = line(n);
                if text.len() + line.len() > 512 * 1024 {
                    break;
                }
                text.push_str(&line);
            }
            text
        };
        let running: Vec<(&str, i64)> = KEYS
            .iter()
            .filter_map(|(key, _)| Some((key.strip_prefix(PREFIX)?, 0)))
            .collect();
        for (what, text) in [
            ("names", fill(&|n| format!("{n:x}=1\n"))),
            ("patterns", fill(&|n| format!("*.*.*.*.*{n:x}=1\n"))),
            ("stars", fill(&|n| format!("*.*.*.*.*s*s*s*{n:x}=1\n"))),
        ] {
            let started = std::time::Instant::now();
            configured(&[("a", &text)]).differences(&running).unwrap();
            println!("{what}: {:?}", started.elapsed());
            assert!(started.elapsed().as_secs() < 5, "{what}");
        }
    }

    #[test]
    fn numbers_as_the_kernel_takes_them() {
        for (text, value) in [
            ("1", Some(1)),
            ("0x01b6", Some(438)),
            ("010", Some(8)),
            ("0", Some(0)),
            ("-1", Some(-1)),
            ("4 # note", Some(4)),
            ("", None),
            ("on", None),
            ("--1", None),
            ("+1", None),
            ("1x", None),
        ] {
            assert_eq!(number(text), value, "{text}");
        }
    }

    #[test]
    fn a_running_value_that_is_not_the_files_is_named_with_the_file() {
        let differences = |host: FakeHost| facts(&host)["sysctl_files.differences"].clone();
        let host = |text: &str| {
            FakeHost::debian13()
                .with_dir("/etc/sysctl.d", &["99-local.conf"])
                .with_file("/etc/sysctl.d/99-local.conf", text.as_bytes())
                .with_file(FORWARD, b"1\n")
        };
        assert_eq!(
            differences(host("net.ipv4.ip_forward = 1\n")),
            Fact::Ok(json!([]))
        );
        assert_eq!(
            differences(host(
                "net.ipv4.ip_forward = 0\nkernel.randomize_va_space = full\nvm.swappiness = 200\n"
            )),
            Fact::Ok(json!([
                "kernel.randomize_va_space: running 2, set to something that is not a number in /etc/sysctl.d/99-local.conf",
                "net.ipv4.ip_forward: running 1, set to 0 in /etc/sysctl.d/99-local.conf",
            ]))
        );
        // A setting that cannot be read has no running value to compare.
        let unread = host("net.ipv4.ip_forward = 0\n").without_file(FORWARD);
        assert_eq!(differences(unread), Fact::Ok(json!([])));
        // A file that cannot be read could set anything.
        let denied = host("").denying("/etc/sysctl.d/99-local.conf");
        assert_eq!(
            differences(denied).reason(),
            Some("permission denied reading /etc/sysctl.d/99-local.conf")
        );
        assert_eq!(
            differences(host("net.ipv4.ip_f[o]rward = 0\n")).reason(),
            Some("/etc/sysctl.d/99-local.conf has a pattern this agent does not read")
        );
        assert_eq!(
            differences(host("net.core.[a-z]*_max = 0\n")),
            Fact::Ok(Value::Array(Vec::new()))
        );
    }

    #[test]
    fn the_running_values_do_not_depend_on_the_files() {
        let host = FakeHost::debian13()
            .with_file(FORWARD, b"1\n")
            .denying("/etc/sysctl.d");
        let facts = facts(&host);
        assert_eq!(facts["sysctl.net.ipv4.ip_forward"], Fact::Ok(json!(1)));
        assert_eq!(facts[DIFFERENCES].state(), State::Unreadable);
    }
}
