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
    /// The path or pattern below `/proc/sys`, its value (`None`: taken out of the patterns), and the file.
    lines: Vec<(String, Option<String>, String)>,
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
            if let Some(at) = self.lines.iter().position(|(p, ..)| *p == path) {
                if self.lines[at].1 == value {
                    continue;
                }
                self.lines.remove(at);
            }
            self.lines.push((path, value, file.to_owned()));
        }
    }

    /// The value the files give `path`, and the file that does.
    fn value(&self, path: &str) -> Result<Option<(&str, &str)>, String> {
        let mut last = None;
        for (pattern, value, file) in &self.lines {
            if pattern == path {
                return Ok(value.as_deref().map(|value| (value, file.as_str())));
            }
            if !pattern.contains(['*', '?', '[']) {
                continue;
            }
            let fits = pattern_fits(pattern, path)
                .ok_or_else(|| format!("{file} has a pattern this agent does not read"))?;
            if let (true, Some(value)) = (fits, value) {
                last = Some((value.as_str(), file.as_str()));
            }
        }
        Ok(last)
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
    let (patterns, parts): (Vec<&str>, Vec<&str>) =
        (pattern.split('/').collect(), path.split('/').collect());
    if patterns.len() != parts.len() {
        return Some(false);
    }
    let mut unknown = false;
    for (pattern, part) in patterns.into_iter().zip(parts) {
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
