//! sudo (FR-6.9, CIS-AUTH): what the sudoers files say of `use_pty`, `logfile` and `timestamp_timeout`, and how many of
//! their lines let somebody skip the password.
//!
//! - **Nothing of a rule is reported.** The files name accounts, hosts and commands, so a fact is a word, a number of
//!   minutes or a count, and a reason names `/etc/sudoers` or "a file it includes", with the line's number.
//! - **Source:** `/etc/sudoers` and what it includes, in sudo's own order ([`Files`]), with [`Ctx::read_sudoers`], which
//!   only this reader uses. No program is run: sudo does not start in the agent's unit (`NoNewPrivileges`).
//! - **A setting for some only** (`Defaults:NAME`, `Defaults@HOST`, `Defaults>NAME`, `Defaults!COMMAND`) is not the
//!   setting: a switch that some have off is `exceptions`, and of several timeouts the longest is reported.
//! - **Unknown is `unreadable`:** sudo drops a file it does not trust and a line it cannot parse, and goes on with the rest. So
//!   when a file or a line about a setting is one of those, or is not understood here, none of the facts is known. So it is when
//!   sudo takes rules from elsewhere too (`/etc/nsswitch.conf`, a plugin in `/etc/sudo.conf`, `/etc/sudoers-rs`).
//! - **sudo-rs** (Ubuntu 26.04's default) reads the same files. It has no log file and ignores the setting: `ignored`.
//!   It ignores `!authenticate` too, but classic sudo is installed beside it as `sudo.ws`, and obeys.
//!   A line it might refuse for another setting on it is not judged.

use std::collections::HashMap;
use std::io;

use serde_json::json;

use super::manifest::FactType;
use super::sshd_options::may_be_hidden;
use super::{Ctx, Outcome, io_reason};

const USE_PTY: &str = "sudo.use_pty";
const LOGFILE: &str = "sudo.logfile";
const TIMEOUT: &str = "sudo.timestamp_timeout";
const NOPASSWD_RULES: &str = "sudo.nopasswd_rules";
const NO_AUTHENTICATE: &str = "sudo.no_authenticate_lines";
pub const KEYS: &[(&str, FactType)] = &[
    (USE_PTY, FactType::String),
    (LOGFILE, FactType::String),
    (TIMEOUT, FactType::String),
    (NOPASSWD_RULES, FactType::Integer),
    (NO_AUTHENTICATE, FactType::Integer),
];

const SET: &str = "set";
const NOT_SET: &str = "not_set";
const OFF: &str = "off";
/// On, but a line for some users, hosts or commands switches it off.
const EXCEPTIONS: &str = "exceptions";
/// Set, and this host's sudo does not know the setting.
const IGNORED: &str = "ignored";
/// No line sets it.
const DEFAULT: &str = "default";
/// A negative timeout: the password is asked for once.
const NEVER: &str = "never";

const PROGRAM: &str = "/usr/bin/sudo";
const ALTERNATIVE: &str = "/etc/alternatives/sudo";
const SUDOERS: &str = "/etc/sudoers";
/// Which sudo-rs reads instead, when it is there.
const SUDOERS_RS: &str = "/etc/sudoers-rs";
const SUDO_CONF: &str = "/etc/sudo.conf";
const NSSWITCH: &str = "/etc/nsswitch.conf";

const MAX_FILE: u64 = 256 * 1024;
const MAX_BYTES: usize = 512 * 1024;
const MAX_FILES: usize = 256;
const MAX_ENTRIES: usize = 1024;
const MAX_DEPTH: usize = 8;
/// What both Debian's and Ubuntu's sudo and sudo-rs are built with, in minutes.
const DEFAULT_MINUTES: f64 = 15.0;

/// The settings that are looked for.
const WATCHED: &[&str] = &["use_pty", "logfile", "timestamp_timeout", "authenticate"];
/// What may stand beside one of them on a line for sudo-rs: it warns of a setting it does not know, and what then becomes of
/// the rest of the line is not known.
const KNOWN_TO_SUDO_RS: &[&str] = &[
    "use_pty",
    "timestamp_timeout",
    "env_reset",
    "mail_badpass",
    "secure_path",
];

pub fn read(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let found = judged(ctx);
    let of = |key: &'static str| {
        let (found, sudo_rs) = found.as_ref().map_err(Clone::clone)?;
        Ok(match key {
            USE_PTY => json!(found.use_pty.word()),
            LOGFILE => match found.logfile.word() {
                SET | EXCEPTIONS if *sudo_rs => json!(IGNORED),
                word => json!(word),
            },
            TIMEOUT => json!(found.timeout()),
            NOPASSWD_RULES => json!(found.nopasswd),
            _ => json!(found.no_authenticate),
        })
    };
    KEYS.iter()
        .map(|(key, _)| (*key, of(key).map_or_else(Outcome::Unreadable, Outcome::Ok)))
        .collect()
}

/// What the files say, and whether this host's sudo is sudo-rs.
fn judged(ctx: &Ctx) -> Result<(Found, bool), String> {
    let sudo_rs = is_sudo_rs(ctx)?;
    only_these_files(ctx)?;
    let mut files = Files {
        ctx,
        sudo_rs,
        read: 0,
        bytes: 0,
        found: Found::default(),
    };
    files.file(SUDOERS, 0)?;
    Ok((files.found, sudo_rs))
}

/// Which program `sudo` is: Ubuntu's alternatives lead to sudo-rs or to classic sudo.
fn is_sudo_rs(ctx: &Ctx) -> Result<bool, String> {
    let mut path = PROGRAM;
    loop {
        match ctx.link(path) {
            Ok(target) if path == PROGRAM && target == ALTERNATIVE => path = ALTERNATIVE,
            Ok(target) => {
                return match target.rsplit_once("bin/") {
                    Some((dir, "sudo")) if dir.ends_with("lib/cargo/") => Ok(true),
                    Some((_, "sudo-rs")) => Ok(true),
                    Some((_, "sudo.ws")) => Ok(false),
                    _ => Err(format!(
                        "{PROGRAM} is a link to a program this agent does not know"
                    )),
                };
            }
            // A program of its own, not a link.
            Err(e) if path == PROGRAM && e.kind() == io::ErrorKind::InvalidInput => {
                return Ok(false);
            }
            Err(e) if path == PROGRAM && e.kind() == io::ErrorKind::NotFound => {
                return Err(format!("sudo is not installed ({PROGRAM} does not exist)"));
            }
            Err(e) => return Err(io_reason(path, &e)),
        }
    }
}

/// An error when sudo has rules from somewhere else than `/etc/sudoers`.
fn only_these_files(ctx: &Ctx) -> Result<(), String> {
    match ctx.stat(SUDOERS_RS) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_reason(SUDOERS_RS, &e)),
        Ok(_) => {
            return Err(format!(
                "sudo-rs reads {SUDOERS_RS} and sudo reads {SUDOERS}: this agent judges one set of rules only"
            ));
        }
    }
    let lines = |path| match ctx.read(path, MAX_FILE) {
        Ok(bytes) => Ok(String::from_utf8_lossy(&bytes).to_ascii_lowercase()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(io_reason(path, &e)),
    };
    if lines(SUDO_CONF)?
        .lines()
        .any(|line| line.trim_start().starts_with("plugin"))
    {
        return Err(format!(
            "{SUDO_CONF} names a plugin, so sudo may take its rules from elsewhere"
        ));
    }
    let elsewhere = lines(NSSWITCH)?.lines().any(|line| {
        let line = line.split('#').next().unwrap_or_default();
        let sources = line.trim().strip_prefix("sudoers").map(str::trim_start);
        sources
            .and_then(|rest| rest.strip_prefix(':'))
            .is_some_and(|sources| sources.trim() != "files")
    });
    if elsewhere {
        return Err(format!(
            "{NSSWITCH} gives sudo rules from another source than its files"
        ));
    }
    Ok(())
}

/// A switch: the last line for everybody, and whether a line for some switches it off.
#[derive(Debug, Default)]
struct Switch {
    everybody: Option<bool>,
    off_for_some: bool,
}

impl Switch {
    fn set(&mut self, on: bool, everybody: bool) {
        if everybody {
            self.everybody = Some(on);
        } else if !on {
            self.off_for_some = true;
        }
    }

    fn word(&self) -> &'static str {
        match self.everybody {
            Some(true) if self.off_for_some => EXCEPTIONS,
            Some(true) => SET,
            Some(false) => OFF,
            None if self.off_for_some => EXCEPTIONS,
            None => NOT_SET,
        }
    }
}

#[derive(Debug, Default)]
struct Found {
    use_pty: Switch,
    logfile: Switch,
    /// In minutes; below zero for never.
    timeout: Option<f64>,
    timeouts_for_some: Vec<f64>,
    nopasswd: u32,
    no_authenticate: u32,
}

impl Found {
    /// The longest time anybody can go without giving the password again.
    fn timeout(&self) -> String {
        let longest = self
            .timeouts_for_some
            .iter()
            .chain([&self.timeout.unwrap_or(DEFAULT_MINUTES)])
            .map(|minutes| {
                if *minutes < 0.0 {
                    f64::INFINITY
                } else {
                    *minutes
                }
            })
            .fold(0.0, f64::max);
        if longest.is_infinite() {
            NEVER.to_owned()
        } else if self.timeout.is_none() && longest <= DEFAULT_MINUTES {
            DEFAULT.to_owned()
        } else {
            longest.to_string()
        }
    }
}

/// The files, read in the order in which sudo reads them: a later line wins.
struct Files<'a> {
    ctx: &'a Ctx<'a>,
    sudo_rs: bool,
    read: usize,
    bytes: usize,
    found: Found,
}

impl Files<'_> {
    fn file(&mut self, path: &str, depth: usize) -> Result<(), String> {
        self.visible(path)?;
        self.read += 1;
        if self.read > MAX_FILES || depth > MAX_DEPTH {
            return Err(format!(
                "{SUDOERS} includes more files than this agent reads"
            ));
        }
        self.trusted(path)?;
        let bytes = self
            .ctx
            .read_sudoers(path, MAX_FILE)
            .map_err(|e| problem(path, &e))?;
        self.bytes += bytes.len();
        if self.bytes > MAX_BYTES {
            return Err(format!(
                "the sudoers files hold more than {MAX_BYTES} bytes together"
            ));
        }
        for (number, line) in lines(&bytes).map_err(|number| not_understood(path, number))? {
            let bad = || not_understood(path, number);
            match line {
                Line::Include(name) => {
                    self.file(&beside(path, &name).ok_or_else(bad)?, depth + 1)?
                }
                Line::IncludeDir(name) => self.dir(&beside(path, &name).ok_or_else(bad)?, depth)?,
                Line::Defaults(text) => self.defaults(&text).ok_or_else(bad)?,
                Line::Rule(text) => self.found.nopasswd += u32::from(has_nopasswd(&text)),
            }
        }
        Ok(())
    }

    /// As sudo reads one: by name, without those that have a dot or end in `~`.
    fn dir(&mut self, path: &str, depth: usize) -> Result<(), String> {
        self.visible(path)?;
        let names = match self.ctx.list(path, MAX_ENTRIES) {
            Ok(names) => names,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(problem(path, &e)),
        };
        self.trusted(path)?;
        for name in names {
            let path = format!("{path}/{name}");
            if !name.contains('.') && !name.ends_with('~') && self.is_there(&path)? {
                self.file(&path, depth + 1)?;
            }
        }
        Ok(())
    }

    /// Whether sudo finds a file at this name of a directory. It passes over a directory and a link that leads nowhere.
    fn is_there(&self, path: &str) -> Result<bool, String> {
        match self.ctx.is_file(path) {
            Ok(file) => Ok(file),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if dead_link(self.ctx, path) {
                    Ok(false)
                } else {
                    Err(format!("{} may be hidden from this agent", name(path)))
                }
            }
            Err(e) => Err(problem(path, &e)),
        }
    }

    /// The agent's unit has a `/tmp` of its own, and more: what is not there for it may be there for sudo.
    fn visible(&self, path: &str) -> Result<(), String> {
        if may_be_hidden(self.ctx, path) {
            return Err(format!("{} may be hidden from this agent", name(path)));
        }
        Ok(())
    }

    /// sudo drops a file that others could have written.
    fn trusted(&self, path: &str) -> Result<(), String> {
        let stat = self.ctx.stat(path).map_err(|e| problem(path, &e))?;
        if stat.uid != 0 || stat.mode & 0o002 != 0 || (stat.mode & 0o020 != 0 && stat.gid != 0) {
            return Err(format!(
                "sudo does not trust {}: others than root may write to it",
                name(path)
            ));
        }
        Ok(())
    }

    fn defaults(&mut self, text: &str) -> Option<()> {
        if !WATCHED.iter().any(|name| text.contains(name)) {
            return Some(());
        }
        let everybody = text.starts_with(BLANKS);
        let text = if everybody {
            text
        } else {
            after_binding(text)?
        };
        let settings = settings(text)?;
        let watched = |setting: &Setting| WATCHED.contains(&setting.name);
        if self.sudo_rs
            && settings.iter().any(watched)
            && settings.len() > 1
            && !settings.iter().all(|s| KNOWN_TO_SUDO_RS.contains(&s.name))
        {
            return None;
        }
        for setting in settings.iter().filter(|s| watched(s)) {
            let on = !setting.negated;
            match (setting.name, setting.value) {
                ("use_pty", None) => self.found.use_pty.set(on, everybody),
                ("logfile", None) if !on => self.found.logfile.set(false, everybody),
                ("logfile", Some((path, _))) if path.starts_with('/') => {
                    self.found.logfile.set(true, everybody);
                }
                ("authenticate", None) => self.found.no_authenticate += u32::from(!on),
                ("timestamp_timeout", value) => {
                    let minutes = match value {
                        // Asks each time.
                        None if !on => 0.0,
                        // sudo-rs refuses quotes and anything below zero.
                        Some((text, quoted))
                            if !(self.sudo_rs && (quoted || text.starts_with('-'))) =>
                        {
                            minutes(text)?
                        }
                        _ => return None,
                    };
                    if everybody {
                        self.found.timeout = Some(minutes);
                    } else {
                        self.found.timeouts_for_some.push(minutes);
                    }
                }
                _ => return None,
            }
        }
        Some(())
    }
}

/// Whether nothing is behind the link at `path`, on the host too: where it leads is no place
/// that the agent cannot see. `false` also for what is no link.
fn dead_link(ctx: &Ctx, path: &str) -> bool {
    let mut path = path.to_owned();
    for _ in 0..8 {
        let Ok(target) = ctx.link(&path) else {
            return false;
        };
        let mut parts: Vec<&str> = if target.starts_with('/') {
            Vec::new()
        } else {
            path.split('/').filter(|part| !part.is_empty()).collect()
        };
        parts.pop();
        for part in target.split('/') {
            match part {
                "" | "." => {}
                ".." => drop(parts.pop()),
                part => parts.push(part),
            }
        }
        path = format!("/{}", parts.join("/"));
        if ctx.link(&path).is_err() {
            return !may_be_hidden(ctx, &path);
        }
    }
    false
}

/// How a reason names a file: one that is included can be named after an account.
fn name(path: &str) -> &str {
    if path == SUDOERS {
        SUDOERS
    } else {
        "a file that /etc/sudoers includes"
    }
}

fn problem(path: &str, error: &io::Error) -> String {
    io_reason(name(path), error)
}

fn not_understood(path: &str, line: usize) -> String {
    format!(
        "line {line} of {} is one that sudo refuses or this agent does not understand (visudo -c checks the files)",
        name(path)
    )
}

/// The path of an include in `file`: without a directory of its own it is beside it.
fn beside(file: &str, name: &str) -> Option<String> {
    // %h stands for the host's name.
    if name.is_empty() || name.contains('%') || name.split('/').any(|part| part == "..") {
        return None;
    }
    if name.starts_with('/') {
        return Some(name.trim_end_matches('/').to_owned());
    }
    let (dir, _) = file.rsplit_once('/')?;
    Some(format!("{dir}/{}", name.trim_end_matches('/')))
}

const BLANKS: [char; 2] = [' ', '\t'];

#[derive(Debug, PartialEq)]
enum Line {
    Include(String),
    IncludeDir(String),
    /// What follows the word `Defaults`.
    Defaults(String),
    /// A rule or an alias.
    Rule(String),
}

/// The lines that say something, each with its number; the number of the first that cannot be read is the error.
fn lines(bytes: &[u8]) -> Result<Vec<(usize, Line)>, usize> {
    let text = String::from_utf8_lossy(bytes);
    let mut rows = text.split('\n').enumerate();
    let mut found = Vec::new();
    while let Some((index, row)) = rows.next() {
        let number = index + 1;
        let row = row.strip_suffix('\r').unwrap_or(row);
        let start = row.trim_start_matches(BLANKS);
        if start.is_empty() {
            continue;
        }
        let directive = ["#include", "@include"]
            .iter()
            .find_map(|word| start.strip_prefix(word));
        if let Some(rest) =
            directive.filter(|rest| rest.strip_prefix("dir").unwrap_or(rest).starts_with(BLANKS))
        {
            // An indented #include is a comment to sudo, and may be none to sudo-rs.
            if start.starts_with('#') && start.len() != row.len() {
                return Err(number);
            }
            let (dir, rest) = match rest.strip_prefix("dir") {
                Some(rest) => (true, rest),
                None => (false, rest),
            };
            let name = include_name(rest).ok_or(number)?;
            found.push((
                number,
                if dir {
                    Line::IncludeDir(name)
                } else {
                    Line::Include(name)
                },
            ));
            continue;
        }
        if start.starts_with('@') {
            return Err(number);
        }
        // A user or group can be given by number: #1000.
        if start.starts_with('#') && !is_number(&start[1..]) {
            continue;
        }
        let defaults = start.strip_prefix("Defaults").is_some_and(|rest| {
            rest.is_empty() || rest.starts_with([' ', '\t', ':', '@', '>', '!', '\\'])
        });
        let mut joined = String::new();
        let mut row = start;
        let mut quoted = false;
        loop {
            let part = part(row, defaults, &mut quoted);
            joined.push_str(part.text);
            if part.doubtful && row.trim_end_matches(BLANKS).ends_with('\\') {
                return Err(number);
            }
            if !part.goes_on {
                break;
            }
            let (_, next) = rows.next().ok_or(number)?;
            let next = next.strip_suffix('\r').unwrap_or(next);
            // sudo ends a word at the end of the line.
            let in_word = |text: &str, c: Option<char>| {
                !text.is_empty() && c.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
            };
            let split =
                in_word(part.text, part.text.chars().last()) && in_word(next, next.chars().next());
            let empty = next.trim_matches(BLANKS);
            if defaults && !quoted && (split || empty.is_empty() || empty.starts_with('#')) {
                return Err(number);
            }
            if defaults && !quoted {
                joined.push(' ');
            }
            row = next;
        }
        // In sudo a string ends on its line.
        if quoted {
            if WATCHED.iter().any(|name| joined.contains(name)) {
                return Err(number);
            }
            continue;
        }
        found.push((
            number,
            match joined.strip_prefix("Defaults").filter(|_| defaults) {
                Some(rest) => Line::Defaults(rest.to_owned()),
                None => Line::Rule(joined),
            },
        ));
    }
    Ok(found)
}

struct Part<'a> {
    text: &'a str,
    /// The line ends in a backslash, so the next one belongs to it.
    goes_on: bool,
    /// There is a `#` that may start a comment or not.
    doubtful: bool,
}

/// One row without its comment. Quotes mean something in a Defaults line only: in a rule they are part of a command's
/// arguments, or around a name. There, whatever is not surely a comment is kept, since it can only add to the count.
fn part<'a>(row: &'a str, defaults: bool, quoted: &mut bool) -> Part<'a> {
    let mut doubtful = false;
    let mut odd = false;
    let end = row.trim_end_matches(BLANKS).len();
    let mut chars = row.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                if at + 1 >= end {
                    return Part {
                        text: &row[..at],
                        goes_on: true,
                        doubtful,
                    };
                }
                chars.next();
            }
            '"' if defaults => *quoted = !*quoted,
            '"' | '^' => odd = true,
            '#' if !*quoted && !is_number(&row[at + 1..]) => {
                if !odd {
                    return Part {
                        text: &row[..at],
                        goes_on: false,
                        doubtful,
                    };
                }
                doubtful = true;
            }
            _ => {}
        }
    }
    Part {
        text: row,
        goes_on: false,
        doubtful,
    }
}

fn is_number(text: &str) -> bool {
    text.strip_prefix('-')
        .unwrap_or(text)
        .starts_with(|c: char| c.is_ascii_digit())
}

/// The one name after an include: in quotes, or with its blanks escaped.
fn include_name(rest: &str) -> Option<String> {
    let rest = rest.trim_matches(BLANKS);
    let mut name = String::new();
    let (quoted, rest) = match rest.strip_prefix('"') {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    let mut chars = rest.char_indices();
    let mut after = "";
    let mut closed = !quoted;
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => name.push(chars.next()?.1),
            '"' if quoted => {
                closed = true;
                after = &rest[at + 1..];
                break;
            }
            '"' => return None,
            ' ' | '\t' if !quoted => {
                after = &rest[at..];
                break;
            }
            c if c.is_control() => return None,
            c => name.push(c),
        }
    }
    let after = after.trim_matches(BLANKS);
    (closed && (after.is_empty() || after.starts_with('#'))).then_some(name)
}

/// What follows the names in `:alice, bob !use_pty`.
fn after_binding(text: &str) -> Option<&str> {
    let mut rest = &text[1..];
    loop {
        rest = rest.trim_start_matches(BLANKS).trim_start_matches('!');
        let end = if rest.starts_with('"') {
            closing_quote(rest)? + 1
        } else {
            end_of_word(rest)
        };
        if end == 0 {
            return None;
        }
        rest = &rest[end..];
        match rest.trim_start_matches(BLANKS).strip_prefix(',') {
            Some(next) => rest = next,
            None => return rest.starts_with(BLANKS).then_some(rest),
        }
    }
}

fn closing_quote(text: &str) -> Option<usize> {
    let mut chars = text.char_indices().skip(1);
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => drop(chars.next()),
            '"' => return Some(at),
            _ => {}
        }
    }
    None
}

/// Where the word at the start ends: at a blank or a comma that is not escaped.
fn end_of_word(text: &str) -> usize {
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => drop(chars.next()),
            ' ' | '\t' | ',' => return at,
            _ => {}
        }
    }
    text.len()
}

#[derive(Debug, PartialEq)]
struct Setting<'a> {
    negated: bool,
    name: &'a str,
    /// Its text, and whether it was in quotes.
    value: Option<(&'a str, bool)>,
}

/// `!name, name=value, name += "value"`. `None` for what sudo would call a syntax error, and for a value of a watched setting that
/// is more than plain text.
fn settings(text: &str) -> Option<Vec<Setting<'_>>> {
    let mut found = Vec::new();
    let mut rest = text;
    loop {
        rest = rest.trim_start_matches(BLANKS);
        let negated = rest.strip_prefix('!');
        rest = negated.unwrap_or(rest).trim_start_matches(BLANKS);
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        let (name, after) = rest.split_at(end);
        if name.is_empty() {
            return None;
        }
        rest = after.trim_start_matches(BLANKS);
        let mut value = None;
        let list = rest.strip_prefix("+=").or_else(|| rest.strip_prefix("-="));
        if let Some(after) = list.or_else(|| rest.strip_prefix('=')) {
            let after = after.trim_start_matches(BLANKS);
            let (text, quoted, end) = if after.starts_with('"') {
                let end = closing_quote(after)?;
                (&after[1..end], true, end + 1)
            } else {
                let end = end_of_word(after);
                (&after[..end], false, end)
            };
            if negated.is_some() || text.is_empty() {
                return None;
            }
            if WATCHED.contains(&name) && (list.is_some() || text.contains(['\\', '"'])) {
                return None;
            }
            value = Some((text, quoted));
            rest = after[end..].trim_start_matches(BLANKS);
        }
        found.push(Setting {
            negated: negated.is_some(),
            name,
            value,
        });
        if rest.is_empty() {
            return Some(found);
        }
        rest = rest.strip_prefix(',')?;
    }
}

/// A number of minutes, with a fraction or without.
fn minutes(text: &str) -> Option<f64> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let plain =
        |part: &str| (1..=9).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
    let fits = match digits.split_once('.') {
        Some((whole, part)) => plain(whole) && plain(part),
        None => plain(digits),
    };
    fits.then(|| text.parse().ok())?
}

/// Whether the tag `NOPASSWD:` is anywhere in a rule. An escaped colon is part of an argument.
fn has_nopasswd(rule: &str) -> bool {
    rule.match_indices("NOPASSWD").any(|(at, word)| {
        let before = rule[..at].chars().next_back();
        let after = rule[at + word.len()..].trim_start_matches(BLANKS);
        after.starts_with(':') && !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

#[cfg(test)]
mod tests {
    use super::super::fake::{FakeHost, server_manifest_parsed};
    use super::super::{BUDGET, State, collect};
    use super::*;

    const DROP_IN: &str = "/etc/sudoers.d/x";

    fn words(host: &FakeHost) -> Vec<String> {
        let mut found = read(&Ctx::new(host, BUDGET));
        KEYS.iter()
            .map(|(key, _)| match found.remove(key).unwrap() {
                Outcome::Ok(value) => value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned),
                Outcome::Unreadable(reason) | Outcome::Unsupported(reason) => reason,
            })
            .collect()
    }

    fn debian(sudoers: &str) -> FakeHost {
        FakeHost::debian13().with_file(SUDOERS, sudoers.as_bytes())
    }

    fn ubuntu(sudoers: &str) -> FakeHost {
        FakeHost::ubuntu2604().with_file(SUDOERS, sudoers.as_bytes())
    }

    /// The one reason that all five give.
    fn why(host: &FakeHost) -> String {
        let words = words(host);
        assert!(
            words.iter().all(|word| *word == words[0]) && words[0].contains(' '),
            "{words:?}"
        );
        words[0].clone()
    }

    #[test]
    fn a_stock_image() {
        // Both images' cloud-init gives the first user a rule with NOPASSWD.
        for host in [FakeHost::captured_auth(), FakeHost::ubuntu2604()] {
            assert_eq!(words(&host), ["set", "not_set", "default", "1", "0"]);
        }
    }

    #[test]
    fn only_this_reader_opens_the_files_and_only_for_its_facts() {
        // ADR 0046: until CIS-AUTH no reader opened them.
        let reads = |host: &FakeHost| -> Vec<String> {
            let read = |e: &String| e.contains("sudoers") && e.starts_with("read");
            host.log().into_iter().filter(read).collect()
        };
        let mut manifest = server_manifest_parsed();
        let host = FakeHost::debian13();
        collect(&host, &manifest);
        assert_eq!(
            reads(&host),
            [
                "read-sudoers /etc/sudoers",
                "read-sudoers /etc/sudoers.d/90-cloud-init-users",
                "read-sudoers /etc/sudoers.d/README"
            ]
        );
        manifest.facts.retain(|fact| !fact.key.starts_with("sudo."));
        let host = FakeHost::debian13();
        let facts = collect(&host, &manifest);
        assert_eq!(facts["file:/etc/sudoers"].state(), State::Ok);
        assert_eq!(reads(&host), Vec::<String>::new());
        // Nor does it open anything that holds a credential.
        let ctx = Ctx::new(&host, BUDGET);
        for path in [
            "/etc/shadow",
            "/etc/gshadow-",
            "/etc/ssh/ssh_host_ed25519_key",
        ] {
            let error = ctx.read_sudoers(path, 1024).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{path}");
        }
    }

    #[test]
    fn random_files_say_what_cvtsudoers_says() {
        // Written by tests/fixtures/facts/sudoers/generate.py: a file, then "-> WORDS".
        let text = include_str!("../../tests/fixtures/facts/sudoers/cases");
        let (mut right, mut unreadable, mut more, mut wrong) = (0, 0, 0, Vec::new());
        for case in text.split("\n=\n").filter(|case| !case.is_empty()) {
            let (file, answer) = case.rsplit_once("-> ").unwrap();
            let mut got = words(&debian(file));
            if got[0].contains(' ') {
                unreadable += 1;
                continue;
            }
            // cvtsudoers may merge two rules, so only none and some can be compared.
            got[3] = if got[3] == "0" { "none" } else { "some" }.to_owned();
            if got.join(" ") == answer {
                right += 1;
            } else if got.join(" ").replace("some", "none") == answer {
                more += 1; // a rule too many: a comment that may be an argument
            } else {
                wrong.push(format!("{file:?}: {got:?}, not {answer}"));
            }
        }
        assert!(
            wrong.is_empty(),
            "{} of {right}: {:#?}",
            wrong.len(),
            &wrong[..wrong.len().min(8)]
        );
        assert!(
            right >= 700 && unreadable * 12 <= right && more * 30 <= right,
            "{right} right, {unreadable} unreadable, {more} with more"
        );
    }

    #[test]
    fn settings_for_everybody_and_for_some() {
        for (text, want) in [
            ("", "not_set not_set default 0 0"),
            (
                "Defaults use_pty\nDefaults !use_pty\n",
                "off not_set default 0 0",
            ),
            (
                "Defaults !use_pty\nDefaults use_pty\n",
                "set not_set default 0 0",
            ),
            (
                "Defaults use_pty\nDefaults:bob !use_pty\n",
                "exceptions not_set default 0 0",
            ),
            ("Defaults:bob use_pty\n", "not_set not_set default 0 0"),
            (
                "Defaults logfile=/a\nDefaults!/bin/ls !logfile\n",
                "not_set exceptions default 0 0",
            ),
            (
                "Defaults timestamp_timeout=5\nDefaults@h timestamp_timeout=60\n",
                "not_set not_set 60 0 0",
            ),
            (
                "Defaults timestamp_timeout=60\nDefaults timestamp_timeout=5\n",
                "not_set not_set 5 0 0",
            ),
            (
                "Defaults timestamp_timeout=5\nDefaults:bob timestamp_timeout=-1\n",
                "not_set not_set never 0 0",
            ),
            (
                "Defaults:bob timestamp_timeout=5\n",
                "not_set not_set default 0 0",
            ),
            (
                "Defaults:bob timestamp_timeout=15.5\n",
                "not_set not_set 15.5 0 0",
            ),
            ("Defaults !timestamp_timeout\n", "not_set not_set 0 0 0"),
            (
                "Defaults !authenticate, use_pty\nDefaults:bob !authenticate\nDefaults authenticate\n",
                "set not_set default 0 2",
            ),
            (
                "a ALL=NOPASSWD: ALL\nb ALL=(ALL) ALL, NOPASSWD:/x\nc ALL=PASSWD: ALL\n",
                "not_set not_set default 2 0",
            ),
        ] {
            assert_eq!(words(&debian(text)).join(" "), want, "{text:?}");
        }
    }

    #[test]
    fn includes_are_read_where_they_stand() {
        let host =
            debian("Defaults use_pty\n@includedir /etc/sudoers.d\nDefaults timestamp_timeout=5\n")
                .with_sudoers_d(&["a", "b", "c.off", "d~"])
                .with_file(
                    "/etc/sudoers.d/a",
                    b"Defaults !use_pty, timestamp_timeout=60\n@include more\n",
                )
                .with_file("/etc/sudoers.d/more", b"x ALL=NOPASSWD: ALL\n")
                .with_file("/etc/sudoers.d/b", b"Defaults logfile=/x\n")
                .with_file("/etc/sudoers.d/c.off", b"Defaults use_pty\n")
                .with_file("/etc/sudoers.d/d~", b"Defaults use_pty\n");
        assert_eq!(words(&host).join(" "), "off set 5 1 0");
        // The old spelling, a name in quotes, one with an escape, and a comment after it.
        for include in [
            "#include /etc/a b",
            "@include \"/etc/a b\" # x",
            "  @include /etc/a\\ b",
            "@include \\\n /etc/x",
        ] {
            let host = debian(&format!("{include}\n"))
                .with_file("/etc/a b", b"Defaults use_pty\n")
                .with_file("/etc/a", b"");
            let got = words(&host);
            match include {
                "#include /etc/a b" | "@include \\\n /etc/x" => assert!(
                    got[0].contains("line 1 of /etc/sudoers"),
                    "{include}: {got:?}"
                ),
                _ => assert_eq!(got[0], "set", "{include}"),
            }
        }
        // sudo goes on without a directory that is not there.
        assert_eq!(
            words(&debian("@includedir /etc/none\nDefaults use_pty\n"))[0],
            "set"
        );
    }

    #[test]
    fn a_directory_and_a_dead_link_among_the_files_are_passed_over() {
        // As sudo and sudo-rs do (scenario 317; the review of #630).
        let host = || {
            debian("@includedir /etc/sudoers.d\n")
                .with_sudoers_d(&["old", "x"])
                .with_file(DROP_IN, b"Defaults use_pty\n")
        };
        assert_eq!(
            words(&host().with_stat("/etc/sudoers.d/old", 0o755, 0, 0))[0],
            "set"
        );
        let link = |target: &str| host().with_link("/etc/sudoers.d/old", target);
        assert_eq!(words(&link("/etc/gone"))[0], "set");
        assert_eq!(words(&link("gone"))[0], "set");
        for target in ["/tmp/rules", "../../tmp/rules", "/run/credentials/x"] {
            assert_eq!(
                why(&link(target)),
                "a file that /etc/sudoers includes may be hidden from this agent",
                "{target}"
            );
        }
        assert!(why(&link("/etc/a").with_link("/etc/a", "/var/tmp/b")).contains("may be hidden"));
        // Named by itself, it is an error for sudo too.
        assert!(
            why(&debian("@include /etc/gone\n").with_link("/etc/gone", "/etc/none"))
                .contains("hidden")
        );
    }

    #[test]
    fn what_sudo_would_drop_or_this_agent_cannot_judge_is_unreadable() {
        for (text, line) in [
            ("Defaults use_pty x\n", 1),
            ("Defaults use_pty,\n", 1),
            ("Defaults use_pty=1\n", 1),
            // Allowed, and refused by sudo-rs.
            ("Defaults !!use_pty\n", 1),
            ("Defaults logfile\n", 1),
            ("Defaults logfile=relative\n", 1),
            ("Defaults timestamp_timeout=5m\n", 1),
            ("Defaults timestamp_timeout\n", 1),
            ("Defaults timestamp_timeout=1e9\n", 1),
            ("Defaults timestamp_timeout=9999999999\n", 1),
            ("Defaults timestamp_timeout+=5\n", 1),
            ("Defaults use_\\\npty\n", 1),
            ("\n\nDefaults !\\\n\nuse_pty\n", 3),
            ("Defaults badpass_message=\"use_pty\n", 1),
            ("Defaults:bob\\\n", 1),
            (" #include /etc/x\n", 1),
            ("@include /etc/%h\n", 1),
            ("@include /etc/../root/x\n", 1),
            ("@includefile /etc/x\n", 1),
            ("bob ALL=/bin/x \"a # b\\\nDefaults !use_pty\n", 1),
        ] {
            let got = why(&debian(text));
            assert_eq!(
                got,
                format!(
                    "line {line} of /etc/sudoers is one that sudo refuses or this agent does not understand (visudo -c checks the files)"
                ),
                "{text:?}"
            );
        }
        // A line about nothing that is looked for may be whatever it likes.
        assert_eq!(
            words(&debian("this is bad\nDefaults bogus x\nDefaults use_pty\n"))[0],
            "set"
        );
    }

    #[test]
    fn a_file_that_others_can_write_is_dropped_by_sudo_so_nothing_is_known() {
        let host = || {
            debian("@includedir /etc/sudoers.d\n")
                .with_sudoers_d(&["x"])
                .with_file(DROP_IN, b"Defaults use_pty\n")
        };
        assert_eq!(words(&host())[0], "set");
        for (mode, uid, gid, trusted) in [
            (0o440, 0, 0, true),
            (0o660, 0, 0, true),
            (0o660, 0, 4, false),
            (0o666, 0, 0, false),
            (0o440, 1000, 0, false),
        ] {
            let got = words(&host().with_stat(DROP_IN, mode, uid, gid));
            let want = if trusted {
                "set"
            } else {
                "sudo does not trust a file that /etc/sudoers includes: others than root may write to it"
            };
            assert_eq!(got[0], want, "{mode:o} {uid} {gid}");
        }
        let why_not = why(&host().with_stat("/etc/sudoers.d", 0o777, 0, 0));
        assert!(why_not.starts_with("sudo does not trust"), "{why_not}");
    }

    #[test]
    fn a_missing_file_a_loop_and_a_huge_tree_are_unreadable() {
        let text = |text: &str| why(&debian(text));
        assert_eq!(
            text("@include /etc/none\n"),
            "a file that /etc/sudoers includes does not exist"
        );
        assert_eq!(
            text("@include /etc/sudoers\n"),
            "/etc/sudoers includes more files than this agent reads"
        );
        assert_eq!(
            text("@include /etc/shadow\n"),
            "permission denied reading a file that /etc/sudoers includes"
        );
        assert_eq!(
            text("@includedir /tmp/rules\n"),
            "a file that /etc/sudoers includes may be hidden from this agent"
        );
        assert_eq!(
            why(&debian("@includedir /etc/gone\n").with_link("/etc/gone", "/run/x")),
            "a file that /etc/sudoers includes may be hidden from this agent"
        );
        let names: Vec<String> = (0..300).map(|n| format!("f{n}")).collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let mut host = debian("@includedir /etc/sudoers.d\n").with_sudoers_d(&names);
        for name in &names {
            host = host.with_file(&format!("/etc/sudoers.d/{name}"), b"");
        }
        assert_eq!(
            why(&host),
            "/etc/sudoers includes more files than this agent reads"
        );
        let big = format!("#{}\n", "x".repeat(200 * 1024));
        let host =
            debian(&format!("{big}@include a\n@include a\n")).with_file("/etc/a", big.as_bytes());
        assert_eq!(
            why(&host),
            "the sudoers files hold more than 524288 bytes together"
        );
        assert_eq!(
            why(&FakeHost::debian13().denying(SUDOERS)),
            "permission denied reading /etc/sudoers"
        );
        assert_eq!(
            why(&FakeHost::debian13().without_file("/usr/bin/sudo")),
            "sudo is not installed (/usr/bin/sudo does not exist)"
        );
    }

    #[test]
    fn the_shadow_file_is_never_opened_as_a_sudoers_file() {
        let host = debian("@include /etc/shadow\n").with_file("/etc/shadow", b"root:$y$secret\n");
        let reason = why(&host);
        assert!(reason.contains("permission denied"), "{reason}");
        assert!(
            !host
                .log()
                .iter()
                .any(|entry| entry.starts_with("read") && entry.contains("shadow")),
            "{:?}",
            host.log()
        );
    }

    #[test]
    fn rules_from_elsewhere_make_the_files_no_answer() {
        let stock = FakeHost::captured_auth;
        for (path, text, reason) in [
            (
                SUDOERS_RS,
                "Defaults use_pty\n",
                "sudo-rs reads /etc/sudoers-rs",
            ),
            (
                SUDO_CONF,
                "# x\nPlugin sudoers_policy sudoers.so sudoers_file=/x\n",
                "/etc/sudo.conf names a plugin",
            ),
            (
                NSSWITCH,
                "passwd: files\nsudoers: files sss\n",
                "/etc/nsswitch.conf gives sudo rules",
            ),
            (
                NSSWITCH,
                "sudoers:\tldap # x\n",
                "/etc/nsswitch.conf gives sudo rules",
            ),
        ] {
            let got = why(&stock().with_file(path, text.as_bytes()));
            assert!(got.starts_with(reason), "{got}");
        }
        for text in ["sudoers: files\n", "#sudoers: sss\n", "passwd: files sss\n"] {
            assert_eq!(
                words(&stock().with_file(NSSWITCH, text.as_bytes()))[0],
                "set",
                "{text}"
            );
        }
    }

    #[test]
    fn sudo_rs_ignores_some_settings_and_refuses_some_values() {
        assert_eq!(
            words(&ubuntu("Defaults logfile=/x\nDefaults !authenticate\n")),
            ["not_set", "ignored", "default", "0", "1"]
        );
        // Classic sudo in its place, by Ubuntu's alternatives.
        let classic = |text: &str| ubuntu(text).with_link(ALTERNATIVE, "/usr/bin/sudo.ws");
        assert_eq!(words(&classic("Defaults logfile=/x\n"))[1], "set");
        for text in [
            "Defaults timestamp_timeout=-1\n",
            "Defaults timestamp_timeout=\"8\"\n",
            // What becomes of a line with a setting it does not know is not known.
            "Defaults use_pty, logfile=/x\n",
            "Defaults use_pty, insults\n",
        ] {
            assert!(
                why(&ubuntu(text)).starts_with("line 1 of /etc/sudoers"),
                "{text}"
            );
            assert!(!words(&classic(text))[0].contains(' '), "{text}");
        }
        assert_eq!(
            words(&ubuntu(
                "Defaults env_reset, use_pty, timestamp_timeout=2.5\n"
            ))[..3],
            ["set", "not_set", "2.5"]
        );
        let other = FakeHost::ubuntu2604().with_link(ALTERNATIVE, "/usr/bin/doas");
        assert_eq!(
            why(&other),
            "/usr/bin/sudo is a link to a program this agent does not know"
        );
    }

    #[test]
    fn no_name_and_no_line_is_in_an_answer() {
        const NAME: &str = "hunter2";
        for text in [
            format!(
                "{NAME} ALL=(ALL) NOPASSWD: /bin/{NAME}\nDefaults:{NAME} !use_pty, logfile=/{NAME}\n"
            ),
            format!("Defaults:{NAME} use_pty {NAME}\n"),
            format!("@include /etc/{NAME}\n"),
            format!("@includedir /etc/{NAME}/x%h\n"),
        ] {
            for host in [
                debian(&text),
                ubuntu(&text),
                debian(&text).denying(&format!("/etc/{NAME}")),
            ] {
                assert!(
                    !words(&host).join(" ").contains(NAME),
                    "{text}: {:?}",
                    words(&host)
                );
            }
        }
    }

    #[test]
    fn a_line_made_to_be_long_is_read_quickly() {
        let start = std::time::Instant::now();
        for text in [
            format!("Defaults {}\n", "use_pty,".repeat(30_000)),
            format!("bob ALL={}\n", "NOPASSWD:".repeat(25_000)),
            "Defaults \\\n".repeat(25_000),
            format!("Defaults:{} !use_pty\n", "a,".repeat(100_000)),
            format!(
                "bob ALL={}{}x\n",
                "\\\\".repeat(60_000),
                " ".repeat(120_000)
            ),
            format!("bob ALL={}{}\n", "\\\\".repeat(60_000), " ".repeat(120_000)),
        ] {
            words(&debian(&text));
        }
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
    }
}
