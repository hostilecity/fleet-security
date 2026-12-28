//! Account lockout and password rules in PAM (FR-6.9, CIS-AUTH): `pam_faillock`, `pam_pwhistory` and `pam_unix` as
//! `/etc/pam.d/common-auth` and `/etc/pam.d/common-password` use them, with the options in effect.
//!
//! - **Only these two stacks.** Debian and Ubuntu write them with `pam-auth-update`, and every packaged service includes
//!   them. A service whose own file does not is not looked at, nor what stands around the include.
//! - **`state` says whether the module does its work there,** not whether a line names it: `enforced`,
//!   `not_enforced` or `not_used`. Every path through the stack is followed ([`super::pam_stack`]). For what each answer
//!   rests on see [`lockout`] and [`history`].
//! - **Options** come from `/etc/security/faillock.conf` or `pwhistory.conf`, and an option on the line wins. Lines of the
//!   same module that differ in an option make that fact `unreadable`: with `deny=3` on one line of `pam_faillock` and 10 on the
//!   other, the failures stop being counted before anybody is locked out.
//! - **Without the module** an option is `not_used`, which is a value and not a reason: the host is known to have none.
//! - Nothing here reads a password, a hash, `/etc/security/opasswd` or the failure records.

use std::collections::{BTreeSet, HashMap};
use std::io;

use serde_json::json;

use super::manifest::FactType;
use super::pam_stack::{
    self, AUTH_ERR, AUTHTOK_ERR, Answer, IGNORE, Kind, MAXTRIES, Module, SUCCESS, Stack,
};
use super::sshd_options::may_be_hidden;
use super::{Ctx, Outcome, io_reason};

const AUTH: &str = "common-auth";
const PASSWORD: &str = "common-password";
const FAILLOCK: &str = "pam_faillock.so";
const PWHISTORY: &str = "pam_pwhistory.so";
const UNIX: &str = "pam_unix.so";
const FAILLOCK_CONF: &str = "/etc/security/faillock.conf";
const PWHISTORY_CONF: &str = "/etc/security/pwhistory.conf";
const LOGIN_DEFS: &str = "/etc/login.defs";
const MAX_FILE: u64 = 256 * 1024;
/// libpam reads a file of options in pieces of this size.
const MAX_LINE: usize = 1000;

pub const KEYS: &[&str] = &[
    "pam.faillock.state",
    "pam.faillock.deny",
    "pam.faillock.unlock_time",
    "pam.faillock.root_unlock_time",
    "pam.pwhistory.state",
    "pam.pwhistory.remember",
    "pam.pwhistory.enforce_for_root",
    "pam.pwhistory.use_authtok",
    "pam.unix.nullok",
    "pam.unix.hash",
    "pam.unix.remember",
    "pam.unix.use_authtok",
];

const ENFORCED: &str = "enforced";
const NOT_ENFORCED: &str = "not_enforced";
const NOT_USED: &str = "not_used";
const SET: &str = "set";
const NOT_SET: &str = "not_set";
/// Until an administrator unlocks the account.
const NEVER: &str = "never";
/// The longest time `pam_faillock` takes, in seconds. It ignores a longer one and keeps what it had.
const MAX_SECONDS: u32 = 604_800;
/// Nobody fails so often within the interval, and the module's own counter is not much longer (16 bits).
const MAX_DENY: u32 = 1000;
/// Failures further apart than `fail_interval` are not added up. `pam_unix` waits about two seconds after each, so a shorter interval
/// than this lets somebody go on for ever.
const MIN_INTERVAL: u32 = 60;
/// Where the module keeps the failures unless `dir` says otherwise.
const FAILURES: &str = "/var/run/faillock";
const OLD_PASSWORDS: &str = "/etc/security/opasswd";
/// What has to be the same on every line of `pam_faillock`: together they count and look.
const SHARED: &[&str] = &[
    "deny",
    "fail_interval",
    "unlock_time",
    "dir",
    "admin_group",
    "local_users_only",
];
/// Modules whose success means that they checked who somebody is. Success of any other one (`pam_env`, `pam_succeed_if`, one not known
/// here) is no login.
const LOGINS: &[&str] = &[
    "pam_duo.so",
    "pam_fprintd.so",
    "pam_google_authenticator.so",
    "pam_krb5.so",
    "pam_ldap.so",
    "pam_oath.so",
    "pam_pkcs11.so",
    "pam_radius_auth.so",
    "pam_rootok.so",
    "pam_sss.so",
    "pam_systemd_home.so",
    "pam_u2f.so",
    "pam_winbind.so",
    "pam_yubico.so",
];
/// The lockout leaves root out.
const EXEMPT: &str = "exempt";

pub fn keys() -> impl Iterator<Item = (&'static str, FactType)> {
    KEYS.iter().map(|key| (*key, FactType::String))
}

pub fn read(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let auth = pam_stack::load(ctx, AUTH, Kind::Auth);
    let password = pam_stack::load(ctx, PASSWORD, Kind::Password);
    let faillock = auth.as_ref().map_err(Clone::clone).and_then(|stack| {
        Options::of(ctx, stack, FAILLOCK, FAILLOCK_CONF).map(|options| (stack, options))
    });
    let pwhistory = password.as_ref().map_err(Clone::clone).and_then(|stack| {
        Options::of(ctx, stack, PWHISTORY, PWHISTORY_CONF).map(|options| (stack, options))
    });
    KEYS.iter()
        .map(|key| {
            let word = match key.split('.').nth(1) {
                Some("faillock") => faillock
                    .as_ref()
                    .map_err(Clone::clone)
                    .and_then(|(stack, options)| faillock_word(ctx, key, stack, options)),
                Some("pwhistory") => pwhistory
                    .as_ref()
                    .map_err(Clone::clone)
                    .and_then(|(stack, options)| pwhistory_word(key, stack, options)),
                _ => unix_word(ctx, key, &auth, &password),
            };
            (
                *key,
                word.map_or_else(Outcome::Unreadable, |word| Outcome::Ok(json!(word))),
            )
        })
        .collect()
}

type Set = HashMap<String, Option<String>>;

/// The options of each line of one module: those of its file, then its own.
struct Options {
    module: &'static str,
    lines: Vec<Set>,
}

impl Options {
    fn of(ctx: &Ctx, stack: &Stack, module: &'static str, file: &str) -> Result<Self, String> {
        let used: Vec<&Module> = lines_of(stack, module).collect();
        if used.is_empty() {
            return Ok(Self {
                module,
                lines: Vec::new(),
            });
        }
        if used
            .iter()
            .any(|line| line.args.iter().any(|arg| arg.starts_with("conf=")))
        {
            return Err(format!(
                "{module} is given a conf= file, which this agent does not follow"
            ));
        }
        let bytes = ctx.read(file, MAX_FILE).map_err(|e| io_reason(file, &e))?;
        let shared = conf(&bytes)
            .map_err(|n| format!("{file} line {n} is not a setting this agent understands"))?;
        let lines = used
            .iter()
            .map(|line| {
                let mut options = shared.clone();
                options.extend(line.args.iter().map(|arg| match arg.split_once('=') {
                    Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
                    None => (arg.clone(), None),
                }));
                options
            })
            .collect();
        Ok(Self { module, lines })
    }

    /// The one answer that every line gives.
    fn agreed(
        &self,
        what: &str,
        of: impl Fn(&Set) -> Result<String, String>,
    ) -> Result<String, String> {
        let words: BTreeSet<String> = self.lines.iter().map(of).collect::<Result<_, _>>()?;
        let mut words = words.into_iter();
        match (words.next(), words.next()) {
            (None, _) => Ok(NOT_USED.to_owned()),
            (Some(word), None) => Ok(word),
            _ => Err(format!(
                "the lines of {} do not agree on {what}",
                self.module
            )),
        }
    }

    /// A whole number, or `default` when it is not set.
    fn number(&self, line: &Set, name: &str, default: u32) -> Result<u32, String> {
        match line.get(name) {
            None => Ok(default),
            Some(value) => value
                .as_deref()
                .filter(|v| (1..=9).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse().ok())
                .ok_or_else(|| format!("{name} of {} is not a whole number", self.module)),
        }
    }

    /// Seconds, or `never`, which is also what 0 means.
    fn seconds(&self, line: &Set, name: &str, default: &str) -> Result<String, String> {
        match line.get(name) {
            None => Ok(default.to_owned()),
            Some(Some(value)) if value == NEVER => Ok(NEVER.to_owned()),
            Some(_) => self.time(line, name, 0).map(|n| match n {
                0 => NEVER.to_owned(),
                n => n.to_string(),
            }),
        }
    }

    /// A time that the module takes.
    fn time(&self, line: &Set, name: &str, default: u32) -> Result<u32, String> {
        let seconds = self.number(line, name, default)?;
        if seconds > MAX_SECONDS {
            return Err(format!(
                "{name} of {} is over {MAX_SECONDS}, so the module ignores it",
                self.module
            ));
        }
        Ok(seconds)
    }

    /// Whether every line has the same of these.
    fn same(&self, names: &[&str]) -> bool {
        self.lines.windows(2).all(|pair| {
            names
                .iter()
                .all(|name| pair[0].get(*name) == pair[1].get(*name))
        })
    }

    fn flag(&self, name: &str) -> Result<String, String> {
        self.agreed(name, |line| {
            Ok(if line.contains_key(name) {
                SET
            } else {
                NOT_SET
            }
            .to_owned())
        })
    }
}

fn lines_of<'a>(stack: &'a Stack, module: &'a str) -> impl Iterator<Item = &'a Module> {
    stack.modules().filter(move |line| line.name == module)
}

/// `name = value` and `name` lines; `#` starts a comment, and the last line for a name wins. The number of a line that says
/// something else is the error.
fn conf(bytes: &[u8]) -> Result<Set, usize> {
    let mut found = HashMap::new();
    for (index, line) in bytes.split(|b| *b == b'\n').enumerate() {
        let number = index + 1;
        if line.len() > MAX_LINE {
            return Err(number);
        }
        let line = String::from_utf8_lossy(line);
        let line = line
            .split('#')
            .next()
            .unwrap_or_default()
            .trim_matches([' ', '\t']);
        if line.is_empty() {
            continue;
        }
        let end = line.find(['=', ' ', '\t']).unwrap_or(line.len());
        let (name, rest) = line.split_at(end);
        let rest = rest.trim_start_matches([' ', '\t']);
        let assigned = rest.strip_prefix('=');
        let value = assigned.unwrap_or(rest).trim_start_matches([' ', '\t']);
        let plain = |text: &str| text.bytes().all(|b| b.is_ascii_graphic() && b != b'=');
        if name.is_empty()
            || !plain(name)
            || !plain(value)
            || (assigned.is_some() && value.is_empty())
        {
            return Err(number);
        }
        found.insert(
            name.to_owned(),
            (!value.is_empty()).then(|| value.to_owned()),
        );
    }
    Ok(found)
}

fn faillock_word(ctx: &Ctx, key: &str, stack: &Stack, options: &Options) -> Result<String, String> {
    let unlock = |line: &Set| options.seconds(line, "unlock_time", "600");
    // root_unlock_time alone does nothing, whatever pam_faillock(8) says of it: measured with 1.5.3 and 1.7.0.
    let root = |line: &Set| {
        if line.contains_key("even_deny_root") {
            options.seconds(line, "root_unlock_time", &unlock(line)?)
        } else {
            Ok(EXEMPT.to_owned())
        }
    };
    match key {
        "pam.faillock.state" => lockout(ctx, stack, options),
        "pam.faillock.deny" => options.agreed("deny", |line| {
            options.number(line, "deny", 3).map(|n| n.to_string())
        }),
        // Members of admin_group are treated as root: the shorter time is the one that holds for everybody.
        "pam.faillock.unlock_time" => options.agreed("unlock_time", |line| {
            let everybody = unlock(line)?;
            if !line.contains_key("admin_group") {
                return Ok(everybody);
            }
            let length = |word: &String| match word.as_str() {
                NEVER => u32::MAX,
                EXEMPT => 0,
                seconds => seconds.parse().unwrap_or(0),
            };
            Ok([everybody, root(line)?]
                .into_iter()
                .min_by_key(length)
                .unwrap_or_default())
        }),
        _ => options.agreed("root's lockout", root),
    }
}

/// Whether the options let the lines work together, for every account but root. What cannot be told is an error.
fn counts_for_everybody(ctx: &Ctx, options: &Options) -> Result<bool, String> {
    if !options.same(SHARED) {
        return Ok(false);
    }
    for line in &options.lines {
        let deny = options.number(line, "deny", 3)?;
        let interval = options.time(line, "fail_interval", 900)?;
        options.seconds(line, "unlock_time", "600")?;
        let left_out = line.contains_key("local_users_only")
            || (line.contains_key("admin_group") && !line.contains_key("even_deny_root"));
        if !(1..=MAX_DENY).contains(&deny) || interval < MIN_INTERVAL || left_out {
            return Ok(false);
        }
        if let Some(dir) = line.get("dir")
            && dir.as_deref() != Some(FAILURES)
        {
            keeps_failures(ctx, dir.as_deref().unwrap_or_default())?;
        }
    }
    Ok(true)
}

/// An error unless the module can keep the failures in `dir`: it makes the directory, but not the one above it.
fn keeps_failures(ctx: &Ctx, dir: &str) -> Result<(), String> {
    let above = dir.rsplit_once('/').map_or("", |(above, _)| above);
    // With a slash and a dot at the end, only a directory is found.
    let safe = |path: &str| {
        let stat = ctx.stat(&format!("{path}/."));
        stat.is_ok_and(|stat| stat.uid == 0 && stat.mode & 0o002 == 0)
    };
    let missing = || {
        ctx.stat(dir)
            .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    };
    if dir.starts_with('/')
        && !may_be_hidden(ctx, dir)
        && (safe(dir) || (missing() && !above.is_empty() && safe(above)))
    {
        Ok(())
    } else {
        Err(format!(
            "whether {FAILLOCK} can keep the failures in its dir is not known"
        ))
    }
}

/// What a line of `pam_faillock` does in an auth stack.
fn step(module: &Module) -> &str {
    let named = |arg: &&String| matches!(arg.as_str(), "preauth" | "authfail" | "authsucc");
    module
        .args
        .iter()
        .rfind(named)
        .map_or("preauth", String::as_str)
}

/// Whether [`AUTH`] locks an account after failed passwords:
///
/// 1. where `pam_unix` refuses a password, nobody gets in, and the failure is recorded (`authfail`) and not forgotten again
///    (`authsucc`), however the stack goes on;
/// 2. where the account is locked, no path ends well once `pam_unix` has taken the password;
/// 3. the options leave nobody out but root, who has a fact of its own ([`counts_for_everybody`]).
///
/// Another module may return anything. One that lets somebody in by itself (a fingerprint, a directory: [`LOGINS`]) is no failure of the
/// lockout: `pam_unix` then took no password.
fn lockout(ctx: &Ctx, stack: &Stack, options: &Options) -> Result<String, String> {
    if options.lines.is_empty() {
        return Ok(NOT_USED.to_owned());
    }
    if !counts_for_everybody(ctx, options)? {
        return Ok(NOT_ENFORCED.to_owned());
    }
    // The third refusal of one login has a code of its own.
    const WRONG: &[u8] = &[AUTH_ERR, MAXTRIES];
    const ASKED: u8 = 1;
    const RECORDED: u8 = 2;
    const LET_IN: u8 = 4;
    // authsucc forgets the failures so far, whatever pam_unix said.
    const FORGOTTEN: u8 = 8;
    let mark = |marks: u8, module: &Module, code: u8| match module.name.as_str() {
        UNIX => marks | ASKED,
        FAILLOCK if step(module) == "authfail" => marks | RECORDED,
        FAILLOCK if step(module) == "authsucc" && code == SUCCESS => marks | FORGOTTEN,
        FAILLOCK | "pam_deny.so" | "pam_permit.so" => marks,
        name if code == SUCCESS && LOGINS.contains(&name) => marks | LET_IN,
        _ => marks,
    };
    let ends = |unix: &'static [u8], gate: &'static [u8], record: &'static [u8]| {
        let answer = |module: &Module| match module.name.as_str() {
            UNIX => Answer::Codes(unix),
            FAILLOCK if step(module) == "authfail" => Answer::Codes(record),
            FAILLOCK => Answer::Codes(gate),
            _ => fixed(module, AUTH_ERR),
        };
        stack.explore(answer, mark).ok_or_else(too_many)
    };
    // One attempt can be the last that is counted and the first that is refused.
    let either = ends(WRONG, &[SUCCESS, AUTH_ERR], &[IGNORE, AUTH_ERR])?;
    let refused = ends(WRONG, &[SUCCESS], &[IGNORE])?;
    let locked = ends(&[SUCCESS], &[AUTH_ERR], &[AUTH_ERR])?;
    let asked = |marks: u8| marks & ASKED != 0;
    let recorded = refused.iter().all(|(code, marks)| {
        !asked(*marks) || *code == SUCCESS || marks & (RECORDED | FORGOTTEN) == RECORDED
    });
    // Also without having asked pam_unix.
    let let_in = either
        .iter()
        .any(|(code, marks)| *code == SUCCESS && marks & LET_IN == 0);
    let holds = locked
        .iter()
        .all(|(code, marks)| *code != SUCCESS || !asked(*marks));
    let used = refused.iter().any(|(_, marks)| asked(*marks));
    Ok(if used && recorded && holds && !let_in {
        ENFORCED
    } else {
        NOT_ENFORCED
    }
    .to_owned())
}

fn too_many() -> String {
    "the PAM stack has more paths than this agent follows".to_owned()
}

/// `refusal`: what `pam_deny` returns, which depends on what it is asked.
fn fixed(module: &Module, refusal: u8) -> Answer {
    match module.name.as_str() {
        "pam_deny.so" if refusal == AUTHTOK_ERR => Answer::Codes(&[AUTHTOK_ERR]),
        "pam_deny.so" => Answer::Codes(&[AUTH_ERR]),
        "pam_permit.so" => Answer::Codes(&[SUCCESS]),
        _ => Answer::Any,
    }
}

fn pwhistory_word(key: &str, stack: &Stack, options: &Options) -> Result<String, String> {
    match key {
        "pam.pwhistory.state" => history(stack, options),
        "pam.pwhistory.remember" => options.agreed("remember", |line| {
            options.number(line, "remember", 10).map(|n| n.to_string())
        }),
        "pam.pwhistory.enforce_for_root" => options.flag("enforce_for_root"),
        _ => options.flag("use_authtok"),
    }
}

/// Whether [`PASSWORD`] refuses a password that `pam_pwhistory` remembers: on every path `pam_unix` changes the password only after
/// `pam_pwhistory` has seen it, and never once that has refused it. After a refusal that does not end the stack, `pam_unix`
/// would ask for a password itself and store it, even where the change is then reported as failed, unless it has `use_authtok` and
/// no other module has set one since.
fn history(stack: &Stack, options: &Options) -> Result<String, String> {
    if options.lines.is_empty() {
        return Ok(NOT_USED.to_owned());
    }
    // 0 switches the module off. It refuses one password fewer than it is told, so with 1 it refuses none.
    for line in &options.lines {
        if options.number(line, "remember", 10)? < 2 {
            return Ok(NOT_ENFORCED.to_owned());
        }
        if line
            .get("file")
            .is_some_and(|file| file.as_deref() != Some(OLD_PASSWORDS))
        {
            return Err(format!(
                "{PWHISTORY} keeps the old passwords in another file, which this agent does not check"
            ));
        }
    }
    // They write the same file, and each cuts it to its own length. So does pam_unix.
    if !options.same(&["remember"]) || lines_of(stack, UNIX).any(|line| has(line, "remember=")) {
        return Ok(NOT_ENFORCED.to_owned());
    }
    const SEEN: u8 = 1;
    const REFUSED: u8 = 2;
    const OTHER_SINCE: u8 = 4;
    const CHANGED: u8 = 8;
    const REUSED: u8 = 16;
    let mark = |marks: u8, module: &Module, code: u8| match module.name.as_str() {
        PWHISTORY if code == SUCCESS => marks | SEEN,
        PWHISTORY => marks | SEEN | REFUSED,
        UNIX if code == SUCCESS => {
            let asks = !has(module, "use_authtok") || marks & OTHER_SINCE != 0;
            let reused = marks & SEEN == 0 || (marks & REFUSED != 0 && asks);
            marks | CHANGED | if reused { REUSED } else { 0 }
        }
        UNIX | "pam_deny.so" | "pam_permit.so" => marks,
        _ if marks & REFUSED != 0 => marks | OTHER_SINCE,
        _ => marks,
    };
    let mut changed = false;
    for verdict in [&[SUCCESS][..], &[MAXTRIES, AUTHTOK_ERR]] {
        let answer = |module: &Module| match module.name.as_str() {
            PWHISTORY => Answer::Codes(verdict),
            // It fails where it has no password to take, and another line may then ask for one.
            UNIX => Answer::Codes(&[SUCCESS, AUTHTOK_ERR]),
            _ => fixed(module, AUTHTOK_ERR),
        };
        let ends = stack.explore(answer, mark).ok_or_else(too_many)?;
        if ends.iter().any(|(_, marks)| marks & REUSED != 0) {
            return Ok(NOT_ENFORCED.to_owned());
        }
        changed |= ends.iter().any(|(_, marks)| marks & CHANGED != 0);
    }
    Ok(if changed { ENFORCED } else { NOT_ENFORCED }.to_owned())
}

/// Whether `pam_unix` was given the option. It compares only the start: `nullok_secure` is `nullok`.
fn has(module: &Module, option: &str) -> bool {
    module.args.iter().any(|arg| arg.starts_with(option))
}

fn unix_word(
    ctx: &Ctx,
    key: &str,
    auth: &Result<Stack, String>,
    password: &Result<Stack, String>,
) -> Result<String, String> {
    let password = password.as_ref().map_err(Clone::clone)?;
    let lines: Vec<&Module> = lines_of(password, UNIX).collect();
    // One line with the option is enough to have it, or, for one that protects, every line needs it.
    let word = |found: bool| if found { SET } else { NOT_SET }.to_owned();
    match key {
        "pam.unix.nullok" => {
            let auth = auth.as_ref().map_err(Clone::clone)?;
            let mut lines = lines_of(auth, UNIX).chain(lines).peekable();
            if lines.peek().is_none() {
                return Ok(NOT_USED.to_owned());
            }
            Ok(word(lines.any(|line| has(line, "nullok"))))
        }
        _ if lines.is_empty() => Ok(NOT_USED.to_owned()),
        "pam.unix.remember" => Ok(word(lines.iter().any(|line| has(line, "remember=")))),
        "pam.unix.use_authtok" => Ok(word(lines.iter().all(|line| has(line, "use_authtok")))),
        _ => {
            let named: BTreeSet<Option<&str>> = lines
                .iter()
                .map(|line| line.args.iter().filter_map(|arg| hash(arg)).next_back())
                .collect();
            match (named.first(), named.len()) {
                (Some(Some(hash)), 1) => Ok((*hash).to_owned()),
                (Some(None), 1) => hash_of_login_defs(ctx),
                _ => Err(format!(
                    "the lines of {UNIX} do not agree on the hashing method"
                )),
            }
        }
    }
}

/// The hashing methods of `pam_unix`. A longer name comes before one it starts with.
const HASHES: &[&str] = &[
    "md5",
    "bigcrypt",
    "sha256",
    "sha512",
    "blowfish",
    "gost_yescrypt",
    "yescrypt",
];

fn hash(text: &str) -> Option<&'static str> {
    HASHES.iter().copied().find(|name| text.starts_with(name))
}

/// Without a method on its line, `pam_unix` takes the first `ENCRYPT_METHOD` of `login.defs`, where shadow's own programs take the
/// last. `not_set`: neither names one it knows, and it falls back to the oldest, DES.
fn hash_of_login_defs(ctx: &Ctx) -> Result<String, String> {
    let bytes = ctx
        .read(LOGIN_DEFS, MAX_FILE)
        .map_err(|e| io_reason(LOGIN_DEFS, &e))?;
    let text = String::from_utf8_lossy(&bytes);
    let mut methods = text.lines().filter_map(|line| {
        let mut words = line
            .split(|c: char| c.is_whitespace() || c == '=')
            .filter(|w| !w.is_empty());
        (words.next()? == "ENCRYPT_METHOD")
            .then(|| words.next().unwrap_or_default().to_ascii_lowercase())
    });
    let first = methods.next();
    Ok(first
        .as_deref()
        .and_then(hash)
        .unwrap_or(NOT_SET)
        .to_owned())
}

#[cfg(test)]
mod tests {
    use super::super::BUDGET;
    use super::super::fake::FakeHost;
    use super::*;

    const COMMON_AUTH: &str = "/etc/pam.d/common-auth";
    const COMMON_PASSWORD: &str = "/etc/pam.d/common-password";
    const DENY: &str = "requisite pam_deny.so\nrequired pam_permit.so\n";

    fn facts(host: &FakeHost) -> HashMap<&'static str, String> {
        read(&Ctx::new(host, BUDGET))
            .into_iter()
            .map(|(key, outcome)| match outcome {
                Outcome::Ok(word) => (key, word.as_str().unwrap().to_owned()),
                Outcome::Unreadable(reason) | Outcome::Unsupported(reason) => (key, reason),
            })
            .collect()
    }

    /// Each line as one of `kind`.
    fn stack(kind: &str, lines: &str) -> Vec<u8> {
        lines
            .lines()
            .map(|line| format!("{kind} {line}\n"))
            .collect::<String>()
            .into_bytes()
    }

    fn auth(lines: &str) -> FakeHost {
        FakeHost::captured_auth().with_file(COMMON_AUTH, &stack("auth", lines))
    }

    fn password(lines: &str) -> FakeHost {
        FakeHost::captured_auth().with_file(COMMON_PASSWORD, &stack("password", lines))
    }

    fn of(host: &FakeHost, module: &str) -> Vec<String> {
        let mut facts = facts(host);
        KEYS.iter()
            .filter(|key| key.starts_with(&format!("pam.{module}.")))
            .map(|key| facts.remove(key).unwrap())
            .collect()
    }

    /// What `pam-auth-update` wrote on both systems for the profiles in docs/operations/cis-rules.md (scenario 316).
    fn hardened(host: FakeHost) -> FakeHost {
        host.with_file(COMMON_AUTH, b"auth\trequisite pam_faillock.so preauth\nauth\t[success=2 default=ignore]\tpam_unix.so try_first_pass\nauth\t[default=die] pam_faillock.so authfail\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\nauth\toptional\t\t\tpam_cap.so \n")
            .with_file(COMMON_PASSWORD, b"password\trequisite pam_pwhistory.so enforce_for_root use_authtok\npassword\t[success=1 default=ignore]\tpam_unix.so obscure use_authtok try_first_pass yescrypt\npassword\trequisite\t\t\tpam_deny.so\npassword\trequired\t\t\tpam_permit.so\n")
            .with_file(FAILLOCK_CONF, b"# x\ndeny = 5\nunlock_time=900 # x\neven_deny_root\n")
            .with_file(PWHISTORY_CONF, b"remember = 24\n")
    }

    #[test]
    fn a_stock_image_and_a_hardened_one() {
        for host in [FakeHost::captured_auth, FakeHost::ubuntu2604] {
            let stock = host();
            assert_eq!(of(&stock, "faillock"), ["not_used"; 4]);
            assert_eq!(of(&stock, "pwhistory"), ["not_used"; 4]);
            assert_eq!(
                of(&stock, "unix"),
                ["set", "yescrypt", "not_set", "not_set"]
            );
            let hardened = hardened(host());
            assert_eq!(of(&hardened, "faillock"), ["enforced", "5", "900", "900"]);
            assert_eq!(of(&hardened, "pwhistory"), ["enforced", "24", "set", "set"]);
            assert_eq!(
                of(&hardened, "unix"),
                ["not_set", "yescrypt", "not_set", "set"]
            );
        }
    }

    #[test]
    fn a_lockout_that_leaves_somebody_out_is_not_enforced() {
        // The first five are cases of the review of #630. Scenario 316 tries them with the system's own library.
        for (conf, args, want) in [
            ("admin_group = sudo\n", "", "not_enforced 3 exempt exempt"),
            ("", " dir=/run/other", "not_enforced 3 600 exempt"),
            ("fail_interval = 0\n", "", "not_enforced 3 600 exempt"),
            ("deny = 65536\n", "", "not_enforced 65536 600 exempt"),
            ("deny = 5\n", " [deny=0]", "not_enforced"),
            ("fail_interval = 59\n", "", "not_enforced 3 600 exempt"),
            ("fail_interval = 60\n", "", "enforced 3 600 exempt"),
            ("deny = 1001\n", "", "not_enforced 1001 600 exempt"),
            ("local_users_only\n", "", "not_enforced 3 600 exempt"),
            // Its members then wait as long as root does.
            (
                "admin_group = sudo\neven_deny_root\nunlock_time = 900\nroot_unlock_time = 60\n",
                "",
                "enforced 3 60 60",
            ),
            (
                "admin_group = sudo\neven_deny_root\nunlock_time = 0\n",
                "",
                "enforced 3 never never",
            ),
        ] {
            let got = lockout_with(conf, "", args).join(" ");
            assert!(
                got == want || (want == NOT_ENFORCED && got.starts_with(want)),
                "{conf:?} {args:?}: {got}"
            );
        }
        for (conf, reason) in [
            (
                "unlock_time = 1000000\n",
                "unlock_time of pam_faillock.so is over 604800, so the module ignores it",
            ),
            (
                "fail_interval = 604801\n",
                "fail_interval of pam_faillock.so is over 604800, so the module ignores it",
            ),
            (
                "fail_interval = never\n",
                "fail_interval of pam_faillock.so is not a whole number",
            ),
        ] {
            assert_eq!(lockout_with(conf, "", "")[0], reason, "{conf:?}");
        }
        assert_eq!(lockout_with("unlock_time = 604800\n", "", "")[2], "604800");
        let long = lockout_with("even_deny_root\nroot_unlock_time = 604801\n", "", "");
        assert_eq!(
            long[3],
            "root_unlock_time of pam_faillock.so is over 604800, so the module ignores it"
        );
    }

    #[test]
    fn failures_have_to_be_kept_somewhere() {
        let state = |dir: &str| {
            let lines = format!(
                "requisite pam_faillock.so preauth\n[success=2 default=ignore] pam_unix.so\n[default=die] pam_faillock.so authfail\n{DENY}"
            );
            let host = auth(&lines)
                .with_file(FAILLOCK_CONF, format!("dir = {dir}\n").as_bytes())
                .with_stat("/var/lib/.", 0o755, 0, 0)
                .with_stat("/var/lib/faillock/.", 0o755, 0, 0)
                .with_stat("/var/lib/faillock", 0o755, 0, 0)
                .with_stat("/var/lib/open/.", 0o777, 0, 0)
                .with_stat("/var/lib/open", 0o777, 0, 0)
                .with_file("/var/lib/file", b"");
            of(&host, "faillock").remove(0)
        };
        for dir in ["/var/run/faillock", "/var/lib/faillock", "/var/lib/new"] {
            assert_eq!(state(dir), ENFORCED, "{dir}");
        }
        for dir in [
            "/var/lib/new/deeper",
            "/var/lib/open",
            "/var/lib/file",
            "relative",
            "/tmp/faillock",
        ] {
            assert_eq!(
                state(dir),
                "whether pam_faillock.so can keep the failures in its dir is not known",
                "{dir}"
            );
        }
    }

    // Each answer here and in the next test was seen of the real library too, by trying passwords (1.5.3 and 1.7.0; #564).
    #[test]
    fn a_lockout_that_does_not_hold_is_not_enforced() {
        let (gate, count) = (
            "requisite pam_faillock.so preauth\n",
            "[default=die] pam_faillock.so authfail\n",
        );
        let unix = "[success=2 default=ignore] pam_unix.so\n";
        for (lines, enforced) in [
            (format!("{gate}{unix}{count}{DENY}"), true),
            // Without a word for the step it is preauth.
            (
                format!("requisite pam_faillock.so\n{unix}{count}{DENY}"),
                true,
            ),
            (
                format!("required pam_faillock.so preauth\n{unix}{count}{DENY}"),
                true,
            ),
            (format!("{gate}sufficient pam_unix.so\n{count}{DENY}"), true),
            (
                format!(
                    "[success=1 default=bad] pam_unix.so\n{count}sufficient pam_faillock.so authsucc\n{DENY}"
                ),
                true,
            ),
            // The good password jumps over the count and is refused later: nobody gets in.
            (
                format!("{gate}[success=1 default=ignore] pam_unix.so\n{count}{DENY}"),
                true,
            ),
            (format!("{unix}{count}{DENY}"), false),
            (
                format!("{gate}[success=1 default=ignore] pam_unix.so\n{DENY}"),
                false,
            ),
            (
                format!("optional pam_faillock.so preauth\n{unix}{count}{DENY}"),
                false,
            ),
            (
                format!("[default=ignore] pam_faillock.so preauth\n{unix}{count}{DENY}"),
                false,
            ),
            (format!("{gate}requisite pam_unix.so\n{count}{DENY}"), false),
            (
                format!("{gate}{unix}requisite pam_deny.so\n{count}{DENY}"),
                false,
            ),
            // A module that lets nobody in by itself, and succeeds where a wrong password was given.
            (
                "[success=ignore default=die] pam_faillock.so preauth\n[default=ignore] pam_unix.so\n[default=ignore] pam_faillock.so authfail\nrequired pam_succeed_if.so uid >= 1000\n".to_owned(),
                false,
            ),
            // Members of a group skip the check.
            (
                format!(
                    "[success=1 default=ignore] pam_succeed_if.so user ingroup admin\n{gate}{unix}{count}{DENY}"
                ),
                false,
            ),
            (format!("{gate}{count}{DENY}"), false),
            // Another module that lets somebody in, before the check or after it.
            (
                format!("sufficient pam_fprintd.so\n{gate}{unix}{count}{DENY}"),
                true,
            ),
            (
                format!(
                    "{gate}[success=3 default=ignore] pam_unix.so\n[success=2 default=ignore] pam_sss.so use_first_pass\n{count}{DENY}"
                ),
                true,
            ),
            (
                format!(
                    "{gate}[success=3 default=ignore] pam_unix.so\n[success=2 default=die] pam_sss.so use_first_pass\n{count}{DENY}"
                ),
                false,
            ),
        ] {
            let want = if enforced { ENFORCED } else { NOT_ENFORCED };
            assert_eq!(of(&auth(&lines), "faillock")[0], want, "{lines}");
        }
        // In a substack, as Red Hat's files have it, and behind an include.
        let host = auth("substack lockout\nrequired pam_env.so\n").with_file(
            "/etc/pam.d/lockout",
            &stack("auth", &format!("{gate}{unix}{count}{DENY}")),
        );
        assert_eq!(of(&host, "faillock")[0], ENFORCED);
    }

    #[test]
    fn a_history_that_does_not_stop_a_change_is_not_enforced() {
        let unix = "[success=1 default=ignore] pam_unix.so yescrypt";
        for (lines, enforced) in [
            (
                format!("requisite pam_pwhistory.so\n{unix} use_authtok\n{DENY}"),
                true,
            ),
            (format!("requisite pam_pwhistory.so\n{unix}\n{DENY}"), true),
            (
                format!("required pam_pwhistory.so\n{unix} use_authtok\n{DENY}"),
                true,
            ),
            (
                format!("optional pam_pwhistory.so\n{unix} use_authtok\n{DENY}"),
                true,
            ),
            (
                format!(
                    "requisite pam_pwquality.so\nrequisite pam_pwhistory.so use_authtok\n{unix} use_authtok\n{DENY}"
                ),
                true,
            ),
            // PAM calls the change failed, and pam_unix has made it.
            (format!("required pam_pwhistory.so\n{unix}\n{DENY}"), false),
            (
                format!("[success=ok default=bad] pam_pwhistory.so\n{unix}\n{DENY}"),
                false,
            ),
            (format!("optional pam_pwhistory.so\n{unix}\n{DENY}"), false),
            (
                format!(
                    "[success=ok maxtries=ignore default=die] pam_pwhistory.so\n{unix}\n{DENY}"
                ),
                false,
            ),
            (
                format!(
                    "[success=2 default=ignore] pam_unix.so\nrequisite pam_pwhistory.so\n{DENY}"
                ),
                false,
            ),
            (
                format!("required pam_unix.so\nrequisite pam_pwhistory.so\n{DENY}"),
                false,
            ),
            (
                format!(
                    "[success=1 default=ignore] pam_succeed_if.so uid < 1000\nrequisite pam_pwhistory.so\n{unix} use_authtok\n{DENY}"
                ),
                false,
            ),
            (
                format!("requisite pam_pwhistory.so remember=1\n{unix} use_authtok\n{DENY}"),
                false,
            ),
            (
                format!("requisite pam_pwhistory.so remember=2\n{unix} use_authtok\n{DENY}"),
                true,
            ),
            // Both cut the one file of old passwords to their own length.
            (
                format!(
                    "requisite pam_pwhistory.so remember=24\n{unix} use_authtok remember=1\n{DENY}"
                ),
                false,
            ),
            (
                format!(
                    "requisite pam_pwhistory.so remember=1\nrequisite pam_pwhistory.so remember=24\n{unix} use_authtok\n{DENY}"
                ),
                false,
            ),
            // The next module may ask for another password.
            (
                format!(
                    "required pam_pwhistory.so\nrequisite pam_pwquality.so\n{unix} use_authtok\n{DENY}"
                ),
                false,
            ),
            (
                format!("requisite pam_pwhistory.so remember=0\n{unix} use_authtok\n{DENY}"),
                false,
            ),
            (format!("requisite pam_pwhistory.so\n{DENY}"), false),
        ] {
            let want = if enforced { ENFORCED } else { NOT_ENFORCED };
            assert_eq!(of(&password(&lines), "pwhistory")[0], want, "{lines}");
        }
    }

    fn lockout_with(conf: &str, gate: &str, count: &str) -> Vec<String> {
        let lines = format!(
            "requisite pam_faillock.so preauth{gate}\n[success=2 default=ignore] pam_unix.so\n[default=die] pam_faillock.so authfail{count}\n{DENY}"
        );
        of(
            &auth(&lines).with_file(FAILLOCK_CONF, conf.as_bytes()),
            "faillock",
        )
    }

    #[test]
    fn an_option_on_the_line_wins_over_the_file() {
        for (conf, args, want) in [
            ("", "", "enforced 3 600 exempt"),
            ("deny = 5\n", "", "enforced 5 600 exempt"),
            ("deny 5\nunlock_time 0\n", "", "enforced 5 never exempt"),
            (
                " deny=2\n deny = 5 # x\nDENY = 9\nsilent\n",
                "",
                "enforced 5 600 exempt",
            ),
            (
                "deny = 5\n",
                " deny=4 unlock_time=never even_deny_root",
                "enforced 4 never never",
            ),
            ("deny = 0\n", "", "not_enforced 0 600 exempt"),
            ("deny = 5\n", " deny=0", "not_enforced 0 600 exempt"),
            ("root_unlock_time = 60\n", "", "enforced 3 600 exempt"),
            (
                "even_deny_root\nroot_unlock_time = 60\n",
                "",
                "enforced 3 600 60",
            ),
            (
                "even_deny_root = no\nunlock_time = 1200\n",
                "",
                "enforced 3 1200 1200",
            ),
        ] {
            assert_eq!(
                lockout_with(conf, args, args).join(" "),
                want,
                "{conf:?} {args:?}"
            );
        }
    }

    #[test]
    fn lines_that_do_not_agree_have_no_one_answer() {
        // Counting stops at 3, so the line that looks for 10 never finds them; the other way round it works.
        let differ = "the lines of pam_faillock.so do not agree on deny";
        let got = lockout_with("deny = 10\n", "", " deny=3");
        assert_eq!(got, ["not_enforced", differ, "600", "exempt"]);
        let got = lockout_with("deny = 10\n", " deny=3", "");
        // Also where it would work here: on another path through a stack it may not.
        assert_eq!(got, ["not_enforced", differ, "600", "exempt"]);
        let got = lockout_with("", " even_deny_root", "");
        assert_eq!(
            got[3],
            "the lines of pam_faillock.so do not agree on root's lockout"
        );
        let two = password(&format!(
            "requisite pam_pwhistory.so remember=24\nrequisite pam_pwhistory.so remember=2\n[success=1 default=ignore] pam_unix.so md5\nrequired pam_unix.so yescrypt use_authtok\n{DENY}"
        ));
        assert_eq!(
            of(&two, "pwhistory")[1],
            "the lines of pam_pwhistory.so do not agree on remember"
        );
        assert_eq!(
            of(&two, "unix")[1],
            "the lines of pam_unix.so do not agree on the hashing method"
        );
        assert_eq!(of(&two, "unix")[3], "not_set");
    }

    #[test]
    fn a_setting_that_is_not_plain_is_unreadable_and_never_a_pass() {
        for (conf, reason) in [
            (
                "deny = 4x\n",
                "deny of pam_faillock.so is not a whole number",
            ),
            (
                "deny = -1\n",
                "deny of pam_faillock.so is not a whole number",
            ),
            (
                "deny = 0x4\n",
                "deny of pam_faillock.so is not a whole number",
            ),
            (
                "deny = 99999999999\n",
                "deny of pam_faillock.so is not a whole number",
            ),
            ("deny\n", "deny of pam_faillock.so is not a whole number"),
        ] {
            // 0x4 is 0 to the module, so whether it locks is not known either.
            assert_eq!(
                lockout_with(conf, "", "")[..2],
                [reason, reason],
                "{conf:?}"
            );
        }
        for conf in [
            "deny = \n",
            "deny == 4\n",
            "deny = 4 5\n",
            "= 4\n",
            "deny = 4\r\n",
            "deny = \u{e9}\n",
        ] {
            let got = lockout_with(conf, "", "");
            assert_eq!(
                got,
                vec![format!("{FAILLOCK_CONF} line 1 is not a setting this agent understands"); 4],
                "{conf:?}"
            );
        }
        let long = format!("# {}\n", "x".repeat(MAX_LINE));
        assert!(lockout_with(&long, "", "")[0].contains("line 1"));
        assert_eq!(
            lockout_with("", " conf=/etc/x", "")[0],
            "pam_faillock.so is given a conf= file, which this agent does not follow"
        );
        let gone = hardened(FakeHost::ubuntu2604()).without_file(FAILLOCK_CONF);
        assert_eq!(
            of(&gone, "faillock")[0],
            "/etc/security/faillock.conf does not exist"
        );
        assert_eq!(of(&gone, "pwhistory")[0], ENFORCED);
    }

    #[test]
    fn a_stack_that_cannot_be_read_leaves_the_other_one() {
        let host = hardened(FakeHost::ubuntu2604()).denying(COMMON_PASSWORD);
        assert_eq!(of(&host, "faillock")[0], ENFORCED);
        let reason = format!("permission denied reading {COMMON_PASSWORD}");
        assert_eq!(of(&host, "pwhistory"), vec![reason.clone(); 4]);
        assert_eq!(of(&host, "unix"), vec![reason; 4]);
        let host = auth("requird pam_unix.so\n");
        assert_eq!(
            of(&host, "faillock"),
            ["/etc/pam.d/common-auth line 1 is not a PAM line this agent understands"; 4]
        );
        assert!(of(&host, "unix")[0].contains("line 1"));
        assert_eq!(of(&host, "unix")[1], "yescrypt");
    }

    #[test]
    fn the_options_of_pam_unix() {
        for (args, want) in [
            ("obscure yescrypt", "yescrypt not_set not_set"),
            ("sha512 yescrypt", "yescrypt not_set not_set"),
            ("yescrypt md5 use_authtok remember=5", "md5 set set"),
            ("gost_yescrypt", "gost_yescrypt not_set not_set"),
            ("sha512crypt", "sha512 not_set not_set"),
            // Not an option of pam_unix: login.defs has YESCRYPT.
            ("SHA512", "yescrypt not_set not_set"),
        ] {
            let host = password(&format!(
                "[success=1 default=ignore] /usr/lib/security/pam_unix.so {args}\n{DENY}"
            ));
            assert_eq!(of(&host, "unix")[1..].join(" "), want, "{args}");
        }
        for (login_defs, want) in [
            ("ENCRYPT_METHOD SHA512\n", "sha512"),
            (
                "#ENCRYPT_METHOD YESCRYPT\nENCRYPT_METHOD=sha256\n",
                "sha256",
            ),
            // The first, where passwd's own login.defs reader takes the last.
            ("ENCRYPT_METHOD MD5\nENCRYPT_METHOD YESCRYPT\n", "md5"),
            ("ENCRYPT_METHOD DES\n", "not_set"),
            ("ENCRYPT_METHOD \"SHA512\"\n", "not_set"),
            ("ENCRYPT_METHOD\n", "not_set"),
            ("", "not_set"),
        ] {
            let host =
                password("required pam_unix.so\n").with_file(LOGIN_DEFS, login_defs.as_bytes());
            assert_eq!(of(&host, "unix")[1], want, "{login_defs:?}");
        }
        for (args, want) in [
            ("", "not_set"),
            ("nullok", "set"),
            ("nullok_secure", "set"),
            ("nullresetok", "not_set"),
            ("[nullok]", "set"),
        ] {
            assert_eq!(
                of(&auth(&format!("required pam_unix.so {args}\n")), "unix")[0],
                want,
                "{args}"
            );
        }
        // In the password stack alone.
        let host = password("required pam_unix.so nullok\n")
            .with_file(COMMON_AUTH, b"auth required pam_sss.so\n");
        assert_eq!(of(&host, "unix")[0], "set");
        let host =
            password("required pam_sss.so\n").with_file(COMMON_AUTH, b"auth required pam_sss.so\n");
        assert_eq!(of(&host, "unix"), ["not_used"; 4]);
    }

    #[test]
    fn random_stacks_are_never_called_enforced_when_somebody_got_in() {
        // Written by tests/fixtures/facts/pam-outcomes/generate.py: a stack, then "-> in" or "-> out".
        let text = include_str!("../../tests/fixtures/facts/pam-outcomes/cases");
        let (mut enforced, mut got_in) = (0, 0);
        for case in text.split_terminator("\n\n") {
            let (lines, real) = case.rsplit_once("-> ").unwrap();
            let (path, module) = match lines.starts_with("auth") {
                true => (COMMON_AUTH, "faillock"),
                false => (COMMON_PASSWORD, "pwhistory"),
            };
            let host = FakeHost::captured_auth().with_file(path, lines.as_bytes());
            let state = of(&host, module).remove(0);
            assert!(state != ENFORCED || real == "out", "FALSE PASS {lines}");
            // An option that the reader does not judge gives a reason; a line it does not understand is not among these.
            assert!(!state.contains("understands"), "{state}: {lines}");
            enforced += usize::from(state == ENFORCED);
            got_in += usize::from(real == "in");
        }
        assert!(
            enforced >= 100 && got_in >= 100,
            "{enforced} enforced, {got_in} let somebody in"
        );
    }
}
