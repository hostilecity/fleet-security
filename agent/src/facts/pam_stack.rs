//! A PAM stack as Linux-PAM builds it from `/etc/pam.d`, and what can happen in it (CIS-AUTH).
//!
//! That a module is named in a file says little: a jump can skip it, and a control value can ignore what it
//! returns. So [`Stack::explore`] follows every path through the stack with libpam's own rules, for whatever each
//! module may return, and tells the caller how each path ends.
//!
//! [`load`] is stricter than libpam, never looser: what libpam would refuse, or what this module does not
//! understand, is an error, and the facts that need the stack are then `unreadable`. A line that libpam cannot parse
//! makes the whole service fail, and one it reads differently from here could be the one that matters.
//! `tests/fixtures/facts/pam-dispatch` holds stacks with what the library answered.

use std::collections::HashSet;
use std::io;

use super::{Ctx, io_reason};

/// Where libpam looks for a service's file: the first directory that has it.
const DIRS: &[&str] = &["/etc/pam.d", "/usr/lib/pam.d"];
const MAX_FILE: u64 = 64 * 1024;
/// Files read for one stack; one that is included twice counts twice.
const MAX_FILES: usize = 32;
/// libpam allows more, and fails or crashes on a file that includes itself.
const MAX_DEPTH: usize = 8;
const MAX_HANDLERS: usize = 256;
/// Older libpams (1.5) refuse a line over 1,024 bytes.
const MAX_LINE: usize = 1000;
/// Far above what any real stack needs; a stack made to have more is not judged.
const MAX_STATES: usize = 50_000;

/// libpam's return codes, by number.
const CODES: [&str; 32] = [
    "success",
    "open_err",
    "symbol_err",
    "service_err",
    "system_err",
    "buf_err",
    "perm_denied",
    "auth_err",
    "cred_insufficient",
    "authinfo_unavail",
    "user_unknown",
    "maxtries",
    "new_authtok_reqd",
    "acct_expired",
    "session_err",
    "cred_unavail",
    "cred_expired",
    "cred_err",
    "no_module_data",
    "conv_err",
    "authtok_err",
    "authtok_recover_err",
    "authtok_lock_busy",
    "authtok_disable_aging",
    "try_again",
    "ignore",
    "abort",
    "authtok_expired",
    "module_unknown",
    "bad_item",
    "conv_again",
    "incomplete",
];
pub const SUCCESS: u8 = 0;
/// What a stack that decides nothing returns.
const PERM_DENIED: u8 = 6;
pub const AUTH_ERR: u8 = 7;
pub const MAXTRIES: u8 = 11;
const NEW_AUTHTOK_REQD: u8 = 12;
pub const AUTHTOK_ERR: u8 = 20;
pub const IGNORE: u8 = 25;
const INCOMPLETE: u8 = 31;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Auth,
    Password,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Self::Auth => "auth",
            Self::Password => "password",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Action {
    Ignore,
    Ok,
    Done,
    Bad,
    Die,
    Reset,
    Jump(u32),
}

type Actions = [Action; CODES.len()];

/// A module's line.
#[derive(Debug, Clone)]
pub struct Module {
    /// The file's name, without its directory: `pam_unix.so`.
    pub name: String,
    pub args: Vec<String>,
}

#[derive(Debug, Clone)]
struct Handler {
    /// How many substacks this is in.
    level: usize,
    /// `None` where a substack starts.
    module: Option<Module>,
    actions: Actions,
}

#[derive(Debug, Clone, Default)]
pub struct Stack(Vec<Handler>);

/// The `kind` lines of the service `name`, with every file it includes in place.
pub fn load(ctx: &Ctx, name: &str, kind: Kind) -> Result<Stack, String> {
    let mut loader = Loader {
        ctx,
        kind,
        files: 0,
        stack: Vec::new(),
    };
    loader.file(name, 0, 0)?;
    Ok(Stack(loader.stack))
}

struct Loader<'a> {
    ctx: &'a Ctx<'a>,
    kind: Kind,
    files: usize,
    stack: Vec<Handler>,
}

impl Loader<'_> {
    fn file(&mut self, name: &str, depth: usize, level: usize) -> Result<(), String> {
        self.files += 1;
        if depth > MAX_DEPTH || self.files > MAX_FILES {
            return Err("the PAM files include each other too deeply".into());
        }
        let (path, bytes) = self.read(name)?;
        for (number, line) in lines(&bytes).map_err(|n| not_understood(&path, n))? {
            let bad = || not_understood(&path, number);
            match parse(&line).ok_or_else(bad)? {
                Line::Every(file) => self.file(&file, depth + 1, level)?,
                Line::Module(kind, ..) if kind != self.kind.word() => {}
                Line::Module(_, control, module) => match control {
                    Control::Actions(actions) => self.push(level, Some(module), *actions)?,
                    Control::Include => self.file(&module.name, depth + 1, level)?,
                    Control::Substack => {
                        self.push(level, None, [Action::Ignore; CODES.len()])?;
                        self.file(&module.name, depth + 1, level + 1)?;
                    }
                },
            }
        }
        Ok(())
    }

    fn push(
        &mut self,
        level: usize,
        module: Option<Module>,
        actions: Actions,
    ) -> Result<(), String> {
        if self.stack.len() >= MAX_HANDLERS {
            return Err(format!("a PAM stack has more than {MAX_HANDLERS} lines"));
        }
        self.stack.push(Handler {
            level,
            module,
            actions,
        });
        Ok(())
    }

    fn read(&self, name: &str) -> Result<(String, Vec<u8>), String> {
        let name = DIRS
            .iter()
            .find_map(|dir| name.strip_prefix(dir)?.strip_prefix('/'))
            .unwrap_or(name);
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
        if name.is_empty() || name.starts_with('.') || !name.chars().all(plain) {
            return Err(
                "a PAM file includes one outside /etc/pam.d, which this agent does not follow"
                    .into(),
            );
        }
        for dir in DIRS {
            let path = format!("{dir}/{name}");
            match self.ctx.read(&path, MAX_FILE) {
                Ok(bytes) => return Ok((path, bytes)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(io_reason(&path, &e)),
            }
        }
        Err(format!("{}/{name} does not exist", DIRS[0]))
    }
}

fn not_understood(path: &str, line: usize) -> String {
    format!("{path} line {line} is not a PAM line this agent understands")
}

/// The lines with something on them, each with its number, without comments, and joined where one ends in a backslash.
fn lines(bytes: &[u8]) -> Result<Vec<(usize, String)>, usize> {
    let mut found = Vec::new();
    let mut open: Option<(usize, String)> = None;
    let mut last = 0;
    for (index, raw) in bytes.split(|b| *b == b'\n').enumerate() {
        last = index + 1;
        if raw.len() > MAX_LINE {
            return Err(last);
        }
        let text = String::from_utf8_lossy(raw);
        let (text, comment) = match text.split_once('#') {
            Some((text, _)) => (text, true),
            None => (&*text, false),
        };
        // A carriage return would be part of the last word.
        if text
            .contains(|c: char| c == char::REPLACEMENT_CHARACTER || (c.is_control() && c != '\t'))
        {
            return Err(last);
        }
        let text = text.trim_matches(BLANKS);
        if text.is_empty() {
            // libpam skips it, and goes on with the open line after it.
            if open.is_some() {
                return Err(last);
            }
            continue;
        }
        let (number, mut line) = open.take().unwrap_or((last, String::new()));
        match text.strip_suffix('\\').filter(|_| !comment) {
            Some(text) => {
                line.push_str(text);
                line.push(' ');
                open = Some((number, line));
            }
            None => {
                line.push_str(text);
                if line.len() > MAX_LINE {
                    return Err(number);
                }
                found.push((number, line));
            }
        }
    }
    if open.is_some() {
        return Err(last);
    }
    Ok(found)
}

const BLANKS: [char; 2] = [' ', '\t'];

enum Line {
    /// `@include FILE`: its lines of every type.
    Every(String),
    /// The type, in lower case.
    Module(String, Control, Module),
}

enum Control {
    Actions(Box<Actions>),
    Include,
    Substack,
}

fn parse(line: &str) -> Option<Line> {
    let mut words = words(line)?.into_iter();
    let kind = words.next()?.to_ascii_lowercase();
    let second = words.next()?;
    if kind == "@include" {
        return words
            .next()
            .is_none()
            .then(|| Line::Every(second.to_owned()));
    }
    // A dash only keeps a missing module out of the log.
    let kind = kind.strip_prefix('-').unwrap_or(&kind);
    if !matches!(kind, "auth" | "account" | "password" | "session") {
        return None;
    }
    let module = words.next()?;
    let args = words.map(argument).collect::<Option<Vec<_>>>()?;
    let control = control(second)?;
    // A file's own line has nothing after it, and its name is no path to cut.
    let name = match control {
        Control::Actions(_) => module.rsplit('/').next()?,
        _ if !args.is_empty() => return None,
        _ => module,
    };
    if name.is_empty() || name.contains(BRACKETS) {
        return None;
    }
    let module = Module {
        name: name.to_owned(),
        args,
    };
    Some(Line::Module(kind.to_owned(), control, module))
}

const BRACKETS: [char; 3] = ['[', ']', '\\'];

/// An argument as the module gets it: libpam takes off the brackets around one. What it makes of brackets or a backslash in any other
/// place is not followed.
fn argument(word: &str) -> Option<String> {
    let inner = word
        .strip_prefix('[')
        .and_then(|word| word.strip_suffix(']'))
        .unwrap_or(word);
    (!inner.contains(BRACKETS)).then(|| inner.to_owned())
}

/// The words of a line; one that starts with `[` goes on to its `]`.
fn words(line: &str) -> Option<Vec<&str>> {
    let mut found = Vec::new();
    let mut rest = line.trim_matches(BLANKS);
    while !rest.is_empty() {
        let end = if rest.starts_with('[') {
            let end = rest.find(']')? + 1;
            // An escaped bracket, or more joined to it.
            if rest[..end].contains('\\') || !(rest.len() == end || rest[end..].starts_with(BLANKS))
            {
                return None;
            }
            end
        } else {
            rest.find(BLANKS).unwrap_or(rest.len())
        };
        found.push(&rest[..end]);
        rest = rest[end..].trim_start_matches(BLANKS);
    }
    Some(found)
}

fn control(word: &str) -> Option<Control> {
    let all = |default, others: &[(u8, Action)]| {
        let mut actions = [default; CODES.len()];
        for (code, action) in others {
            actions[usize::from(*code)] = *action;
        }
        Some(Control::Actions(Box::new(actions)))
    };
    let good = |action| [(SUCCESS, action), (NEW_AUTHTOK_REQD, action)];
    let ignored = (IGNORE, Action::Ignore);
    if let Some(list) = word.strip_prefix('[') {
        return actions(list.strip_suffix(']')?).map(|a| Control::Actions(Box::new(a)));
    }
    let [success, renew] = good(Action::Ok);
    match word.to_ascii_lowercase().as_str() {
        "required" => all(Action::Bad, &[success, renew, ignored]),
        "requisite" => all(Action::Die, &[success, renew, ignored]),
        "optional" => all(Action::Ignore, &[success, renew]),
        "sufficient" => all(Action::Ignore, &good(Action::Done)),
        "include" => Some(Control::Include),
        "substack" => Some(Control::Substack),
        _ => None,
    }
}

/// `success=1 default=ignore`: an action for each code. `default` is for the codes not named before it, and one named
/// later still counts.
fn actions(list: &str) -> Option<Actions> {
    let list = list.replace('=', " = ");
    let words: Vec<&str> = list.split_ascii_whitespace().collect();
    let (entries, rest) = words.as_chunks::<3>();
    if entries.is_empty() || !rest.is_empty() {
        return None;
    }
    let mut set: [Option<Action>; CODES.len()] = [None; CODES.len()];
    for [code, equals, action] in entries {
        if *equals != "=" {
            return None;
        }
        let action = match *action {
            "ignore" => Action::Ignore,
            "ok" => Action::Ok,
            "done" => Action::Done,
            "bad" => Action::Bad,
            "die" => Action::Die,
            "reset" => Action::Reset,
            number if number.bytes().all(|b| b.is_ascii_digit()) => {
                Action::Jump(number.parse().ok().filter(|n| *n > 0)?)
            }
            _ => return None,
        };
        if *code == "default" {
            set.iter_mut().for_each(|one| *one = one.or(Some(action)));
        } else {
            set[CODES.iter().position(|name| name == code)?] = Some(action);
        }
    }
    Some(set.map(|action| action.unwrap_or(Action::Bad)))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Impression {
    Undefined,
    Positive,
    Negative,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct State {
    at: usize,
    impression: Impression,
    status: u8,
    marks: u8,
    /// The impression and status each substack started with, the outermost first.
    started: Vec<(Impression, u8)>,
}

/// What a module may return.
pub enum Answer {
    Codes(&'static [u8]),
    /// Anything.
    Any,
}

impl Stack {
    pub fn modules(&self) -> impl Iterator<Item = &Module> {
        self.0.iter().filter_map(|handler| handler.module.as_ref())
    }

    /// Follows every path. `answer` says what a module may return, and `mark` what to remember once it has: it is given what
    /// is remembered so far. Each path ends with the stack's own answer and what was remembered. `None` when there
    /// are too many states to follow.
    pub fn explore(
        &self,
        answer: impl Fn(&Module) -> Answer,
        mark: impl Fn(u8, &Module, u8) -> u8,
    ) -> Option<HashSet<(u8, u8)>> {
        let mut ends = HashSet::new();
        let first = State {
            at: 0,
            impression: Impression::Undefined,
            status: PERM_DENIED,
            marks: 0,
            started: vec![(Impression::Undefined, PERM_DENIED)],
        };
        let mut seen = HashSet::from([first.clone()]);
        let mut open = vec![first];
        while let Some(mut state) = open.pop() {
            let Some(handler) = self.0.get(state.at) else {
                let undecided = state.status == SUCCESS && state.impression != Impression::Positive;
                let status = if undecided { PERM_DENIED } else { state.status };
                ends.insert((status, state.marks));
                continue;
            };
            let next: Vec<State> = match &handler.module {
                None => {
                    state.started.truncate(handler.level + 1);
                    state.started.push((state.impression, state.status));
                    state.at += 1;
                    vec![state]
                }
                Some(module) => codes(&answer(module), &handler.actions)
                    .into_iter()
                    .map(|code| {
                        let mut state = self.after(handler, &state, code);
                        state.marks = mark(state.marks, module, code);
                        state
                    })
                    .collect(),
            };
            for state in next {
                if seen.insert(state.clone()) {
                    open.push(state);
                }
            }
            if seen.len() > MAX_STATES {
                return None;
            }
        }
        Some(ends)
    }

    /// What libpam's `_pam_dispatch_aux` does once a module has returned.
    fn after(&self, handler: &Handler, state: &State, code: u8) -> State {
        let mut state = state.clone();
        if code == INCOMPLETE {
            // The program is to call again: this call ends here.
            state.impression = Impression::Negative;
            state.status = code;
            state.at = self.0.len();
            return state;
        }
        let action = handler.actions[usize::from(code)];
        match action {
            Action::Ignore => {}
            Action::Reset => {
                let start = state.started.get(handler.level).copied();
                (state.impression, state.status) = start.unwrap_or(state.started[0]);
            }
            Action::Ok | Action::Done => {
                let open = state.impression == Impression::Undefined
                    || (state.impression == Impression::Positive && state.status == SUCCESS);
                if open {
                    state.impression = Impression::Positive;
                    state.status = code;
                }
                if state.impression == Impression::Positive && action == Action::Done {
                    state.at = self.end_of(handler.level, state.at);
                }
            }
            Action::Bad | Action::Die => {
                if state.impression != Impression::Negative {
                    state.impression = Impression::Negative;
                    state.status = if code == IGNORE { PERM_DENIED } else { code };
                }
                if action == Action::Die {
                    state.at = self.end_of(handler.level, state.at);
                }
            }
            Action::Jump(count) => {
                let mut left = count;
                while left > 0 && self.level(state.at + 1).is_some_and(|l| l >= handler.level) {
                    state.at += 1;
                    // A substack is one step.
                    while self.level(state.at + 1).is_some_and(|l| l > handler.level) {
                        state.at += 1;
                    }
                    left -= 1;
                }
                if left > 0 {
                    state.impression = Impression::Negative;
                    state.status = PERM_DENIED;
                }
            }
        }
        state.at += 1;
        state
    }

    fn level(&self, at: usize) -> Option<usize> {
        self.0.get(at).map(|handler| handler.level)
    }

    /// The last line of the substack that `at` is in.
    fn end_of(&self, level: usize, mut at: usize) -> usize {
        while self.level(at + 1).is_some_and(|l| l >= level) {
            at += 1;
        }
        at
    }
}

/// The codes to try: for a module that may return anything, one of each kind that the line and libpam tell apart.
fn codes(answer: &Answer, actions: &Actions) -> Vec<u8> {
    match answer {
        Answer::Codes(codes) => codes.to_vec(),
        Answer::Any => {
            let mut kinds = HashSet::new();
            (0u8..)
                .zip(actions)
                .filter(|(code, action)| {
                    kinds.insert((**action, *code == SUCCESS, *code == IGNORE))
                })
                .map(|(code, _)| code)
                .collect()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::BUDGET;
    use super::super::fake::FakeHost;
    use super::*;

    fn stack_of(host: &FakeHost, name: &str) -> Result<Stack, String> {
        load(&Ctx::new(host, BUDGET), name, Kind::Auth)
    }

    fn one(text: &str) -> Result<Stack, String> {
        stack_of(
            &FakeHost::default().with_file("/etc/pam.d/x", text.as_bytes()),
            "x",
        )
    }

    /// The code that `pam_debug.so auth=CODE` returns.
    fn told(module: &Module) -> u8 {
        let code = module.args[0].strip_prefix("auth=").unwrap();
        CODES.iter().position(|name| *name == code).unwrap() as u8
    }

    #[test]
    fn random_stacks_end_as_libpam_ends_them() {
        // Written by tests/fixtures/facts/pam-dispatch/generate.py: files under "== NAME", then "-> CODE".
        let text = include_str!("../../tests/fixtures/facts/pam-dispatch/cases");
        let mut cases = 0;
        let mut codes = HashSet::new();
        let mut wrong = Vec::new();
        for case in text.split("\n\n").filter(|case| !case.trim().is_empty()) {
            let (files, code) = case.trim().rsplit_once("\n-> ").unwrap();
            let want: u8 = code.parse().unwrap();
            let mut host = FakeHost::default();
            for file in files.split("== ").skip(1) {
                let (name, lines) = file.split_once('\n').unwrap();
                host = host.with_file(&format!("/etc/pam.d/{name}"), lines.as_bytes());
            }
            let stack = stack_of(&host, "main").unwrap_or_else(|e| panic!("{e}: {case}"));
            // Each module returns the one code it is told to.
            let ends = stack
                .explore(
                    |module| Answer::Codes(&ALL[usize::from(told(module))]),
                    |m, _, _| m,
                )
                .unwrap();
            if ends != HashSet::from([(want, 0)]) {
                wrong.push(format!("{ends:?}, not {want}: {case}"));
            }
            codes.insert(want);
            cases += 1;
        }
        assert!(wrong.is_empty(), "{} of {cases}: {}", wrong.len(), wrong[0]);
        assert!(cases >= 400, "{cases}");
        assert!(codes.len() >= 8, "{codes:?}");
    }

    static ALL: [[u8; 1]; 32] = {
        let mut all = [[0]; 32];
        let mut i = 0;
        while i < 32 {
            all[i] = [i as u8];
            i += 1;
        }
        all
    };

    #[test]
    fn a_line_libpam_refuses_or_reads_otherwise_is_an_error() {
        for (line, text) in [
            (1, "auth requird pam_permit.so\n"),
            (
                2,
                "auth required pam_permit.so\nauht required pam_permit.so\n",
            ),
            (1, "auth required\n"),
            (1, "auth required [pam_permit.so]\n"),
            (1, "auth required pam_unix.so [nullok]x\n"),
            (1, "auth required pam_unix.so x[nullok]\n"),
            (1, "auth required pam_unix.so [nu\\]llok]\n"),
            (1, "auth [success=okk default=bad] pam_permit.so\n"),
            (1, "auth [success=0 default=bad] pam_permit.so\n"),
            (1, "auth [succes=ok default=bad] pam_permit.so\n"),
            (1, "auth [success=ok default=bad pam_permit.so\n"),
            (1, "auth [] pam_permit.so\n"),
            (1, "auth required pam_permit.so\r\n"),
            (1, "auth\x0crequired pam_permit.so\n"),
            (1, "auth required pam_\u{e9}\u{fffd}.so\n"),
            (
                2,
                "auth required pam_permit.so\nauth required \\\n\n pam_deny.so\n",
            ),
            (3, "auth required pam_permit.so \\\nx \\\n"),
            (1, "@include\n"),
            (1, "@include a b\n"),
        ] {
            let error = one(text).unwrap_err();
            let want = if text.contains("\\\n\n") { 3 } else { line };
            assert!(
                error.starts_with(&format!("/etc/pam.d/x line {want} is not")),
                "{text:?}: {error}"
            );
        }
        let long = format!("auth required pam_permit.so {}\n", "x".repeat(MAX_LINE));
        assert!(one(&long).is_err());
        assert!(one(&format!("# {}\n", "x".repeat(MAX_LINE))).is_err());
    }

    #[test]
    fn a_reason_never_repeats_the_line() {
        let error = one("auth required pam_x.so secret=hunter2 \u{1}\n").unwrap_err();
        assert!(!error.contains("hunter2"), "{error}");
    }

    #[test]
    fn lines_are_read_as_libpam_reads_them() {
        let stack = one(
            "# comment\n\nAUTH Required /lib/security/pam_a.so x=1 # y\n-auth\t[ success = 2  default=ignore ]\tpam_b.so\nauth required \\\n  pam_c.so [a b] c\nsession required pam_no.so",
        )
        .unwrap();
        let modules: Vec<String> = stack
            .modules()
            .map(|m| format!("{} {:?}", m.name, m.args))
            .collect();
        assert_eq!(
            modules,
            [
                "pam_a.so [\"x=1\"]",
                "pam_b.so []",
                "pam_c.so [\"a b\", \"c\"]"
            ]
        );
    }

    #[test]
    fn includes_are_followed_within_bounds() {
        let host = FakeHost::default()
            .with_file("/etc/pam.d/x", b"@include y\nauth include /etc/pam.d/z\n")
            .with_file("/usr/lib/pam.d/y", b"auth required pam_y.so\n")
            .with_file(
                "/etc/pam.d/z",
                b"auth required pam_z.so\npassword include nothere\n",
            );
        let names: Vec<String> = stack_of(&host, "x")
            .unwrap()
            .modules()
            .map(|m| m.name.clone())
            .collect();
        assert_eq!(names, ["pam_y.so", "pam_z.so"]);

        assert_eq!(
            one("auth include nothere\n").unwrap_err(),
            "/etc/pam.d/nothere does not exist"
        );
        assert_eq!(
            one("@include x\n").unwrap_err(),
            "the PAM files include each other too deeply"
        );
        for path in [
            "/etc/shadow",
            "../shadow",
            "..",
            "/root/x",
            "/etc/pam.d/../shadow",
            "a/b",
        ] {
            let error = one(&format!("@include {path}\n")).unwrap_err();
            assert!(error.contains("outside /etc/pam.d"), "{path}: {error}");
        }
        let denied = host.denying("/etc/pam.d/z");
        assert_eq!(
            stack_of(&denied, "x").unwrap_err(),
            "permission denied reading /etc/pam.d/z"
        );
        // Two files that include each other twice would be read a thousand times.
        let twice = FakeHost::default()
            .with_file("/etc/pam.d/a", b"@include b\n@include b\n")
            .with_file("/etc/pam.d/b", b"@include c\n@include c\n")
            .with_file("/etc/pam.d/c", b"@include d\n@include d\n@include d\n@include d\n@include d\n@include d\n@include d\n@include d\n")
            .with_file("/etc/pam.d/d", b"auth required pam_a.so\n");
        assert!(stack_of(&twice, "a").is_err());
        assert!(twice.log().len() <= MAX_FILES, "{}", twice.log().len());
    }

    #[test]
    fn a_stack_made_to_have_many_paths_is_followed_quickly_or_not_at_all() {
        let line = "auth [success=1 default=ignore auth_err=2 perm_denied=bad user_unknown=reset ignore=ok] pam_x.so\n";
        let stack = one(&line.repeat(MAX_HANDLERS)).unwrap();
        let start = std::time::Instant::now();
        let ends = stack.explore(
            |_| Answer::Any,
            |marks, _, code| marks.wrapping_mul(3) ^ code,
        );
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());
        assert!(ends.is_none_or(|ends| !ends.is_empty()));
        assert!(one(&line.repeat(MAX_HANDLERS + 1)).is_err());
    }
}
