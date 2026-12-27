//! Kernel modules that a hardened host does not load (FR-6.9, CIS-KERNEL): `kernel_module.<name>` for each of
//! [`MODULES`], one word:
//!
//! | Word | Meaning |
//! |---|---|
//! | [`LOADED`] | loaded now |
//! | [`LOADED_BUT_BLOCKED`] | loaded now, and `modprobe` is configured not to load it again |
//! | [`BUILT_IN`] | part of the running kernel, which no `modprobe` configuration changes |
//! | [`NOT_IN_KERNEL`] | the running kernel was built without it |
//! | [`BLOCKED`] | not loaded, and `modprobe` is configured not to load it |
//! | [`BLACKLISTED`] | not loaded, and only a `blacklist` line: it is not loaded for a device or a mount, but still by name |
//! | [`NOT_BLOCKED`] | not loaded, and nothing in `modprobe`'s configuration stops it |
//!
//! # What each rests on
//!
//! - **Loaded:** `/proc/modules`.
//! - **Built in, or left out:** the running kernel's own configuration, `/boot/config-<release>`, which Debian's
//!   and Ubuntu's kernel packages ship. A driver that is built in is missing from `/proc/modules` too, so "not
//!   loaded" alone proves nothing. The file must be whole ([`KernelConfig::parse`]): one that is cut short would
//!   look like a kernel without the driver.
//! - Without that file, `/proc/filesystems` can still tell for a file system: a driver in the kernel is
//!   registered from the start. For the others the fact is `unreadable`.
//! - The two must agree. A file system that is registered while its module is not loaded and the configuration
//!   calls it a module, or leaves it out, makes the fact `unreadable`.
//! - **Blocked:** `modprobe`'s configuration ([`Modprobe`]).
//!
//! The agent's unit hides `/usr/lib/modules` (`ProtectKernelModules=yes`), so whether a module's file is on the
//! disk is not known and never claimed. `not_in_kernel` is about how the kernel was built: a module from
//! elsewhere (DKMS) with one of these names would be loaded or not, but is not looked for.
//!
//! Not read: the kernel's command line (`module_blacklist=`, `modprobe.blacklist=`) and
//! `kernel.modules_disabled`. A host that relies on them reads `not_blocked`, which is what its files say.

use std::collections::{HashMap, HashSet};

use serde_json::json;

use super::manifest::FactType;
use super::{Ctx, Outcome, drop_ins, io_reason};

const LOADED: &str = "loaded";
const LOADED_BUT_BLOCKED: &str = "loaded_but_blocked";
const BUILT_IN: &str = "built_in";
const NOT_IN_KERNEL: &str = "not_in_kernel";
const BLOCKED: &str = "blocked";
const BLACKLISTED: &str = "blacklisted";
const NOT_BLOCKED: &str = "not_blocked";

const PROC_MODULES: &str = "/proc/modules";
const PROC_FILESYSTEMS: &str = "/proc/filesystems";
const RELEASE: &str = "/proc/sys/kernel/osrelease";

/// Where kmod 34 looks (modprobe.d(5)); `/lib` is `/usr/lib` on both systems.
const DIRS: &[&str] = &[
    "/etc/modprobe.d",
    "/run/modprobe.d",
    "/usr/local/lib/modprobe.d",
    "/usr/lib/modprobe.d",
];

struct Module {
    key: &'static str,
    /// As `/proc/modules` has it: `_` for `-`.
    name: &'static str,
    /// The kernel configuration's option.
    option: &'static str,
    /// What the driver registers in `/proc/filesystems`, for a file system.
    filesystem: Option<&'static str>,
}

const fn module(
    key: &'static str,
    name: &'static str,
    option: &'static str,
    filesystem: Option<&'static str>,
) -> Module {
    Module {
        key,
        name,
        option,
        filesystem,
    }
}

#[rustfmt::skip]
const MODULES: &[Module] = &[
    module("kernel_module.cramfs", "cramfs", "CONFIG_CRAMFS", Some("cramfs")),
    module("kernel_module.dccp", "dccp", "CONFIG_IP_DCCP", None),
    module("kernel_module.freevxfs", "freevxfs", "CONFIG_VXFS_FS", Some("vxfs")),
    module("kernel_module.hfs", "hfs", "CONFIG_HFS_FS", Some("hfs")),
    module("kernel_module.hfsplus", "hfsplus", "CONFIG_HFSPLUS_FS", Some("hfsplus")),
    module("kernel_module.jffs2", "jffs2", "CONFIG_JFFS2_FS", Some("jffs2")),
    module("kernel_module.overlay", "overlay", "CONFIG_OVERLAY_FS", Some("overlay")),
    module("kernel_module.rds", "rds", "CONFIG_RDS", None),
    module("kernel_module.sctp", "sctp", "CONFIG_IP_SCTP", None),
    module("kernel_module.squashfs", "squashfs", "CONFIG_SQUASHFS", Some("squashfs")),
    module("kernel_module.tipc", "tipc", "CONFIG_TIPC", None),
    module("kernel_module.udf", "udf", "CONFIG_UDF_FS", Some("udf")),
    module("kernel_module.usb_storage", "usb_storage", "CONFIG_USB_STORAGE", None),
];

pub fn keys() -> impl Iterator<Item = (&'static str, FactType)> {
    MODULES.iter().map(|module| (module.key, FactType::String))
}

pub fn read(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let host = Sources {
        // The file systems first: a driver loaded between the two reads is then in the later one only.
        filesystems: words(ctx, PROC_FILESYSTEMS, |line| line.split_whitespace().last()),
        loaded: words(ctx, PROC_MODULES, |line| line.split_whitespace().next()),
        kernel: KernelConfig::read(ctx),
        modprobe: Modprobe::read(ctx),
    };
    MODULES
        .iter()
        .map(|module| match host.state(module) {
            Ok(state) => (module.key, Outcome::Ok(json!(state))),
            Err(reason) => (module.key, Outcome::Unreadable(reason)),
        })
        .collect()
}

/// One word of each line of a `/proc` file.
fn words(
    ctx: &Ctx,
    path: &str,
    word: impl Fn(&str) -> Option<&str>,
) -> Result<HashSet<String>, String> {
    let bytes = ctx
        .read(path, 1024 * 1024)
        .map_err(|e| io_reason(path, &e))?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(text
        .lines()
        .filter_map(|line| word(line).map(str::to_owned))
        .collect())
}

struct Sources {
    filesystems: Result<HashSet<String>, String>,
    loaded: Result<HashSet<String>, String>,
    kernel: Result<KernelConfig, String>,
    modprobe: Result<Modprobe, String>,
}

impl Sources {
    fn state(&self, module: &Module) -> Result<&'static str, String> {
        if self.loaded.as_ref()?.contains(module.name) {
            return Ok(match self.block(module)? {
                BLOCKED => LOADED_BUT_BLOCKED,
                _ => LOADED,
            });
        }
        let registered = match module.filesystem {
            Some(name) => Some(self.filesystems.as_ref()?.contains(name)),
            None => None,
        };
        match (&self.kernel, registered) {
            (Ok(kernel), registered) => match kernel.option(module.option) {
                Some("y") => Ok(BUILT_IN),
                _ if registered == Some(true) => Err(format!(
                    "{PROC_FILESYSTEMS} has {}, which is not a loaded module, and the kernel's configuration does not say it is built in",
                    module.filesystem.unwrap_or(module.name)
                )),
                Some("m") => self.block(module),
                Some(_) => Err(format!(
                    "the kernel's configuration gives {} neither y nor m",
                    module.option
                )),
                None => Ok(NOT_IN_KERNEL),
            },
            (Err(_), Some(true)) => Ok(BUILT_IN),
            (Err(_), Some(false)) => self.block(module),
            (Err(reason), None) => Err(format!("it may be built into the kernel: {reason}")),
        }
    }

    fn block(&self, module: &Module) -> Result<&'static str, String> {
        self.modprobe.as_ref()?.block(module.name)
    }
}

/// The options the running kernel was built with.
struct KernelConfig(HashMap<String, String>);

impl KernelConfig {
    fn read(ctx: &Ctx) -> Result<Self, String> {
        let release = ctx
            .read(RELEASE, 4096)
            .map_err(|e| io_reason(RELEASE, &e))?;
        let release = String::from_utf8_lossy(&release).trim().to_owned();
        let plain = |c: char| c.is_ascii_alphanumeric() || "._+~-".contains(c);
        if release.is_empty() || !release.chars().all(plain) {
            return Err(format!("{RELEASE} is not a plain kernel release"));
        }
        let path = format!("/boot/config-{release}");
        let bytes = ctx
            .read(&path, 4 * 1024 * 1024)
            .map_err(|e| io_reason(&path, &e))?;
        Self::parse(&String::from_utf8_lossy(&bytes))
            .ok_or_else(|| format!("{path} is not a whole kernel configuration"))
    }

    /// `None` for a file that is not a whole configuration of a kernel with modules: the end of its last menu,
    /// "Kernel hacking", is missing, or `CONFIG_MODULES=y` is.
    fn parse(text: &str) -> Option<Self> {
        let options: HashMap<String, String> = text
            .lines()
            .filter(|line| line.starts_with("CONFIG_"))
            .filter_map(|line| line.split_once('='))
            .map(|(name, value)| (name.to_owned(), value.trim().to_owned()))
            .collect();
        let whole = text.lines().any(|line| line == "# end of Kernel hacking")
            && options.get("CONFIG_MODULES").is_some_and(|v| v == "y");
        whole.then_some(Self(options))
    }

    /// `None` when it is not set, or the kernel has no such option any more.
    fn option(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str)
    }
}

/// `modprobe`'s configuration, as kmod 34 applies it (checked against its `modprobe -n -v`):
///
/// - a `\` at the end of a line joins the next one to it, in a comment too; a `#` starts a comment only at the
///   start of a line;
/// - `install <pattern> <command>`: the command runs instead of the load. The **first** line that fits wins, in
///   order of file name and then of line;
/// - `blacklist <name>`: the module's aliases do not load it. Asking for it by name does;
/// - `-` and `_` are the same in a name.
#[derive(Default)]
struct Modprobe {
    /// Pattern, command, file.
    installs: Vec<(String, String, String)>,
    blacklist: HashSet<String>,
}

impl Modprobe {
    fn read(ctx: &Ctx) -> Result<Self, String> {
        let mut all = Self::default();
        for file in drop_ins::read(ctx, DIRS)? {
            all.add(&file.path, &file.text);
        }
        Ok(all)
    }

    fn add(&mut self, file: &str, text: &str) {
        for line in text.replace("\\\n", "").lines() {
            if line.starts_with('#') {
                continue;
            }
            let space = [' ', '\t'];
            let (word, rest) = split_word(line, space);
            let (name, command) = split_word(rest, space);
            if name.is_empty() {
                continue;
            }
            let name = name.replace('-', "_");
            match word {
                "blacklist" => {
                    self.blacklist.insert(name);
                }
                // Without a command modprobe calls it a bad line, and ignores it.
                "install" if !command.is_empty() => {
                    self.installs
                        .push((name, command.trim().to_owned(), file.to_owned()));
                }
                _ => {}
            }
        }
    }

    /// [`BLOCKED`], [`BLACKLISTED`] or [`NOT_BLOCKED`]; an error for a command whose effect is not known.
    fn block(&self, name: &str) -> Result<&'static str, String> {
        for (pattern, command, file) in &self.installs {
            match drop_ins::fits(pattern, name) {
                Some(false) => {}
                Some(true) if loads_nothing(command) => return Ok(BLOCKED),
                Some(true) => {
                    return Err(format!(
                        "{file} runs a command of its own to load {name}, which this agent does not judge"
                    ));
                }
                None => return Err(format!("{file} has a pattern this agent does not read")),
            }
        }
        Ok(if self.blacklist.contains(name) {
            BLACKLISTED
        } else {
            NOT_BLOCKED
        })
    }
}

/// The first word of a line, and what follows it.
fn split_word(line: &str, space: [char; 2]) -> (&str, &str) {
    let line = line.trim_start_matches(space);
    let (word, rest) = line.split_once(space).unwrap_or((line, ""));
    (word, rest.trim_start_matches(space))
}

/// `false` or `true` and nothing else: the two ways to say "do not load it". A shell runs the command, so what
/// follows a `#` is a comment.
fn loads_nothing(command: &str) -> bool {
    let mut words = command.split_whitespace();
    let program = words.next().unwrap_or("");
    let plain = program
        .strip_prefix("/usr/bin/")
        .or_else(|| program.strip_prefix("/bin/"))
        .unwrap_or(program);
    matches!(plain, "false" | "true") && words.next().is_none_or(|word| word.starts_with('#'))
}
