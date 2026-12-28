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
/// - a `\` at the end of a line joins the next one to it, in a comment too, and before anything else it is dropped
///   ([`logical_lines`]); a `#` starts a comment only at the start of a line;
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
        for line in logical_lines(text) {
            if line.starts_with('#') {
                continue;
            }
            let space = [' ', '\t'];
            let (word, rest) = split_word(&line, space);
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

/// The lines as kmod's `freadline_wrapped` gives them: a `\` takes the next character as it is, whatever it is,
/// except the end of a line, which goes with it. So `\\` at the end of a line is one backslash, and joins nothing.
fn logical_lines(text: &str) -> Vec<String> {
    let mut lines = vec![String::new()];
    let mut characters = text.chars();
    while let Some(c) = characters.next() {
        let (c, escaped) = match c {
            '\\' => match characters.next() {
                Some(next) => (next, true),
                None => break,
            },
            c => (c, false),
        };
        match (c, escaped) {
            ('\n', true) => {}
            ('\n', false) => lines.push(String::new()),
            (c, _) => lines.last_mut().expect("never empty").push(c),
        }
    }
    lines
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

#[cfg(test)]
mod tests {
    use super::super::fake::{FakeHost, server_manifest_parsed};
    use super::super::{Fact, State, collect};
    use super::*;

    const CONFIG: &str = "/boot/config-6.12.0-test";

    /// A host with every module as `state` (`y`, `m`, or left out), none loaded and nothing blocked.
    fn host(state: &str) -> FakeHost {
        let options: String = MODULES
            .iter()
            .filter(|_| !state.is_empty())
            .map(|module| format!("{}={state}\n", module.option))
            .collect();
        FakeHost::default()
            .with_file("/etc/os-release", b"ID=debian\n")
            .with_file(RELEASE, b"6.12.0-test\n")
            .with_file(CONFIG, whole(&options).as_bytes())
            .with_file(PROC_MODULES, b"ext4 1138688 1 - Live 0x0000000000000000\n")
            .with_file(PROC_FILESYSTEMS, b"nodev\tproc\n\text4\n")
    }

    fn whole(options: &str) -> String {
        format!("CONFIG_MODULES=y\n{options}# end of Kernel hacking\n")
    }

    fn with_modprobe(host: FakeHost, text: &str) -> FakeHost {
        host.with_dir("/etc/modprobe.d", &["local.conf"])
            .with_file("/etc/modprobe.d/local.conf", text.as_bytes())
    }

    fn facts(host: &FakeHost) -> std::collections::BTreeMap<String, Fact> {
        collect(host, &server_manifest_parsed())
    }

    fn state(host: &FakeHost, name: &str) -> String {
        let fact = &facts(host)[&format!("kernel_module.{name}")];
        let unreadable = || format!("? {}", fact.reason().unwrap());
        fact.value().as_str().map_or_else(unreadable, str::to_owned)
    }

    #[test]
    fn every_module_is_looked_up_by_its_own_name_and_option() {
        assert_eq!(MODULES.len(), 13);
        for module in MODULES {
            let is = |host: &FakeHost| state(host, &module.key["kernel_module.".len()..]);
            assert_eq!(is(&host("m")), NOT_BLOCKED, "{}", module.name);
            assert_eq!(is(&host("y")), BUILT_IN, "{}", module.name);
            assert_eq!(is(&host("")), NOT_IN_KERNEL, "{}", module.name);
            let one = whole(&format!("{}=m\n", module.option));
            assert_eq!(is(&host("").with_file(CONFIG, one.as_bytes())), NOT_BLOCKED);
            let loaded = format!("{} 16384 0 - Live 0x0000000000000000\n", module.name);
            let loaded = host("m").with_file(PROC_MODULES, loaded.as_bytes());
            assert_eq!(is(&loaded), LOADED, "{}", module.name);
            let block = format!("install {} /bin/false\n", module.name.replace('_', "-"));
            assert_eq!(is(&with_modprobe(host("m"), &block)), BLOCKED);
            assert_eq!(is(&with_modprobe(loaded, &block)), LOADED_BUT_BLOCKED);
            // No configuration of modprobe's reaches a driver in the kernel.
            assert_eq!(is(&with_modprobe(host("y"), &block)), BUILT_IN);
        }
    }

    #[test]
    fn a_name_that_only_starts_the_same_is_another_module() {
        let hfsplus = host("m").with_file(PROC_MODULES, b"hfsplus 1 0 - Live 0x0\n");
        assert_eq!(state(&hfsplus, "hfs"), NOT_BLOCKED);
        // Used by another module: only the first word names the one that is loaded.
        let user = host("m").with_file(PROC_MODULES, b"cdrom 1 2 udf,sr_mod, Live 0x0\n");
        assert_eq!(state(&user, "udf"), NOT_BLOCKED);
    }

    #[test]
    fn without_the_kernels_configuration_only_a_file_system_can_be_judged() {
        let host = || {
            with_modprobe(
                host("m"),
                "install tipc /bin/false\ninstall cramfs /bin/false\n",
            )
        };
        let without = host().without_file(CONFIG);
        assert_eq!(state(&without, "cramfs"), BLOCKED);
        assert_eq!(state(&without, "hfs"), NOT_BLOCKED);
        assert_eq!(
            state(&without, "tipc"),
            "? it may be built into the kernel: /boot/config-6.12.0-test does not exist"
        );
        let built_in = without.with_file(PROC_FILESYSTEMS, b"nodev\tproc\n\tsquashfs\n\tvxfs\n");
        assert_eq!(state(&built_in, "squashfs"), BUILT_IN);
        assert_eq!(state(&built_in, "freevxfs"), BUILT_IN);
        // One that is cut short, or of a kernel without modules, is no configuration.
        for text in [
            "",
            "CONFIG_MODULES=y\nCONFIG_TIPC=m\n",
            "CONFIG_TIPC=m\n# end of Kernel hacking\n",
        ] {
            assert_eq!(
                state(&host().with_file(CONFIG, text.as_bytes()), "tipc"),
                "? it may be built into the kernel: /boot/config-6.12.0-test is not a whole kernel configuration",
                "{text:?}"
            );
        }
        for release in ["", "../../etc/passwd", "6.12 x"] {
            assert_eq!(
                state(&host().with_file(RELEASE, release.as_bytes()), "tipc"),
                "? it may be built into the kernel: /proc/sys/kernel/osrelease is not a plain kernel release"
            );
        }
    }

    #[test]
    fn sources_that_disagree_or_cannot_be_read_are_unreadable() {
        let registered = |state: &str| host(state).with_file(PROC_FILESYSTEMS, b"\thfs\n");
        for option in ["m", ""] {
            assert!(
                state(&registered(option), "hfs").starts_with("? /proc/filesystems has hfs"),
                "{option}"
            );
        }
        assert_eq!(state(&registered("y"), "hfs"), BUILT_IN);
        assert!(state(&host("weird"), "hfs").starts_with("? the kernel's configuration gives"));
        for path in [PROC_MODULES, PROC_FILESYSTEMS] {
            assert_eq!(
                state(&host("m").denying(path), "hfs"),
                format!("? permission denied reading {path}")
            );
        }
        // modprobe's files do not matter to a driver that is built in or left out.
        for (option, expected) in [
            ("y", BUILT_IN),
            ("", NOT_IN_KERNEL),
            ("m", "? permission denied reading /etc/modprobe.d"),
        ] {
            assert_eq!(
                state(&host(option).denying("/etc/modprobe.d"), "hfs"),
                expected
            );
        }
        let gone = facts(&FakeHost::debian13().without_file(PROC_MODULES));
        for (key, _) in keys() {
            assert_eq!(gone[key].state(), State::Unreadable, "{key}");
        }
    }

    // What kmod 34.2's `modprobe -n -v` did with the same lines, 2026-12-27.
    #[test]
    fn modprobes_files_are_read_as_modprobe_reads_them() {
        let judged = |files: &[&str]| {
            let mut all = Modprobe::default();
            for (n, text) in files.iter().enumerate() {
                all.add(&format!("{n}.conf"), text);
            }
            all.block("cramfs").map_err(|_| "unknown")
        };
        let own = "install cramfs /sbin/modprobe --ignore-install cramfs";
        let block = "install cramfs /bin/false";
        for (files, expected) in [
            (vec![block], Ok(BLOCKED)),
            // The first line wins, in one file and across files.
            (vec![block, own], Ok(BLOCKED)),
            (vec![own, block], Err("unknown")),
            (
                vec!["install cramfs /bin/echo one\ninstall cramfs /bin/false"],
                Err("unknown"),
            ),
            (vec!["blacklist cramfs"], Ok(BLACKLISTED)),
            (
                vec!["blacklist cramfs\ninstall cramfs /bin/true"],
                Ok(BLOCKED),
            ),
            (vec!["install cr* /bin/false"], Ok(BLOCKED)),
            (vec!["blacklist cr*"], Ok(NOT_BLOCKED)),
            (vec!["install cr[a]mfs /bin/false"], Err("unknown")),
            (vec!["install cramfs /bin/false # note"], Ok(BLOCKED)),
            (vec!["  install   cramfs    /usr/bin/false  "], Ok(BLOCKED)),
            (vec!["install\tcramfs\t/bin/true"], Ok(BLOCKED)),
            (vec!["install cramfs \\\n/bin/false"], Ok(BLOCKED)),
            // The comment goes on.
            (vec!["# x \\\ninstall cramfs /bin/false"], Ok(NOT_BLOCKED)),
            (vec!["#install cramfs /bin/false"], Ok(NOT_BLOCKED)),
            // A backslash before anything else is dropped: the first line is modprobe's own, or the block.
            (
                vec!["\\install cramfs /bin/echo x\ninstall cramfs /bin/false"],
                Err("unknown"),
            ),
            (
                vec!["install cr\\amfs /bin/echo x\ninstall cramfs /bin/false"],
                Err("unknown"),
            ),
            (
                vec!["# art \\\\\ninstall cramfs /bin/echo x\ninstall cramfs /bin/false"],
                Err("unknown"),
            ),
            (vec!["install cr\\amfs /bin/false"], Ok(BLOCKED)),
            (vec!["install cramfs /bin/false \\"], Ok(BLOCKED)),
            // Bad lines: modprobe says so, and loads the module.
            (vec!["install cramfs"], Ok(NOT_BLOCKED)),
            (vec!["INSTALL cramfs /bin/false"], Ok(NOT_BLOCKED)),
            // An alias does not stop a load by name.
            (vec!["alias fs-cramfs off"], Ok(NOT_BLOCKED)),
            (vec!["install fs-cramfs /bin/false"], Ok(NOT_BLOCKED)),
            // More than a refusal.
            (
                vec!["install cramfs /bin/true; insmod cramfs.ko"],
                Err("unknown"),
            ),
            (vec!["install cramfs /bin/true && x"], Err("unknown")),
            (vec!["install cramfs /opt/bin/false"], Err("unknown")),
        ] {
            assert_eq!(judged(&files), expected, "{files:?}");
        }
    }
}
