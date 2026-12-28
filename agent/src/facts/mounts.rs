//! Mounts (FR-6.9, CIS-MOUNTS): for each path of [`PATHS`], `mount.<path>.partition`, whether it is a file system of
//! its own, and `mount.<path>.nodev`, `.nosuid` and `.noexec`, whether that option is set there.
//!
//! - **Source:** `/proc/1/mountinfo`, the mounts as process 1 sees them, which are the host's. The agent's own
//!   table (`/proc/self/mountinfo`) is never read: its unit gives it a read-only `/home`, and a `/tmp` and `/var/tmp`
//!   of its own with other options. Where process 1 is hidden, or is this agent (a private process namespace), every fact is
//!   `unreadable`.
//! - **Which mount is in effect** follows the kernel's own lookup, from the root down by parent ids. A path can be
//!   mounted on several times, and the last one counts; one hidden by a mount above it does not.
//! - **`partition`** is `separate`, `same_filesystem` (a mount with options of its own, but its file system also holds
//!   something outside the path, so they share the space: [`shares`]) or `not_mounted`.
//! - **A mount below a path** has options of its own, and is not looked for.
//! - **An option** is `set`, `not_set` or `not_mounted`: without a mount of its own a path has no options to set.
//! - **Unknown** is `unreadable`: an automount that nothing has mounted yet (looking would mount it), and a path
//!   that is a symbolic link.

use std::collections::{HashMap, HashSet};
use std::io;

use serde_json::json;

use super::manifest::FactType;
use super::{Ctx, Outcome, io_reason};
use crate::collect::disk::unescape;

const MOUNTINFO: &str = "/proc/1/mountinfo";
/// The link the kernel resolves to the reader's own process id.
const OWN_PROCESS: &str = "/proc/self";
/// A host with a thousand containers has a few megabytes.
const MAX_BYTES: u64 = 16 * 1024 * 1024;
/// The mounts kept: those that can decide an answer. They take about 35 MB, and the unit may use 128.
const MAX_KEPT: usize = 50_000;

const SEPARATE: &str = "separate";
const SAME_FILESYSTEM: &str = "same_filesystem";
const NOT_MOUNTED: &str = "not_mounted";
const SET: &str = "set";
const NOT_SET: &str = "not_set";

/// Each path with its keys. A key's last part is `partition` or the option's name.
const PATHS: &[(&str, &[&str])] = &[
    (
        "/tmp",
        &[
            "mount.tmp.partition",
            "mount.tmp.nodev",
            "mount.tmp.nosuid",
            "mount.tmp.noexec",
        ],
    ),
    (
        "/dev/shm",
        &[
            "mount.dev_shm.partition",
            "mount.dev_shm.nodev",
            "mount.dev_shm.nosuid",
            "mount.dev_shm.noexec",
        ],
    ),
    (
        "/home",
        &[
            "mount.home.partition",
            "mount.home.nodev",
            "mount.home.nosuid",
        ],
    ),
    (
        "/var",
        &["mount.var.partition", "mount.var.nodev", "mount.var.nosuid"],
    ),
    (
        "/var/tmp",
        &[
            "mount.var_tmp.partition",
            "mount.var_tmp.nodev",
            "mount.var_tmp.nosuid",
            "mount.var_tmp.noexec",
        ],
    ),
    (
        "/var/log",
        &[
            "mount.var_log.partition",
            "mount.var_log.nodev",
            "mount.var_log.nosuid",
            "mount.var_log.noexec",
        ],
    ),
    (
        "/var/log/audit",
        &[
            "mount.var_log_audit.partition",
            "mount.var_log_audit.nodev",
            "mount.var_log_audit.nosuid",
            "mount.var_log_audit.noexec",
        ],
    ),
];

pub fn keys() -> impl Iterator<Item = (&'static str, FactType)> {
    PATHS
        .iter()
        .flat_map(|(_, keys)| keys.iter().map(|key| (*key, FactType::String)))
}

pub fn read(ctx: &Ctx) -> HashMap<&'static str, Outcome> {
    let table = host_mounts(ctx);
    let found: Vec<_> = PATHS
        .iter()
        .map(|(path, _)| match &table {
            Ok(table) => find(ctx, table, path).map(|place| (table, place)),
            Err(reason) => Err(reason.clone()),
        })
        .collect();
    // The other paths' file systems, for the ones that share one.
    let places: Vec<(&str, &Mount)> = PATHS
        .iter()
        .zip(&found)
        .filter_map(|((path, _), found)| {
            let (_, place) = found.as_ref().ok()?;
            Some((*path, place.as_ref()?.mount))
        })
        .collect();
    let mut outcomes = HashMap::new();
    for ((path, keys), found) in PATHS.iter().zip(&found) {
        let found = found.as_ref().map(|(table, place)| {
            let place = place.as_ref()?;
            Some((place.mount, shares(table, &places, path, place)))
        });
        for key in *keys {
            let what = key.rsplit('.').next().unwrap_or(key);
            outcomes.insert(
                *key,
                match &found {
                    Ok(place) => Outcome::Ok(json!(word(*place, what))),
                    Err(reason) => Outcome::Unreadable((*reason).clone()),
                },
            );
        }
    }
    outcomes
}

/// `place`: the mount in effect and whether it shares its file system.
fn word(place: Option<(&Mount, bool)>, what: &str) -> &'static str {
    match place {
        None => NOT_MOUNTED,
        Some((_, true)) if what == "partition" => SAME_FILESYSTEM,
        Some((_, false)) if what == "partition" => SEPARATE,
        Some((mount, _)) => {
            if mount.options.split(',').any(|option| option == what) {
                SET
            } else {
                NOT_SET
            }
        }
    }
}

/// Whether the file system of `path`'s mount also holds something outside the path:
///
/// - a directory above it (a bind mount or subvolume of the root disk);
/// - another of [`PATHS`] that is not inside it;
/// - the rest of the disk, when only a directory of it is mounted here. A btrfs subvolume looks the same, and can be all that a
///   disk is used for: it shares when another part of that file system is mounted outside the path.
fn shares(table: &Table, places: &[(&str, &Mount)], path: &str, place: &Place) -> bool {
    let mount = place.mount;
    if place.above.contains(&mount.device.as_str())
        || places.iter().any(|(other, at)| {
            at.device == mount.device && !within(other.as_bytes(), path.as_bytes())
        })
    {
        return true;
    }
    if !mount.btrfs {
        return mount.root != b"/";
    }
    table.btrfs.iter().any(|other| {
        other.device == mount.device
            && !within(&other.point, path.as_bytes())
            && !within(&other.root, &mount.root)
    })
}

/// Whether `path` is `top` or inside it.
fn within(path: &[u8], top: &[u8]) -> bool {
    top == b"/"
        || path
            .strip_prefix(top)
            .is_some_and(|rest| rest.is_empty() || rest[0] == b'/')
}

/// One line of `mountinfo` (proc_pid_mountinfo(5)).
#[derive(Debug)]
struct Mount {
    id: u32,
    parent: u32,
    /// `major:minor` of the file system: the same for each of a btrfs file system's subvolumes.
    device: String,
    /// Which of the file system's directories is mounted, as the kernel escapes it.
    root: Vec<u8>,
    point: Vec<u8>,
    /// The mount's own options, which is where nodev, nosuid and noexec are; not the file system's.
    options: String,
    autofs: bool,
    btrfs: bool,
}

#[derive(Debug, Default)]
struct Table {
    /// The mounts at the paths of [`PATHS`] and the directories above them, by the mount they are on.
    on: HashMap<u32, Vec<Mount>>,
    /// Every btrfs mount.
    btrfs: Vec<BtrfsMount>,
}

#[derive(Debug)]
struct BtrfsMount {
    device: String,
    root: Vec<u8>,
    point: Vec<u8>,
}

/// The mount in effect at a path that has one.
#[derive(Debug)]
struct Place<'a> {
    mount: &'a Mount,
    /// The file systems of the directories above it.
    above: Vec<&'a str>,
}

fn host_mounts(ctx: &Ctx) -> Result<Table, String> {
    match ctx.link(OWN_PROCESS) {
        Ok(own) if own == "1" => {
            return Err(
                "the agent runs in a process namespace of its own, so the host's mounts cannot be seen"
                    .into(),
            );
        }
        Ok(_) => {}
        Err(e) => return Err(io_reason(OWN_PROCESS, &e)),
    }
    let bytes = ctx
        .read(MOUNTINFO, MAX_BYTES)
        .map_err(|e| io_reason(MOUNTINFO, &e))?;
    parse(&bytes)
}

/// Every line is checked: one that cannot be parsed makes the whole table unknown, since it could be the mount that counts.
fn parse(bytes: &[u8]) -> Result<Table, String> {
    let mut table = Table::default();
    let mut kept = 0;
    for line in bytes.split(|b| *b == b'\n').filter(|l| !l.is_empty()) {
        let mount =
            mount(line).ok_or_else(|| format!("{MOUNTINFO} has a line that is not a mount"))?;
        let decides = on_the_way(&mount.point);
        kept += usize::from(mount.btrfs || decides);
        if kept > MAX_KEPT {
            return Err(format!("{MOUNTINFO} has more mounts than this agent keeps"));
        }
        if mount.btrfs {
            table.btrfs.push(BtrfsMount {
                device: mount.device.clone(),
                root: mount.root.clone(),
                point: mount.point.clone(),
            });
        }
        if decides {
            table.on.entry(mount.parent).or_default().push(mount);
        }
    }
    Ok(table)
}

fn mount(line: &[u8]) -> Option<Mount> {
    let text = |field: &[u8]| std::str::from_utf8(field).ok().map(str::to_owned);
    let mut fields = line.split(|b| *b == b' ');
    let id = text(fields.next()?)?.parse().ok()?;
    let parent = text(fields.next()?)?.parse().ok()?;
    let device = text(fields.next()?)?;
    let root = fields.next()?.to_vec();
    let point = unescape(fields.next()?);
    let options = text(fields.next()?)?;
    // Any number of optional fields, then a dash, then the file system's type.
    fields.find(|field| *field == b"-")?;
    let kind = fields.next()?;
    (device.contains(':') && point.starts_with(b"/")).then_some(Mount {
        id,
        parent,
        device,
        root,
        point,
        options,
        autofs: kind == b"autofs",
        btrfs: kind == b"btrfs",
    })
}

/// Whether a mount there can decide a path's answer: at the path itself or at a directory above it.
fn on_the_way(point: &[u8]) -> bool {
    PATHS.iter().any(|(path, _)| within(path.as_bytes(), point))
}

/// The mount in effect at `path`, or `None` when it is an ordinary directory of the file system above it (or does not exist).
fn find<'a>(ctx: &Ctx, table: &'a Table, path: &str) -> Result<Option<Place<'a>>, String> {
    let mut current = root(table)?;
    let mut above: Vec<&str> = Vec::new();
    let mut own = false;
    // `/var/log` is looked up as `/var`, then `/var/log`.
    let ends = path.match_indices('/').skip(1).map(|(at, _)| at);
    for end in ends.chain([path.len()]) {
        let step = &path[..end];
        above.push(&current.device);
        let top = top_at(table, current, step)?;
        own = top.is_some();
        match top {
            Some(top) => current = top,
            // Nothing is mounted there, and to look would mount it.
            None if current.autofs => return Err(not_mounted_yet(step)),
            None if is_link(ctx, step)? => {
                return Err(format!(
                    "{step} is a symbolic link, which this agent does not follow for its mounts"
                ));
            }
            None => {}
        }
    }
    if current.autofs {
        return Err(not_mounted_yet(path));
    }
    Ok(own.then_some(Place {
        mount: current,
        above,
    }))
}

fn not_mounted_yet(path: &str) -> String {
    format!("{path} is an automount, and nothing is mounted there now")
}

/// Process 1's root: the mount at `/` that is on no other of them. One mounted over it later is on it, and no path
/// leads there.
fn root(table: &Table) -> Result<&Mount, String> {
    let at_root = || table.on.values().flatten().filter(|m| m.point == b"/");
    let ids: HashSet<u32> = at_root().map(|m| m.id).collect();
    let mut roots = at_root().filter(|m| m.parent == m.id || !ids.contains(&m.parent));
    match (roots.next(), roots.next()) {
        (Some(root), None) => Ok(root),
        _ => Err(format!("{MOUNTINFO} does not show one root file system")),
    }
}

/// The last of the mounts at `path` on `below`: each is on the one before it.
fn top_at<'a>(table: &'a Table, below: &'a Mount, path: &str) -> Result<Option<&'a Mount>, String> {
    let mut top = below;
    let mut seen = HashSet::from([below.id]);
    loop {
        let mut on_it = table.on.get(&top.id).into_iter().flatten();
        let mut next = || on_it.find(|m| m.id != m.parent && m.point == path.as_bytes());
        match (next(), next()) {
            (None, _) => return Ok((top.id != below.id).then_some(top)),
            (Some(next), None) if seen.insert(next.id) => top = next,
            _ => {
                return Err(format!(
                    "{MOUNTINFO} does not show which mount at {path} is the last"
                ));
            }
        }
    }
}

/// Whether a path with no mount of the host's is a symbolic link. The agent has its own mount at some of them, but the
/// link would be in the directory above, which it sees as the host does.
fn is_link(ctx: &Ctx, path: &str) -> Result<bool, String> {
    match ctx.link(path) {
        Ok(_) => Ok(true),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::InvalidInput | io::ErrorKind::NotFound
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(io_reason(path, &e)),
    }
}

#[cfg(test)]
mod tests {
    use super::super::fake::{FakeHost, server_manifest_parsed};
    use super::super::{Fact, collect};
    use super::*;

    /// A host with one root file system and these mounts besides.
    fn table(more: &str) -> String {
        format!(
            "59 58 254:0 / / rw,relatime - ext4 /dev/vda rw\n\
             22 59 0:21 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n\
             24 59 0:6 / /dev rw,nosuid,relatime - devtmpfs devtmpfs rw,mode=755\n\
             26 24 0:24 / /dev/shm rw,nosuid,nodev shared:3 - tmpfs tmpfs rw\n{more}"
        )
    }

    fn host(more: &str) -> FakeHost {
        FakeHost::debian13().with_file(MOUNTINFO, table(more).as_bytes())
    }

    /// The words for `path`, partition first; or the reason, which is the same for all of them.
    fn words(host: &FakeHost, path: &str) -> String {
        let facts = collect(host, &server_manifest_parsed());
        let (_, keys) = PATHS.iter().find(|(p, _)| *p == path).unwrap();
        let words: Vec<&str> = keys
            .iter()
            .map(|key| match &facts[*key] {
                Fact::Ok(word) => word.as_str().unwrap(),
                Fact::Unreadable(reason) | Fact::Unsupported(reason) => reason,
            })
            .collect();
        if words.iter().all(|word| *word == words[0]) {
            return words[0].to_owned();
        }
        words.join(" ")
    }

    #[test]
    fn each_path_has_a_key_for_its_partition_and_for_each_option() {
        assert_eq!(keys().count(), 26);
        for (path, keys) in PATHS {
            let name = format!("mount.{}.", path[1..].replace('/', "_"));
            let parts: Vec<_> = keys
                .iter()
                .map(|k| k.strip_prefix(&name).unwrap())
                .collect();
            assert_eq!(
                parts,
                &["partition", "nodev", "nosuid", "noexec"][..parts.len()]
            );
        }
    }

    #[test]
    fn a_missing_mount_is_not_a_missing_option() {
        let host =
            host("40 59 254:1 / /home rw,nosuid,relatime shared:9 master:1 - ext4 /dev/vdb rw\n");
        assert_eq!(words(&host, "/home"), "separate not_set set");
        assert_eq!(words(&host, "/dev/shm"), "separate set set not_set");
        assert_eq!(words(&host, "/var"), NOT_MOUNTED);
        assert_eq!(words(&host, "/var/log/audit"), NOT_MOUNTED);
        // An option of the file system's own, or one that only starts like it, is not the mount's.
        let host = self::host("40 59 0:30 / /home rw,nodevices - fuse.x x rw,nodev,nosuid\n");
        assert_eq!(words(&host, "/home"), "separate not_set not_set");
    }

    // The table and the answers of a running kernel (Linux 6.18, 2026-12-27): statvfs and the device numbers agreed on each.
    #[test]
    fn the_last_mount_at_a_path_counts_and_one_that_is_covered_does_not() {
        let first = "89 59 0:45 / /var/tmp rw,nosuid,nodev,noexec,relatime - tmpfs a rw\n\
                     90 89 0:46 / /var/tmp rw,nodev,relatime - tmpfs b rw\n\
                     91 59 254:0 /var/log/audit /var/log/audit rw,nosuid,nodev,noexec,relatime - ext4 /dev/vda rw\n";
        let host_1 = host(first);
        assert_eq!(words(&host_1, "/var/tmp"), "separate set not_set not_set");
        assert_eq!(
            words(&host_1, "/var/log/audit"),
            "same_filesystem set set set"
        );
        // /var is mounted over them, with a /var/log of its own.
        let second = format!(
            "{first}94 59 0:49 / /var rw,nodev,relatime - tmpfs v1 rw\n\
             95 94 0:50 / /var/log rw,noexec,relatime - tmpfs l1 rw\n"
        );
        let host_2 = host(&second);
        assert_eq!(words(&host_2, "/var"), "separate set not_set");
        assert_eq!(words(&host_2, "/var/tmp"), NOT_MOUNTED);
        assert_eq!(words(&host_2, "/var/log"), "separate not_set not_set set");
        assert_eq!(words(&host_2, "/var/log/audit"), NOT_MOUNTED);
        // And again: that /var/log is covered too. A mount over / changes nothing for process 1.
        let third = format!(
            "{second}96 94 0:51 / /var rw,nosuid,relatime - tmpfs v2 rw\n\
             97 59 0:52 / / rw,nodev,nosuid,noexec,relatime - tmpfs r2 rw\n"
        );
        let host_3 = host(&third);
        assert_eq!(words(&host_3, "/var"), "separate not_set set");
        assert_eq!(words(&host_3, "/var/log"), NOT_MOUNTED);
        // The order of the lines says nothing.
        let reversed: Vec<&str> = third.lines().rev().collect();
        let host_4 = host(&(reversed.join("\n") + "\n"));
        assert_eq!(words(&host_4, "/var"), "separate not_set set");
    }

    #[test]
    fn a_mount_that_shares_its_file_system_is_not_separate() {
        let var = "41 59 254:1 / /var rw - ext4 /dev/vdb rw\n\
                   42 41 254:2 / /var/log rw - ext4 /dev/vdc rw\n";
        // On /var's disk again, two directories up. What is inside a path takes nothing from it.
        let host_1 = host(&format!(
            "{var}43 42 254:1 /audit /var/log/audit rw - ext4 /dev/vdb rw\n"
        ));
        assert_eq!(words(&host_1, "/var"), "separate not_set not_set");
        assert_eq!(
            words(&host_1, "/var/log/audit"),
            "same_filesystem not_set not_set not_set"
        );
        // A directory of another path's disk: neither has the disk for itself.
        let host_2 = host(&format!(
            "{var}44 59 254:2 /tmp /tmp rw - ext4 /dev/vdc rw\n"
        ));
        for path in ["/tmp", "/var/log"] {
            assert_eq!(
                words(&host_2, path),
                "same_filesystem not_set not_set not_set"
            );
        }
        // The same, mounted whole in both places.
        let host_3 = host(
            "40 59 0:33 / /tmp rw,nodev - tmpfs t rw\n\
             41 59 0:33 / /var/tmp rw,nosuid - tmpfs t rw\n",
        );
        assert_eq!(
            words(&host_3, "/tmp"),
            "same_filesystem set not_set not_set"
        );
        assert_eq!(
            words(&host_3, "/var/tmp"),
            "same_filesystem not_set set not_set"
        );
        // Two directories of a disk that is mounted nowhere else; and one alone, as under an overlay root whose upper layer
        // is on that disk.
        let host_4 = host(
            "40 59 254:3 /log /var/log rw - ext4 /dev/vdd rw\n\
             41 59 254:3 /tmp /tmp rw - ext4 /dev/vdd rw\n\
             42 59 254:4 /home /home rw,nodev - ext4 /dev/vde rw\n",
        );
        for path in ["/tmp", "/var/log"] {
            assert!(
                words(&host_4, path).starts_with("same_filesystem "),
                "{path}"
            );
        }
        assert_eq!(words(&host_4, "/home"), "same_filesystem set not_set");
        // A share of a directory inside it, mounted elsewhere, leaves /home what it was.
        let host_5 = host(
            "40 59 254:1 / /home rw - ext4 /dev/vdb rw\n\
             41 59 254:1 /share /srv/share rw - ext4 /dev/vdb rw\n",
        );
        assert_eq!(words(&host_5, "/home"), "separate not_set not_set");
    }

    #[test]
    fn a_btrfs_subvolume_is_separate_only_with_the_disk_to_itself() {
        let home = |more: &str| {
            let table = format!(
                "40 59 0:40 /@home /home rw,nodev - btrfs /dev/vdb rw,subvol=/@home\n{more}"
            );
            words(&host(&table), "/home")
        };
        let separate = "separate set not_set";
        let shared = "same_filesystem set not_set";
        assert_eq!(home(""), separate);
        // Another subvolume, or the whole volume, mounted outside /home.
        assert_eq!(
            home("41 59 0:40 /@srv /srv rw - btrfs /dev/vdb rw\n"),
            shared
        );
        assert_eq!(
            home("41 59 0:40 /@home2 /homes rw - btrfs /dev/vdb rw\n"),
            shared
        );
        assert_eq!(
            home("41 59 0:40 / /mnt/all rw - btrfs /dev/vdb rw\n"),
            shared
        );
        // Mounted inside /home; a directory or all of /home elsewhere; another disk's.
        for more in [
            "41 40 0:40 /@snapshots /home/.snapshots rw - btrfs /dev/vdb rw\n",
            "41 59 0:40 /@home/share /srv/share rw - btrfs /dev/vdb rw\n",
            "41 59 0:40 /@home /srv/home rw - btrfs /dev/vdb rw\n",
            "41 59 0:41 /@srv /srv rw - btrfs /dev/vdc rw\n",
        ] {
            assert_eq!(home(more), separate, "{more}");
        }
        // The root disk's subvolume, whose root file system is btrfs too.
        let root = "59 58 0:40 /@ / rw - btrfs /dev/vda rw\n\
                    40 59 0:40 /@home /home rw - btrfs /dev/vda rw\n";
        let host = FakeHost::debian13().with_file(MOUNTINFO, root.as_bytes());
        assert_eq!(words(&host, "/home"), "same_filesystem not_set not_set");
    }

    // The kernel's own limit is 100,000 mounts in a namespace (fs.mount-max), wherever they are.
    #[test]
    fn a_huge_table_takes_little_time_or_is_refused() {
        let stacked = |name: &str, count: u32| {
            let mut more = String::new();
            for n in 0..count {
                let parent = if n == 0 { 59 } else { 999 + n };
                more += &format!("{} {parent} 0:9 / {name} rw - tmpfs t rw\n", 1000 + n);
            }
            table(&more)
        };
        for (name, count) in [("/var", 49_990), ("/", 49_990), ("/elsewhere", 100_000)] {
            let started = std::time::Instant::now();
            let parsed = parse(stacked(name, count).as_bytes()).unwrap();
            let top = top_at(&parsed, root(&parsed).unwrap(), "/var").unwrap();
            assert_eq!(
                top.map(|m| m.id),
                (name == "/var").then_some(999 + count),
                "{name}"
            );
            assert!(started.elapsed().as_secs() < 5, "{name}");
        }
        assert_eq!(
            parse(stacked("/var", 50_000).as_bytes()).unwrap_err(),
            "/proc/1/mountinfo has more mounts than this agent keeps"
        );
    }

    #[test]
    fn an_automount_is_known_only_once_something_is_mounted() {
        const AUTOFS: &str =
            "40 59 0:40 / /home rw,relatime - autofs systemd-1 rw,fd=52,pgrp=1,timeout=0,direct\n";
        let reason = "/home is an automount, and nothing is mounted there now";
        assert_eq!(words(&host(AUTOFS), "/home"), reason);
        let used = format!("{AUTOFS}41 40 254:1 / /home rw,nodev - ext4 /dev/vdb rw\n");
        assert_eq!(words(&host(&used), "/home"), "separate set not_set");
        // Below one, too: not looked at, since that would mount it. What is mounted below it is known.
        let var = host(
            "40 59 0:40 / /var rw,relatime - autofs /etc/auto.var rw\n\
             41 40 254:1 / /var/tmp rw,nodev - ext4 /dev/vdb rw\n",
        )
        .with_link("/var/log", "/data/log");
        assert_eq!(words(&var, "/var/tmp"), "separate set not_set not_set");
        assert_eq!(
            words(&var, "/var/log/audit"),
            "/var/log is an automount, and nothing is mounted there now"
        );
    }

    #[test]
    fn a_symbolic_link_is_not_judged() {
        let host = host("40 59 254:1 / /srv rw,nodev - ext4 /dev/vdb rw\n")
            .with_link("/home", "/srv/home")
            .with_link("/var/log", "../srv/log");
        assert_eq!(
            words(&host, "/home"),
            "/home is a symbolic link, which this agent does not follow for its mounts"
        );
        assert!(words(&host, "/var/log/audit").starts_with("/var/log is a symbolic link"));
        assert_eq!(words(&host, "/var"), NOT_MOUNTED);
        let denied = self::host("").denying("/home");
        assert_eq!(words(&denied, "/home"), "permission denied reading /home");
    }

    #[test]
    fn escaped_paths_are_compared_as_they_are() {
        let host = host(
            "40 59 0:30 / /home\\040 rw,nodev - tmpfs a rw\n\
             41 59 0:31 / /var\\134tmp rw,nodev - tmpfs b rw\n\
             42 59 0:32 / /mnt/a\\040-\\040b rw - tmpfs c\\040d rw\n\
             43 59 0:33 / /\\150ome rw,nosuid - tmpfs  rw\n",
        );
        assert_eq!(words(&host, "/home"), "separate not_set set");
        assert_eq!(words(&host, "/var"), NOT_MOUNTED);
    }

    #[test]
    fn the_agents_own_mounts_are_never_the_answer() {
        const OWN: &str = "/proc/self/mountinfo";
        let own = table("40 59 254:0 /home /home ro,nodev,nosuid - ext4 /dev/vda rw\n");
        let unreadable = |host: FakeHost, reason: &str| {
            let host = host.with_file(OWN, own.as_bytes());
            for (path, _) in PATHS {
                assert_eq!(words(&host, path), reason, "{path}");
            }
            assert!(!host.log().iter().any(|line| line.contains(OWN)));
        };
        let gone = FakeHost::debian13().without_file(MOUNTINFO);
        unreadable(gone, "/proc/1/mountinfo does not exist");
        let denied = FakeHost::debian13().denying(MOUNTINFO);
        unreadable(denied, "permission denied reading /proc/1/mountinfo");
        let first = FakeHost::debian13().with_link(OWN_PROCESS, "1");
        unreadable(
            first,
            "the agent runs in a process namespace of its own, so the host's mounts cannot be seen",
        );
        let unknown = FakeHost::debian13().denying(OWN_PROCESS);
        unreadable(unknown, "permission denied reading /proc/self");
    }

    #[test]
    fn a_table_that_does_not_add_up_is_unreadable() {
        let line = "/proc/1/mountinfo has a line that is not a mount";
        let root = "/proc/1/mountinfo does not show one root file system";
        for (text, reason) in [
            (String::new(), root),
            (table("nonsense\n"), line),
            // Cut short, before the file system's type.
            (table("40 59 254:1 / /home rw,nodev"), line),
            (table("40 59 254:1 / /home rw,nodev shared:1 -"), line),
            (table("x 59 254:1 / /home rw - ext4 /dev/vdb rw\n"), line),
            (table("40 59 254:1 / home rw - ext4 /dev/vdb rw\n"), line),
            (table("40 41 254:1 / / rw - ext4 /dev/vdb rw\n"), root),
            // Two on one, and two each on the other.
            (
                table("40 59 0:1 / /tmp rw - tmpfs a rw\n41 59 0:2 / /tmp rw - tmpfs b rw\n"),
                "/proc/1/mountinfo does not show which mount at /tmp is the last",
            ),
            (
                table(
                    "40 41 0:1 / /tmp rw - tmpfs a rw\n41 40 0:2 / /tmp rw - tmpfs b rw\n40 59 0:1 / /tmp rw - tmpfs a rw\n",
                ),
                "/proc/1/mountinfo does not show which mount at /tmp is the last",
            ),
        ] {
            let host = FakeHost::debian13().with_file(MOUNTINFO, text.as_bytes());
            assert_eq!(words(&host, "/tmp"), reason, "{text}");
        }
    }
}
