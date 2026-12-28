//! Drop-in configuration directories, read as `systemd-sysctl` and `modprobe` read theirs: every `*.conf` of
//! the directories, in order of file name whatever the directory, and of the files with one name only the first
//! directory's. A link to `/dev/null` is how an administrator switches a file of that name off, so it reads as
//! empty.
//!
//! A file that cannot be read fails the whole set: what it says could change any answer. So does a set of more
//! than [`MAX_TOTAL`]: stock systems have a few kilobytes, and the readers work through all of it at once, with
//! the collection's time and the unit's memory to keep to.

use std::collections::BTreeMap;
use std::io;

use super::{Ctx, io_reason};

const MAX_FILES: usize = 1024;
/// The most bytes in all files of a set together.
const MAX_TOTAL: usize = 512 * 1024;

pub struct DropIn {
    pub path: String,
    pub text: String,
}

/// The files of `dirs`, which are in order of precedence. A directory that does not exist has none.
pub fn read(ctx: &Ctx, dirs: &[&str]) -> Result<Vec<DropIn>, String> {
    let mut paths = BTreeMap::new();
    for dir in dirs {
        let names = match ctx.list(dir, MAX_FILES) {
            Ok(names) => names,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_reason(dir, &e)),
        };
        for name in names {
            if name.ends_with(".conf") && !name.starts_with('.') {
                let path = format!("{dir}/{name}");
                paths.entry(name).or_insert(path);
            }
        }
    }
    let mut files = Vec::new();
    let mut left = MAX_TOTAL;
    for path in paths.into_values() {
        let file = one(ctx, path)?;
        left = left.checked_sub(file.text.len()).ok_or_else(|| {
            let last = dirs.last().copied().unwrap_or_default();
            format!("the files of {last} and the like hold more than {MAX_TOTAL} bytes together")
        })?;
        files.push(file);
    }
    Ok(files)
}

fn one(ctx: &Ctx, path: String) -> Result<DropIn, String> {
    let text = match ctx.read(&path, MAX_TOTAL as u64) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(_) if ctx.link(&path).is_ok_and(|target| target == "/dev/null") => String::new(),
        Err(e) => return Err(io_reason(&path, &e)),
    };
    Ok(DropIn { path, text })
}

/// Whether `name` fits a shell pattern of `*` and `?`. `None` for one with a `[`, which nothing here reads.
/// `name` is one of the agent's own, all ASCII, so a byte is a character.
pub fn fits(pattern: &str, name: &str) -> Option<bool> {
    if pattern.contains('[') {
        return None;
    }
    let (pattern, name) = (pattern.as_bytes(), name.as_bytes());
    let (mut p, mut n) = (0, 0);
    // Where the last `*` was, and how far it reaches so far.
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        match pattern.get(p) {
            Some(b'*') => {
                star = Some((p, n));
                p += 1;
            }
            Some(c) if *c == b'?' || *c == name[n] => {
                p += 1;
                n += 1;
            }
            _ => {
                let Some((at, reach)) = star else {
                    return Some(false);
                };
                star = Some((at, reach + 1));
                p = at + 1;
                n = reach + 1;
            }
        }
    }
    Some(pattern[p..].iter().all(|c| *c == b'*'))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::time::Duration;

    use super::super::fake::FakeHost;
    use super::super::host::RealHost;
    use super::*;
    use crate::test_support::TempDir;

    const DIRS: &[&str] = &["/etc/x.d", "/run/x.d", "/usr/lib/x.d"];

    fn paths(host: &FakeHost) -> Result<Vec<(String, String)>, String> {
        let files = read(&Ctx::new(host, Duration::from_secs(5)), DIRS)?;
        Ok(files.into_iter().map(|f| (f.path, f.text)).collect())
    }

    #[test]
    fn files_are_in_order_of_name_and_the_first_directory_wins() {
        let host = FakeHost::default()
            .with_dir("/etc/x.d", &["b.conf", ".hidden.conf", "README", "z.conf~"])
            .with_dir("/usr/lib/x.d", &["B.conf", "a.conf", "b.conf"])
            .with_file("/etc/x.d/b.conf", b"etc")
            .with_file("/usr/lib/x.d/a.conf", b"a")
            .with_file("/usr/lib/x.d/B.conf", b"B");
        let expected = [
            ("/usr/lib/x.d/B.conf", "B"),
            ("/usr/lib/x.d/a.conf", "a"),
            ("/etc/x.d/b.conf", "etc"),
        ];
        assert_eq!(
            paths(&host).unwrap(),
            expected.map(|(path, text)| (path.to_owned(), text.to_owned()))
        );
        assert_eq!(paths(&FakeHost::default()), Ok(Vec::new()));
    }

    #[test]
    fn a_file_switched_off_is_empty_and_hides_the_others_of_its_name() {
        let host = FakeHost::default()
            .with_dir("/etc/x.d", &["a.conf"])
            .with_dir("/usr/lib/x.d", &["a.conf"])
            .with_file("/usr/lib/x.d/a.conf", b"vendor")
            .with_link("/etc/x.d/a.conf", "/dev/null");
        assert_eq!(
            paths(&host),
            Ok(vec![("/etc/x.d/a.conf".to_owned(), String::new())])
        );
    }

    #[test]
    fn the_same_on_a_real_filesystem() {
        let tmp = TempDir::new();
        let (etc, lib) = (tmp.path("etc"), tmp.path("lib"));
        for dir in [&etc, &lib] {
            std::fs::create_dir(dir).unwrap();
        }
        symlink("/dev/null", etc.join("a.conf")).unwrap();
        std::fs::write(lib.join("a.conf"), "vendor").unwrap();
        std::fs::write(lib.join("b.conf"), "b").unwrap();
        let host = RealHost::new();
        let texts = || {
            let dirs = [etc.to_str().unwrap(), lib.to_str().unwrap()];
            let files = read(&Ctx::new(&host, Duration::from_secs(5)), &dirs)?;
            Ok::<_, String>(files.into_iter().map(|f| f.text).collect::<Vec<_>>())
        };
        assert_eq!(texts(), Ok(vec![String::new(), "b".into()]));
        // A link to a secret file is refused, and so is a broken one.
        for target in ["/etc/shadow", "/nonexistent"] {
            let link = lib.join("c.conf");
            symlink(target, &link).unwrap();
            assert!(texts().is_err(), "{target}");
            std::fs::remove_file(link).unwrap();
        }
    }

    #[test]
    fn a_file_or_directory_that_cannot_be_read_fails_the_set() {
        let host = || {
            FakeHost::default()
                .with_dir("/etc/x.d", &["a.conf", "b.conf"])
                .with_file("/etc/x.d/a.conf", b"a")
        };
        // Listed and gone: a broken link.
        assert_eq!(paths(&host()), Err("/etc/x.d/b.conf does not exist".into()));
        for denied in ["/etc/x.d/a.conf", "/etc/x.d"] {
            assert_eq!(
                paths(&host().denying(denied)),
                Err(format!("permission denied reading {denied}"))
            );
        }
    }

    #[test]
    fn a_set_that_is_too_large_is_refused_in_one_file_and_in_many() {
        let half = vec![b'#'; MAX_TOTAL / 2];
        let host = |names: &[&str]| {
            names.iter().fold(
                FakeHost::default().with_dir("/etc/x.d", names),
                |host, name| host.with_file(&format!("/etc/x.d/{name}"), &half),
            )
        };
        assert_eq!(paths(&host(&["a.conf", "b.conf"])).unwrap().len(), 2);
        assert_eq!(
            paths(&host(&["a.conf", "b.conf", "c.conf"])),
            Err(
                "the files of /usr/lib/x.d and the like hold more than 524288 bytes together"
                    .into()
            )
        );
        let one = host(&["a.conf"]).with_file("/etc/x.d/a.conf", &vec![b'#'; MAX_TOTAL + 1]);
        assert!(paths(&one).is_err());
    }

    #[test]
    fn patterns() {
        for (pattern, name, fits_it) in [
            ("cramfs", "cramfs", true),
            ("cramfs", "cramf", false),
            ("cr*", "cramfs", true),
            ("*fs", "cramfs", true),
            ("*a*f*", "cramfs", true),
            ("*x*", "cramfs", false),
            ("h?s", "hfs", true),
            ("h?s", "hfsplus", false),
            ("*", "", true),
            ("?", "", false),
            ("a*b", "aXbXb", true),
        ] {
            assert_eq!(fits(pattern, name), Some(fits_it), "{pattern} {name}");
        }
        assert_eq!(fits("h[f]s", "hfs"), None);
    }
}
