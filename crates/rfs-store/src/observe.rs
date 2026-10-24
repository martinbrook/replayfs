//! Computing and re-checking [`Observation`]s against the real filesystem.
//!
//! The tracer calls these at the moment a traced syscall returns (the action is
//! stopped, so its view and ours agree); `rfs-exec` calls [`verify`] at lookup
//! time. Using one implementation for both is what keeps record and lookup
//! consistent.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::hashcache::HashCache;
use crate::{Digest, FileKind, Observation, Read};

pub fn kind_of(ft: fs::FileType) -> FileKind {
    if ft.is_file() {
        FileKind::File
    } else if ft.is_dir() {
        FileKind::Dir
    } else if ft.is_symlink() {
        FileKind::Symlink
    } else {
        FileKind::Other
    }
}

/// ENOENT and ENOTDIR are both "this path does not resolve".
pub fn is_absent(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOTDIR)
}

/// /proc, /sys and /dev: never hash content there; values are volatile or
/// device streams. Policy for these paths lives in rfs-exec.
pub fn is_pseudo(path: &Path) -> bool {
    path.starts_with("/proc") || path.starts_with("/sys") || path.starts_with("/dev")
}

fn meta(path: &Path, follow: bool) -> io::Result<fs::Metadata> {
    if follow {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    }
}

fn absent_or<T>(r: io::Result<T>, f: impl FnOnce(T) -> io::Result<Observation>) -> io::Result<Observation> {
    match r {
        Ok(v) => f(v),
        Err(e) if is_absent(&e) => Ok(Observation::Absent),
        Err(e) => Err(e),
    }
}

pub fn observe_kind(path: &Path, follow: bool) -> io::Result<Observation> {
    absent_or(meta(path, follow), |m| {
        Ok(Observation::Kind {
            kind: kind_of(m.file_type()),
        })
    })
}

pub fn observe_stat(path: &Path, follow: bool) -> io::Result<Observation> {
    absent_or(meta(path, follow), |m| {
        let kind = kind_of(m.file_type());
        Ok(Observation::Stat {
            kind,
            size: (kind == FileKind::File).then_some(m.len()),
            exec: m.permissions().mode() & 0o111 != 0,
        })
    })
}

/// Content observation. Non-regular files (and anything under /proc, /sys,
/// /dev) degrade to a kind observation.
pub fn observe_file(path: &Path, follow: bool, hc: &HashCache) -> io::Result<Observation> {
    absent_or(meta(path, follow), |m| {
        let kind = kind_of(m.file_type());
        if kind != FileKind::File || is_pseudo(path) {
            return Ok(Observation::Kind { kind });
        }
        absent_or(hc.hash_file(path), |hash| Ok(Observation::File { hash }))
    })
}

pub fn observe_link(path: &Path) -> io::Result<Observation> {
    match fs::read_link(path) {
        Ok(t) => Ok(Observation::Link { target: Some(t) }),
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => Ok(Observation::Link { target: None }),
        Err(e) if is_absent(&e) => Ok(Observation::Absent),
        Err(e) => Err(e),
    }
}

pub fn listing_digest<'a>(names: impl IntoIterator<Item = &'a OsStr>) -> Digest {
    let set: BTreeSet<&[u8]> = names
        .into_iter()
        .map(|n| n.as_bytes())
        .filter(|n| *n != b"." && *n != b"..")
        .collect();
    let mut h = blake3::Hasher::new();
    for n in set {
        h.update(n);
        h.update(b"\0");
    }
    Digest(*h.finalize().as_bytes())
}

/// Listing observation of a directory as it is now, skipping names for which
/// `exclude` returns true (the action's own outputs).
pub fn observe_dir(path: &Path, exclude: &dyn Fn(&Path) -> bool) -> io::Result<Observation> {
    absent_or(fs::metadata(path), |m| {
        if !m.is_dir() {
            return Ok(Observation::Kind {
                kind: kind_of(m.file_type()),
            });
        }
        let mut names = Vec::new();
        for e in fs::read_dir(path)? {
            let name = e?.file_name();
            if !exclude(&path.join(&name)) {
                names.push(name);
            }
        }
        Ok(Observation::Dir {
            listing: listing_digest(names.iter().map(|n| n.as_os_str())),
        })
    })
}

/// Re-observe `r.path` the same way it was observed at record time and compare.
/// `written` is the record's set of written paths (excluded from listings).
pub fn verify(r: &Read, hc: &HashCache, written: &BTreeSet<PathBuf>) -> bool {
    let now = match &r.obs {
        Observation::Absent | Observation::Kind { .. } => observe_kind(&r.path, r.follow),
        Observation::Stat { .. } => observe_stat(&r.path, r.follow),
        Observation::File { .. } => observe_file(&r.path, r.follow, hc),
        Observation::Dir { .. } => observe_dir(&r.path, &|p| written.contains(p)),
        Observation::Link { .. } => observe_link(&r.path),
    };
    matches!(now, Ok(o) if o == r.obs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observations_and_verify() {
        let t = tempfile::tempdir().unwrap();
        let hc = HashCache::disabled();
        let d = t.path();
        fs::write(d.join("a.h"), b"x").unwrap();
        std::os::unix::fs::symlink("a.h", d.join("l")).unwrap();

        let none = BTreeSet::new();
        let file = Read {
            path: d.join("a.h"),
            follow: true,
            obs: observe_file(&d.join("a.h"), true, &hc).unwrap(),
        };
        let missing = Read {
            path: d.join("shadow/a.h"),
            follow: true,
            obs: Observation::Absent,
        };
        let link = Read {
            path: d.join("l"),
            follow: false,
            obs: observe_link(&d.join("l")).unwrap(),
        };
        let listing = Read {
            path: d.to_path_buf(),
            follow: true,
            obs: observe_dir(d, &|_| false).unwrap(),
        };
        for r in [&file, &missing, &link, &listing] {
            assert!(verify(r, &hc, &none), "{r:?}");
        }

        // Shadowing header appears: negative lookup and listing must fail.
        fs::create_dir(d.join("shadow")).unwrap();
        fs::write(d.join("shadow/a.h"), b"y").unwrap();
        assert!(!verify(&missing, &hc, &none));
        assert!(!verify(&listing, &hc, &none));

        // A name the action itself wrote is ignored in listings.
        let written: BTreeSet<PathBuf> = [d.join("shadow")].into();
        assert!(verify(&listing, &hc, &written));

        fs::write(d.join("a.h"), b"z").unwrap();
        assert!(!verify(&file, &hc, &none));
    }
}
