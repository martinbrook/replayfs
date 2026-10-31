//! Backend-neutral recording state (M2).
//!
//! Turns a stream of decoded, path-resolved file events into a [`Trace`]. It
//! never looks at the filesystem while the action runs: every fact that
//! depends on the filesystem at the moment of the syscall (an observation, a
//! kernel-resolved path, whether a path is a directory) comes in with the
//! event, taken by the backend at that moment. The ptrace backend takes them
//! while the tracee is stopped; the eBPF backend captures them in the kernel.
//! Sharing this code is what makes the two backends agree on policy, so a
//! difference between their traces can only come from capture.
//!
//! [`State::finish`] is the one exception: it runs after the action exited and
//! reads the final state of directories whose listing was abandoned part-way.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};

use rfs_store::observe::{self, listing_digest};
use rfs_store::{FileKind, Observation, Read};

use crate::{Exit, Taint, TaintKind, Trace};

/// Kernel-resolved forms of a path spelled with `..`, taken while it existed
/// (scratch dirs are often gone by the time the action exits). Both are `None`
/// for paths without `..`, and where resolution failed.
#[derive(Debug, Default, Clone)]
pub(crate) struct Real {
    /// The whole path resolved (`d/..` names a directory, not an entry of `d`).
    pub whole: Option<PathBuf>,
    /// The parent resolved, the last component kept.
    pub parent: Option<PathBuf>,
}

/// A getdents stream: (thread id, fd).
pub(crate) type ListingKey = (i32, i32);

#[derive(Default)]
pub(crate) struct State {
    reads: Vec<Read>,
    read_set: HashSet<Read>,
    written: Vec<PathBuf>,
    written_set: HashSet<PathBuf>,
    /// The same paths with the parent directory resolved (symlinks and `..`),
    /// so a read spelled differently still matches (sbox runs copied tools
    /// that load `bin/../lib64/libc++.so`).
    written_real: HashSet<PathBuf>,
    /// For reads spelled with `..`: the path the kernel resolved.
    read_real: HashMap<usize, PathBuf>,
    /// Paths whose first write by the action replaced them whole (O_TRUNC
    /// or O_EXCL open, rename onto, unlink), so their earlier absence
    /// can't have shaped the result.
    replaced: HashSet<PathBuf>,
    /// Rename destinations that were directories.
    renamed_dirs: HashSet<PathBuf>,
    /// Directories the action created with mkdir.
    made_dirs: HashSet<PathBuf>,
    taints: Vec<Taint>,
    taint_set: HashSet<Taint>,
    /// getdents in progress: key -> (dir, names seen so far).
    listings: HashMap<ListingKey, (PathBuf, Vec<OsString>)>,
    /// Directories whose listing the action read to the end.
    listed: Vec<(PathBuf, BTreeSet<OsString>)>,
    pub pids: BTreeSet<i32>,
    renamed_to: Vec<PathBuf>,
}

pub(crate) fn has_dotdot(p: &Path) -> bool {
    p.components().any(|c| c == std::path::Component::ParentDir)
}

impl State {
    pub fn taint(&mut self, kind: TaintKind, detail: impl Into<String>) {
        let t = Taint {
            kind,
            detail: detail.into(),
        };
        if self.taint_set.insert(t.clone()) {
            self.taints.push(t);
        }
    }

    pub fn was_written(&self, p: &Path, real: &Real) -> bool {
        self.written_set.contains(p)
            || real.parent.as_ref().is_some_and(|r| self.written_real.contains(r))
            // Below a directory the action renamed into place (genrules'
            // `mv temp/absl my_include_dir/`): the entries came with it. A
            // renamed *input* directory already taints the action.
            || p.ancestors().skip(1).any(|a| self.renamed_dirs.contains(a))
    }

    /// Call before `write` for a whole replacement of `p`.
    pub fn replace(&mut self, p: &Path) {
        if !self.written_set.contains(p) {
            self.replaced.insert(p.to_path_buf());
        }
    }

    /// `real_parent`: `p` with its parent directory resolved by the kernel.
    pub fn write(&mut self, p: PathBuf, real_parent: Option<PathBuf>) {
        if self.written_set.insert(p.clone()) {
            if let Some(r) = real_parent {
                self.written_real.insert(r);
            }
            self.written.push(p);
        }
    }

    pub fn made_dir(&mut self, p: PathBuf) {
        self.made_dirs.insert(p);
    }

    /// A successful rename onto `to`. `to_dir`: `to` is now a directory, with
    /// its kernel-resolved path if known.
    pub fn renamed(&mut self, to: PathBuf, to_dir: Option<Option<PathBuf>>) {
        if let Some(real) = to_dir {
            if let Some(r) = real {
                self.renamed_dirs.insert(r);
            }
            self.renamed_dirs.insert(to.clone());
        }
        self.renamed_to.push(to);
    }

    /// Record an observation, unless the action already wrote the path
    /// (then it is reading its own output, which is not an input).
    pub fn observe(&mut self, path: &Path, follow: bool, r: io::Result<Observation>, real: &Real) {
        if self.was_written(path, real) {
            return;
        }
        if real
            .whole
            .as_ref()
            .is_some_and(|r| self.written_set.contains(r) || self.written_real.contains(r))
        {
            return;
        }
        match r {
            Ok(obs) => {
                let rd = Read {
                    path: path.to_path_buf(),
                    follow,
                    obs,
                };
                if self.read_set.insert(rd.clone()) {
                    if let Some(r) = &real.whole {
                        self.read_real.insert(self.reads.len(), r.clone());
                    }
                    self.reads.push(rd);
                }
            }
            Err(e) => self.taint(TaintKind::Unobservable, format!("{}: {e}", path.display())),
        }
    }

    /// A new fd: any listing left on that number belonged to a closed fd.
    pub fn fd_opened(&mut self, key: ListingKey) {
        self.listings.remove(&key);
    }

    /// One getdents batch, or (`names` None) the end of the directory.
    pub fn listing(&mut self, key: ListingKey, dir: PathBuf, names: Option<Vec<OsString>>) {
        if let Some(names) = names {
            self.listings
                .entry(key)
                .or_insert_with(|| (dir, Vec::new()))
                .1
                .extend(names);
            return;
        }
        let (dir, names) = self.listings.remove(&key).unwrap_or((dir, Vec::new()));
        // fd paths come from the kernel: already resolved, no `..`.
        if !self.was_written(&dir, &Real::default()) {
            self.listed.push((dir, names.into_iter().collect()));
        }
    }

    pub fn finish(mut self, exit: Exit) -> Trace {
        let none = Real::default();
        // Listings read to the end: names the action itself wrote are removed,
        // matching what observe::verify does at lookup time.
        let listed = std::mem::take(&mut self.listed);
        for (dir, names) in listed {
            let kept: Vec<&OsString> = names
                .iter()
                .filter(|n| !self.written_set.contains(&dir.join(n)))
                .collect();
            let obs = Observation::Dir {
                listing: listing_digest(kept.into_iter().map(|n| n.as_os_str())),
            };
            self.observe(&dir, true, Ok(obs), &none);
        }
        // Listings abandoned part-way: fall back to the full current listing,
        // which is at least as specific as what the action saw.
        let partial: Vec<PathBuf> = self.listings.drain().map(|(_, (d, _))| d).collect();
        for dir in partial {
            let written = self.written_set.clone();
            let r = observe::observe_dir(&dir, &|p| written.contains(p));
            self.observe(&dir, true, r, &none);
        }
        // "Directory D exists / is absent", where the action wrote below D
        // or created D itself: whatever D's prior state, the action ends with
        // D a directory, and replay creates it. Dropping these keeps scratch
        // roots (sbox's out/soong/.temp/sbox, `mkdir -p` of an output dir)
        // and undeclared scratch dirs that survive a clean (zipsync's
        // aapt2/reszip/<name>.flata) out of the key. A different listing of
        // D is still a miss.
        let mut ancestors: HashSet<&Path> = self.made_dirs.iter().map(PathBuf::as_path).collect();
        for w in self.written_set.iter().chain(self.written_real.iter()) {
            ancestors.extend(w.ancestors().skip(1));
        }
        let reads: Vec<Read> = self
            .reads
            .iter()
            .enumerate()
            .filter(|(i, r)| {
                let dir_state = matches!(
                    r.obs,
                    Observation::Absent
                        | Observation::Kind { kind: FileKind::Dir }
                        | Observation::Stat {
                            kind: FileKind::Dir,
                            ..
                        }
                );
                let key = self.read_real.get(i).map(PathBuf::as_path).unwrap_or(&r.path);
                // "x was absent", where the action then created x whole
                // (rustc's undeclared `.d.raw`): had x existed, it would
                // have been replaced the same way. Existence, stat and
                // content of x stay in the record (`rm x` vs `rm -f x`).
                let absent_then_created = r.obs == Observation::Absent && self.replaced.contains(&r.path);
                !(dir_state && ancestors.contains(key)) && !absent_then_created
            })
            .map(|(_, r)| r.clone())
            .collect();
        Trace {
            exit,
            reads,
            written: self.written,
            taints: self.taints,
            renamed_to: self.renamed_to,
            pids: self.pids,
        }
    }
}
