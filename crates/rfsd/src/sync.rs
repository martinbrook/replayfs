//! `rfsd sync` (M5 G6): move a checkout to a new manifest without
//! re-downloading or checking anything out.
//!
//! Run with the checkout unmounted, after the source client (or mirror)
//! has fetched the new commits (`repo sync -n`). Per project:
//!
//! * **swap** when HEAD is still the imported commit (detached, or a branch
//!   at it: no local commits), the Git index has no staged changes, and no
//!   upper-layer path (file, symlink, whiteout, opaque directory) of the
//!   project touches a path that differs between the old and new commit;
//! * **keep** otherwise: the project stays at its old commit in the new
//!   index and its Git index file is left alone, as `repo sync` refuses to
//!   move a dirty project. The user resolves it with git/repo in the mount.
//!
//! Then a new index is imported against the old one (unchanged entries keep
//! their mtime, every ctime is new: design G5, risk M1), swapped projects
//! get HEAD moved and a fresh Git index, every gitdir's fsmonitor hook moves
//! to the new generation, and `<state>/sync.json` records the decision.
//! Mounting the new index over the same upper and state completes the swap.
//!
//! Risk (design M7): a kept project is served at its old commit while the
//! manifest names a new one; records key on content, so replay stays
//! correct for the tree actually served.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::git::{checkout, refresh_manifests, CheckoutOptions};
use crate::import::{self, parse_manifest, read_projects, resolve_rev};

pub struct Options<'a> {
    pub index: &'a Path,
    pub new_index: &'a Path,
    pub manifest: &'a Path,
    pub top: &'a Path,
    pub store: &'a Path,
    pub upper: &'a Path,
    pub state: &'a Path,
    pub objects: Option<&'a Path>,
    pub uid: u32,
    pub gid: u32,
    pub jobs: usize,
}

#[derive(Debug, Default)]
pub struct Summary {
    pub swapped: Vec<String>,
    pub unchanged: usize,
    /// (project path, reason)
    pub kept: Vec<(String, String)>,
    pub kept_entries: usize,
    pub entries: usize,
}

fn git_out(gd: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let o = Command::new("git")
        .arg("--git-dir")
        .arg(gd)
        .args(args)
        .stderr(Stdio::null())
        .output()?;
    if !o.status.success() {
        bail!("git {args:?} in {} failed", gd.display());
    }
    Ok(o.stdout)
}

/// Whiteouts and opaque directories from rfsd's journal (fs.rs).
fn journal(state: &Path) -> (HashSet<PathBuf>, HashSet<PathBuf>) {
    let (mut w, mut o) = (HashSet::new(), HashSet::new());
    if let Ok(j) = std::fs::read(state.join("whiteouts")) {
        for rec in j.split(|&b| b == 0).filter(|r| !r.is_empty()) {
            let p = PathBuf::from(OsStr::from_bytes(&rec[1..]));
            match rec[0] {
                b'W' => {
                    w.insert(p);
                }
                b'U' => {
                    w.remove(&p);
                }
                b'O' => {
                    o.insert(p);
                }
                b'P' => {
                    o.remove(&p);
                }
                _ => {}
            }
        }
    }
    (w, o)
}

/// Non-directory entries of the upper layer under `rel` (relative paths).
fn upper_files(upper: &Path, rel: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(upper.join(rel)) else {
        return;
    };
    for e in rd.flatten() {
        let p = rel.join(e.file_name());
        match e.file_type() {
            Ok(t) if t.is_dir() => upper_files(upper, &p, out),
            Ok(_) => out.push(p),
            Err(_) => {}
        }
    }
}

/// First upper-layer change of the project that touches a path changed
/// between the two commits.
fn conflict(
    changed: &[PathBuf],
    upper: &[PathBuf],
    wh: &HashSet<PathBuf>,
    opaque: &HashSet<PathBuf>,
) -> Option<PathBuf> {
    let up: HashSet<&Path> = upper.iter().map(PathBuf::as_path).collect();
    for c in changed {
        if up.contains(c.as_path()) || wh.contains(c) {
            return Some(c.clone());
        }
        // An ancestor whited out or opaque hides the changed path.
        if c.ancestors().skip(1).any(|a| wh.contains(a) || opaque.contains(a)) {
            return Some(c.clone());
        }
    }
    // A changed path that became (or stopped being) a directory under an
    // upper entry.
    for u in upper.iter().chain(wh.iter()) {
        if changed.iter().any(|c| u.starts_with(c) && u != c) {
            return Some(u.clone());
        }
    }
    None
}

pub fn sync(o: &Options) -> Result<Summary> {
    let old = read_projects(o.index)?;
    let repo = o.upper.join(".repo");
    if !repo.join("projects").is_dir() {
        bail!("{}: no rfsd checkout (run rfsd checkout first)", repo.display());
    }
    let xml = std::fs::read_to_string(o.manifest).with_context(|| o.manifest.display().to_string())?;
    let wanted: HashMap<String, String> = parse_manifest(&xml)?
        .into_iter()
        .map(|p| (p.path.trim_matches('/').to_string(), p.revision))
        .collect();
    let (wh, opaque) = journal(o.state);
    let mut s = Summary::default();
    let mut revisions = HashMap::new();
    for p in &old {
        let gd = repo.join("projects").join(format!("{}.git", p.path));
        let Some(rev) = wanted.get(&p.path) else {
            // Dropped from the manifest: import leaves it out.
            continue;
        };
        let new = resolve_rev(&p.gitdir, rev)?;
        let reason = (|| -> Result<Option<String>> {
            let head = String::from_utf8_lossy(&git_out(&gd, &["rev-parse", "HEAD"])?)
                .trim()
                .to_string();
            if head != p.commit {
                return Ok(Some(format!("HEAD {head} is not the imported {}", p.commit)));
            }
            let st = Command::new("git")
                .arg("--git-dir")
                .arg(&gd)
                .args(["diff-index", "--cached", "--quiet", "HEAD"])
                .status()?;
            if !st.success() {
                return Ok(Some("staged changes".into()));
            }
            if new == p.commit {
                return Ok(None);
            }
            let d = git_out(
                &gd,
                &["diff-tree", "-r", "--name-only", "-z", "--no-renames", &p.commit, &new],
            )?;
            let changed: Vec<PathBuf> = d
                .split(|&b| b == 0)
                .filter(|r| !r.is_empty())
                .map(|r| Path::new(&p.path).join(OsStr::from_bytes(r)))
                .collect();
            let mut up = Vec::new();
            upper_files(o.upper, Path::new(&p.path), &mut up);
            let pw: HashSet<PathBuf> = wh.iter().filter(|w| w.starts_with(&p.path)).cloned().collect();
            let po: HashSet<PathBuf> = opaque.iter().filter(|w| w.starts_with(&p.path)).cloned().collect();
            Ok(conflict(&changed, &up, &pw, &po)
                .map(|c| format!("local change to {} also changed upstream", c.display())))
        })()?;
        match reason {
            Some(r) => {
                revisions.insert(p.path.clone(), p.commit.clone());
                s.kept.push((p.path.clone(), r));
            }
            None if new == p.commit => s.unchanged += 1,
            None => s.swapped.push(p.path.clone()),
        }
    }
    let is = import::import(&import::Options {
        top: o.top,
        manifest: o.manifest,
        index: o.new_index,
        store: o.store,
        jobs: o.jobs,
        cache: true,
        prev: Some(o.index),
        virtual_repo: true,
        revisions: Some(&revisions),
    })?;
    s.kept_entries = is.kept;
    s.entries = is.entries;
    let new_projects = read_projects(o.new_index)?;
    let all: Vec<String> = new_projects.iter().map(|p| p.path.clone()).collect();
    let keep_index: Vec<String> = s.kept.iter().map(|k| k.0.clone()).collect();
    let rfsd = std::env::current_exe()?;
    let log = std::fs::canonicalize(o.state)?.join("changes.jsonl");
    // New projects (added to the manifest) get a fresh gitdir; everything
    // else gets its hook generation moved and, unless kept, a new index.
    checkout(&CheckoutOptions {
        index: o.new_index,
        upper: o.upper,
        top: o.top,
        objects: o.objects,
        log: &log,
        rfsd: &rfsd,
        uid: o.uid,
        gid: o.gid,
        only: Some(&all),
        keep_index: &keep_index,
        set_head: &s.swapped,
    })?;
    refresh_manifests(o.top, o.upper)?;
    if o.uid != 0 {
        let _ = Command::new("chown")
            .arg("-hR")
            .arg(format!("{}:{}", o.uid, o.gid))
            .arg(&repo)
            .status();
    }
    let j = serde_json::json!({
        "from": o.index.to_string_lossy(),
        "to": o.new_index.to_string_lossy(),
        "swapped": s.swapped,
        "unchanged": s.unchanged,
        "kept": s.kept.iter().map(|(p, r)| serde_json::json!({"path": p, "reason": r})).collect::<Vec<_>>(),
        "entries": s.entries,
        "entries_mtime_kept": s.kept_entries,
    });
    std::fs::write(o.state.join("sync.json"), serde_json::to_vec_pretty(&j)?)?;
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_rules() {
        let p = |s: &str| PathBuf::from(s);
        let set = |v: &[&str]| v.iter().map(|s| p(s)).collect::<HashSet<_>>();
        let changed = vec![p("a/x.c"), p("a/d/y.c")];
        assert_eq!(conflict(&changed, &[p("a/z.c")], &set(&[]), &set(&[])), None);
        assert_eq!(
            conflict(&changed, &[p("a/x.c")], &set(&[]), &set(&[])),
            Some(p("a/x.c"))
        );
        assert_eq!(conflict(&changed, &[], &set(&["a/x.c"]), &set(&[])), Some(p("a/x.c")));
        assert_eq!(conflict(&changed, &[], &set(&[]), &set(&["a/d"])), Some(p("a/d/y.c")));
        assert_eq!(
            conflict(&changed, &[p("a/x.c/new")], &set(&[]), &set(&[])),
            Some(p("a/x.c/new"))
        );
    }
}
