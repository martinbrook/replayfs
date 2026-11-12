//! M5 Git integration (docs/m5-design.md G1, G3, G4).
//!
//! * `rfsd checkout` (G1) writes a per-checkout repo client into the upper
//!   layer, before mounting: `.repo/projects/<path>.git` is a real gitdir
//!   (HEAD detached at the imported commit, own refs and config, a generated
//!   index, `objects` -> the shared object store), `.repo/project-objects`
//!   points at the store, `.repo/manifests` is a small real checkout. The
//!   base (imported with `--virtual-repo`) has `<project>/.git` as a
//!   relative symlink into it. Nothing in the source client is written.
//! * The Git index (G3) is written from the base index with the stat data
//!   rfsd serves (ino = node + 1, per-entry mtime, the import's ctime, the
//!   mount's uid/gid), so `git status` matches every file by lstat and reads
//!   no content.
//! * `rfsd fsmonitor` (G4) is the `core.fsmonitor` hook (protocol v2): it
//!   reports the paths of the project that rfsd's change log names since
//!   the token, and every path still open for write.
//!
//! Git correctness risks (design M4, M5): a path the hook leaves out is
//! reported clean by `git status`; a wrong index entry shows a file as
//! modified (or, with a wrong OID *and* matching stat, as clean). X1
//! compares against a real clone.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use sha1::{Digest, Sha1};

use crate::import::{read_projects, Imported};
use crate::index::{Index, Kind};

/// One Git index entry before encoding.
struct GitEntry {
    name: Vec<u8>,
    ctime_ns: u64,
    mtime_ns: u64,
    ino: u32,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u32,
    oid: [u8; 20],
}

/// The index entries of project `proj` rooted at `prefix`, with rfsd's stat
/// data. Copyfile destinations (read-only), linkfiles and `.git` belong to
/// no project and are left out; a directory with an OID is a gitlink.
fn project_entries(idx: &Index, proj: u32, prefix: &str, uid: u32, gid: u32) -> Result<Vec<GitEntry>> {
    let Some(root) = idx.resolve(Path::new(prefix)) else {
        bail!("{prefix}: not in the index");
    };
    let ctime = idx.ctime_ns();
    let mut out = Vec::new();
    let mut stack: Vec<(u32, Vec<u8>)> = vec![(root, Vec::new())];
    while let Some((d, rel)) = stack.pop() {
        for c in idx.children(d) {
            let n = idx.node(c);
            let mut name = rel.clone();
            if !name.is_empty() {
                name.push(b'/');
            }
            name.extend_from_slice(idx.name(c).as_bytes());
            let mine = n.proj() == proj;
            let e = |mode: u32, size: u64| GitEntry {
                name: name.clone(),
                ctime_ns: ctime,
                mtime_ns: idx.mtime_of(c),
                ino: c + 1,
                mode,
                uid,
                gid,
                size: size as u32,
                oid: n.oid(),
            };
            match n.kind() {
                Kind::File if mine && !n.readonly() => {
                    out.push(e(if n.exec() { 0o100755 } else { 0o100644 }, n.size()))
                }
                Kind::Symlink if mine => out.push(e(0o120000, n.size())),
                Kind::Dir if mine && n.oid() != [0; 20] => out.push(GitEntry {
                    ctime_ns: 0,
                    mtime_ns: 0,
                    ino: 0,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    ..e(0o160000, 0)
                }),
                Kind::Dir => stack.push((c, name)),
                _ => {}
            }
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Encode a version 2 index (no extensions; Git adds the fsmonitor and
/// untracked-cache extensions itself on the first `git status`).
fn encode_index(entries: &[GitEntry]) -> Vec<u8> {
    let mut b = Vec::with_capacity(16 + entries.len() * 96);
    b.extend_from_slice(b"DIRC");
    b.extend_from_slice(&2u32.to_be_bytes());
    b.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for e in entries {
        let start = b.len();
        for v in [
            (e.ctime_ns / 1_000_000_000) as u32,
            (e.ctime_ns % 1_000_000_000) as u32,
            (e.mtime_ns / 1_000_000_000) as u32,
            (e.mtime_ns % 1_000_000_000) as u32,
            0, // dev: not compared by Git on Linux by default (USE_STDEV)
            e.ino,
            e.mode,
            e.uid,
            e.gid,
            e.size,
        ] {
            b.extend_from_slice(&v.to_be_bytes());
        }
        b.extend_from_slice(&e.oid);
        b.extend_from_slice(&(e.name.len().min(0xfff) as u16).to_be_bytes());
        b.extend_from_slice(&e.name);
        // 1 to 8 NULs, to a multiple of 8 bytes.
        let len = b.len() - start;
        let padded = (len + 8) & !7;
        b.resize(start + padded, 0);
    }
    let sum = Sha1::digest(&b);
    b.extend_from_slice(&sum);
    b
}

/// Write `<gitdir>/index` for one project. The file's mtime ends up later
/// (in whole seconds) than every entry's mtime and ctime, so Git treats no
/// entry as racily clean and needs no content read.
pub fn write_git_index(idx: &Index, proj: u32, prefix: &str, uid: u32, gid: u32, gitdir: &Path) -> Result<usize> {
    let entries = project_entries(idx, proj, prefix, uid, gid)?;
    let data = encode_index(&entries);
    let dest = gitdir.join("index");
    let tmp = gitdir.join("index.rfs.tmp");
    std::fs::write(&tmp, &data)?;
    std::fs::rename(&tmp, &dest)?;
    Ok(entries.len())
}

/// Wait until the wall clock is past the second of `ns`, so files written
/// afterwards are newer (in Git's whole-second racy check) than `ns`.
fn wait_past(ns: u64) {
    loop {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        if now.as_secs() > ns / 1_000_000_000 {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn git_cfg(gitdir: &Path, args: &[&str]) -> Result<()> {
    let st = Command::new("git")
        .arg("config")
        .arg("--file")
        .arg(gitdir.join("config"))
        .args(args)
        .stderr(Stdio::null())
        .status()?;
    // --unset of a missing key exits 5: fine.
    if !st.success() && args.first() != Some(&"--unset") {
        bail!("git config {args:?} in {} failed", gitdir.display());
    }
    Ok(())
}

fn shell_quote(s: &OsStr) -> String {
    format!("'{}'", String::from_utf8_lossy(s.as_bytes()).replace('\'', r"'\''"))
}

fn cp_a(src: &Path, dest: &Path) -> Result<()> {
    let st = Command::new("cp").arg("-a").arg(src).arg(dest).status()?;
    if !st.success() {
        bail!("cp -a {} {} failed", src.display(), dest.display());
    }
    Ok(())
}

fn symlink_force(target: &Path, link: &Path) -> Result<()> {
    let _ = std::fs::remove_file(link);
    std::os::unix::fs::symlink(target, link).with_context(|| link.display().to_string())
}

/// Per-checkout gitdir `dest` modelled on the source gitdir `src`: config,
/// refs and packed-refs copied; info, hooks and rr-cache shared (as repo
/// shares them); `objects` -> `objects`; HEAD detached at `commit`.
fn make_gitdir(src: &Path, dest: &Path, objects: &Path, commit: &str) -> Result<()> {
    std::fs::create_dir_all(dest)?;
    // `shallow` comes from the object store, not the source (store_config).
    for f in ["config", "packed-refs", "description"] {
        if src.join(f).is_file() {
            std::fs::copy(src.join(f), dest.join(f))?;
        }
    }
    if src.join("refs").is_dir() && !dest.join("refs").exists() {
        cp_a(&src.join("refs"), &dest.join("refs"))?;
    }
    std::fs::create_dir_all(dest.join("refs/heads"))?;
    std::fs::create_dir_all(dest.join("refs/tags"))?;
    for s in ["info", "hooks", "rr-cache"] {
        if let Ok(t) = std::fs::canonicalize(src.join(s)) {
            symlink_force(&t, &dest.join(s))?;
        }
    }
    symlink_force(objects, &dest.join("objects"))?;
    std::fs::write(dest.join("HEAD"), format!("{commit}\n"))?;
    git_cfg(dest, &["--unset", "core.worktree"])?;
    git_cfg(dest, &["core.bare", "false"])?;
    git_cfg(dest, &["core.logallrefupdates", "true"])?;
    Ok(())
}

/// Point HEAD at `commit`: detached HEAD is rewritten, a branch is moved
/// (sync only moves projects with no local commits, so this is a
/// fast-forward of what `repo sync` would rebase).
fn move_head(gd: &Path, commit: &str) -> Result<()> {
    let head = std::fs::read_to_string(gd.join("HEAD"))?;
    match head.trim().strip_prefix("ref: ") {
        Some(r) => {
            let st = Command::new("git")
                .arg("--git-dir")
                .arg(gd)
                .args(["update-ref", "-m", "rfsd sync", r, commit])
                .status()?;
            if !st.success() {
                bail!("{}: update-ref {r} failed", gd.display());
            }
        }
        None => std::fs::write(gd.join("HEAD"), format!("{commit}\n"))?,
    }
    Ok(())
}

/// What a gitdir must share with its object store (G2) beyond `objects`:
/// the store's `shallow` list (a depth-limited store: Git must not look for
/// parents it does not have) and its promisor remote (a blobless store:
/// blobs Git needs are fetched on demand into the store). Refreshed on every
/// checkout and sync, since a fetch into the store moves both.
fn store_config(objects: &Path, gd: &Path) -> Result<()> {
    let Some(store) = objects.parent() else { return Ok(()) };
    match std::fs::read(store.join("shallow")) {
        Ok(b) => std::fs::write(gd.join("shallow"), b)?,
        Err(_) => {
            let _ = std::fs::remove_file(gd.join("shallow"));
        }
    }
    let get = |k: &str| -> Option<String> {
        let o = Command::new("git")
            .arg("config")
            .arg("--file")
            .arg(store.join("config"))
            .args(["--get", k])
            .output()
            .ok()?;
        o.status
            .success()
            .then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    // Promisor remotes: `remote.<r>.promisor = true` (newer Git), or the
    // older `extensions.partialclone = <r>`.
    let mut remotes: Vec<String> = Vec::new();
    if let Ok(o) = Command::new("git")
        .arg("config")
        .arg("--file")
        .arg(store.join("config"))
        .args(["--get-regexp", r"^remote\..*\.promisor$"])
        .output()
    {
        for l in String::from_utf8_lossy(&o.stdout).lines() {
            if let Some((k, v)) = l.split_once(' ') {
                if v.trim() == "true" {
                    if let Some(r) = k.strip_prefix("remote.").and_then(|k| k.strip_suffix(".promisor")) {
                        remotes.push(r.to_string());
                    }
                }
            }
        }
    }
    if let Some(r) = get("extensions.partialclone") {
        git_cfg(gd, &["extensions.partialclone", &r])?;
        remotes.push(r);
    }
    remotes.sort();
    remotes.dedup();
    if !remotes.is_empty() {
        git_cfg(gd, &["core.repositoryformatversion", "1"])?;
        // Each on-demand blob fetch otherwise runs `maintenance run` and
        // `gc --auto` (B2: ~2,500 of each in 35 min, 54 repacks).
        git_cfg(gd, &["gc.auto", "0"])?;
        git_cfg(gd, &["maintenance.auto", "false"])?;
    }
    for r in remotes {
        git_cfg(gd, &[&format!("remote.{r}.promisor"), "true"])?;
        for k in ["url", "partialclonefilter"] {
            if let Some(v) = get(&format!("remote.{r}.{k}")) {
                git_cfg(gd, &[&format!("remote.{r}.{k}"), &v])?;
            }
        }
    }
    Ok(())
}

pub struct CheckoutOptions<'a> {
    pub index: &'a Path,
    pub upper: &'a Path,
    /// The source repo client (its `.repo` supplies manifests and the repo
    /// tool; its gitdirs supply config and refs).
    pub top: &'a Path,
    /// Shared object store: `<objects>/<name>.git/objects` per project.
    /// Default: the source client's own object directories.
    pub objects: Option<&'a Path>,
    /// rfsd's change log, as the hook will read it.
    pub log: &'a Path,
    /// rfsd binary the hook runs.
    pub rfsd: &'a Path,
    pub uid: u32,
    pub gid: u32,
    /// Only these project paths (sync); `None` = all, plus `.repo` itself.
    pub only: Option<&'a [String]>,
    /// Leave the existing index file of these project paths alone (staged
    /// changes survive a sync; Git re-reads their content once).
    pub keep_index: &'a [String],
    /// Sync: move HEAD (or the branch it names) to the new commit for these
    /// project paths only.
    pub set_head: &'a [String],
}

#[derive(Debug, Default)]
pub struct CheckoutSummary {
    pub projects: usize,
    pub entries: usize,
    pub kept_indexes: usize,
}

fn objects_for(o: &CheckoutOptions, p: &Imported) -> Result<PathBuf> {
    Ok(match o.objects {
        Some(root) => root.join(format!("{}.git", p.name)).join("objects"),
        None => std::fs::canonicalize(p.gitdir.join("objects"))
            .with_context(|| format!("{}: objects", p.gitdir.display()))?,
    })
}

/// The fsmonitor hook command for one project.
fn hook_cmd(o: &CheckoutOptions, gen: u64, prefix: &str) -> String {
    format!(
        "{} fsmonitor --log {} --gen {gen} --prefix {}",
        shell_quote(o.rfsd.as_os_str()),
        shell_quote(o.log.as_os_str()),
        shell_quote(OsStr::new(prefix))
    )
}

/// Point one gitdir at the current base: config (hook generation), index.
fn refresh_gitdir(
    o: &CheckoutOptions,
    idx: &Index,
    proj: u32,
    p: &Imported,
    gd: &Path,
    s: &mut CheckoutSummary,
) -> Result<()> {
    git_cfg(gd, &["core.fsmonitor", &hook_cmd(o, idx.ctime_ns(), &p.path)])?;
    git_cfg(gd, &["core.untrackedCache", "true"])?;
    // Newer Git (seen with 2.56) treats a FUSE mount as a remote filesystem
    // and disables fsmonitor there unless this is set; 2.43 ignores it.
    git_cfg(gd, &["fsmonitor.allowRemote", "true"])?;
    git_cfg(gd, &["rfs.checkout", "true"])?;
    store_config(&objects_for(o, p)?, gd)?;
    if o.keep_index.contains(&p.path) && gd.join("index").exists() {
        s.kept_indexes += 1;
    } else {
        s.entries += write_git_index(idx, proj, &p.path, o.uid, o.gid, gd)?;
    }
    s.projects += 1;
    Ok(())
}

pub fn checkout(o: &CheckoutOptions) -> Result<CheckoutSummary> {
    let idx = Index::open(o.index)?;
    let projects = read_projects(o.index)?;
    if projects.len() != idx.n_projects() as usize {
        bail!("{}: project list does not match the index", o.index.display());
    }
    let src_repo = o.top.join(".repo");
    let repo = o.upper.join(".repo");
    let fresh = o.only.is_none();
    if fresh {
        if repo.join("projects").exists() {
            bail!("{} already has a checkout", repo.display());
        }
        std::fs::create_dir_all(&repo)?;
        // Everything at the top of the source .repo except the git dirs,
        // which are made per checkout below.
        for e in std::fs::read_dir(&src_repo)? {
            let e = e?;
            let name = e.file_name();
            match name.as_bytes() {
                b"projects" | b"project-objects" | b"manifests" | b"manifests.git" | b"repo" => {}
                _ => cp_a(&e.path(), &repo.join(&name))?,
            }
        }
        if let Ok(t) = std::fs::canonicalize(src_repo.join("repo")) {
            symlink_force(&t, &repo.join("repo"))?;
        }
        let smg = src_repo.join("manifests.git");
        if smg.is_dir() {
            let head = Command::new("git")
                .arg("--git-dir")
                .arg(&smg)
                .args(["rev-parse", "HEAD"])
                .output()?;
            let commit = String::from_utf8_lossy(&head.stdout).trim().to_string();
            let mg = repo.join("manifests.git");
            make_gitdir(&smg, &mg, &std::fs::canonicalize(smg.join("objects"))?, &commit)?;
            let wt = repo.join("manifests");
            std::fs::create_dir_all(&wt)?;
            symlink_force(Path::new("../manifests.git"), &wt.join(".git"))?;
            let st = Command::new("git")
                .arg("--git-dir")
                .arg(&mg)
                .arg("--work-tree")
                .arg(&wt)
                .args(["read-tree", "-u", "--reset", "HEAD"])
                .status()?;
            if !st.success() {
                bail!("checking out .repo/manifests failed");
            }
        }
    }
    wait_past(idx.ctime_ns());
    let mut s = CheckoutSummary::default();
    for (i, p) in projects.iter().enumerate() {
        if let Some(only) = o.only {
            if !only.contains(&p.path) {
                continue;
            }
        }
        let gd = repo.join("projects").join(format!("{}.git", p.path));
        let objects = objects_for(o, p)?;
        let po = repo.join("project-objects").join(format!("{}.git", p.name));
        if let Some(parent) = po.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Some(store) = objects.parent() {
            symlink_force(store, &po)?;
        }
        if fresh || !gd.exists() {
            make_gitdir(&p.gitdir, &gd, &objects, &p.commit)?;
        } else if o.set_head.contains(&p.path) {
            move_head(&gd, &p.commit)?;
        }
        refresh_gitdir(o, &idx, i as u32, p, &gd, &mut s)?;
    }
    if o.uid != 0 {
        let st = Command::new("chown")
            .arg("-hR")
            .arg(format!("{}:{}", o.uid, o.gid))
            .arg(&repo)
            .status()?;
        if !st.success() {
            bail!("chown {} failed", repo.display());
        }
    }
    Ok(s)
}

/// After a sync: bring the checkout's `.repo/manifests` and `project.list`
/// to what the source client has now (two-way merge, so local edits to the
/// manifests that don't conflict survive, as in `git checkout`).
pub fn refresh_manifests(top: &Path, upper: &Path) -> Result<()> {
    let src = top.join(".repo");
    let repo = upper.join(".repo");
    if src.join("project.list").is_file() {
        std::fs::copy(src.join("project.list"), repo.join("project.list"))?;
    }
    let (smg, mg, wt) = (
        src.join("manifests.git"),
        repo.join("manifests.git"),
        repo.join("manifests"),
    );
    if !smg.is_dir() || !mg.is_dir() {
        return Ok(());
    }
    let rev = |gd: &Path| -> Result<String> {
        let o = Command::new("git")
            .arg("--git-dir")
            .arg(gd)
            .args(["rev-parse", "HEAD"])
            .output()?;
        Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
    };
    let (new, cur) = (rev(&smg)?, rev(&mg)?);
    if new == cur {
        return Ok(());
    }
    let st = Command::new("git")
        .arg("--git-dir")
        .arg(&mg)
        .arg("--work-tree")
        .arg(&wt)
        .args(["read-tree", "-u", "-m", &cur, &new])
        .status()?;
    if !st.success() {
        bail!("updating .repo/manifests to {new} failed (local edits?)");
    }
    move_head(&mg, &new)
}

// ---------------------------------------------------------------------------
// fsmonitor hook (G4)

/// Token: `rfs1:<log dev>:<log ino>:<index generation>:<byte offset>`.
fn token(dev: u64, ino: u64, gen: u64, off: u64) -> String {
    format!("rfs1:{dev}:{ino}:{gen}:{off}")
}

fn parse_token(t: &str) -> Option<(u64, u64, u64, u64)> {
    let mut it = t.strip_prefix("rfs1:")?.split(':').map(|v| v.parse::<u64>().ok());
    let r = (it.next()??, it.next()??, it.next()??, it.next()??);
    it.next().is_none().then_some(r)
}

/// Answer one hook call. Writes `<token>\0` then NUL-terminated paths
/// relative to the worktree (or `/`: everything may have changed).
///
/// Every path the log names under `prefix` after the token's offset is
/// reported. Writes through passthrough are invisible to rfsd, so a file is
/// reported from its write open (`wopen`) until its release (`wclose`); the
/// new token never moves past the oldest open that is not yet released, so
/// such a file keeps being reported until it is closed.
pub fn fsmonitor(log: &Path, gen: u64, prefix: &str, version: &str, tok: &str, out: &mut impl Write) -> Result<()> {
    if version != "2" {
        bail!("rfsd fsmonitor: protocol version {version} (only 2)");
    }
    let mut f = match std::fs::File::open(log) {
        Ok(f) => f,
        Err(_) => {
            // No log yet: nothing can have changed through rfsd, but we
            // have no stable identity to hand out either.
            out.write_all(b"rfs1:0:0:0:0\0/\0")?;
            return Ok(());
        }
    };
    let m = f.metadata()?;
    let full = match parse_token(tok) {
        Some((d, i, g, off)) if d == m.dev() && i == m.ino() && g == gen && off <= m.len() => Some(off),
        _ => None,
    };
    // Opens still unreleased at the token are at or after its offset (by
    // construction of earlier tokens), so a fresh query must scan the whole
    // log to find them; a valid token scans from its offset.
    let start = full.unwrap_or(0);
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::new();
    f.take(m.len() - start).read_to_end(&mut buf)?;
    let end = buf.iter().rposition(|&b| b == b'\n').map(|p| p + 1).unwrap_or(0);
    let mut open: HashMap<u64, u64> = HashMap::new();
    let mut paths: Vec<Vec<u8>> = Vec::new();
    let pre = prefix.trim_end_matches('/').as_bytes();
    let mut off = 0usize;
    for line in buf[..end].split_inclusive(|&b| b == b'\n') {
        let at = start + off as u64;
        off += line.len();
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(line) else {
            continue;
        };
        let op = v["op"].as_str().unwrap_or("");
        if op == "mount" {
            // A new rfsd: every handle of the previous one is gone (also
            // after a crash that logged no wclose).
            open.clear();
        }
        if let Some(fh) = v["fh"].as_u64() {
            match op {
                "wopen" => {
                    open.insert(fh, at);
                }
                "wclose" => {
                    open.remove(&fh);
                }
                _ => {}
            }
        }
        if op.starts_with("refused:") {
            continue;
        }
        let Some(p) = v["path"].as_str() else { continue };
        let p = p.as_bytes();
        let rel = if p == pre {
            &b""[..]
        } else if p.len() > pre.len() && p.starts_with(pre) && p[pre.len()] == b'/' {
            &p[pre.len() + 1..]
        } else {
            continue;
        };
        if rel.is_empty() || rel == b".git" || rel.starts_with(b".git/") {
            continue;
        }
        paths.push(rel.to_vec());
    }
    let new_off = open.values().copied().min().unwrap_or(start + end as u64);
    out.write_all(token(m.dev(), m.ino(), gen, new_off).as_bytes())?;
    out.write_all(b"\0")?;
    if full.is_none() {
        out.write_all(b"/\0")?;
        return Ok(());
    }
    paths.sort();
    paths.dedup();
    for p in paths {
        out.write_all(&p)?;
        out.write_all(b"\0")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(op: &str, path: &str, fh: Option<u64>) -> String {
        let mut v = serde_json::json!({"op": op, "path": path});
        if let Some(fh) = fh {
            v["fh"] = fh.into();
        }
        format!("{v}\n")
    }

    fn run(log: &Path, tok: &str) -> (String, Vec<String>) {
        let mut out = Vec::new();
        fsmonitor(log, 7, "p/q", "2", tok, &mut out).unwrap();
        let mut parts: Vec<String> = out
            .split(|&b| b == 0)
            .map(|s| String::from_utf8_lossy(s).into())
            .collect();
        parts.pop(); // after the last NUL
        let t = parts.remove(0);
        (t, parts)
    }

    #[test]
    fn hook_reports_changes_and_open_writers() {
        let t = tempfile::tempdir().unwrap();
        let log = t.path().join("changes.jsonl");
        std::fs::write(&log, line("copy_up", "p/q/a.c", None)).unwrap();
        // Unknown token: everything.
        let (t1, p) = run(&log, "builtin:fake");
        assert_eq!(p, ["/"]);
        let (t1b, p) = run(&log, &t1);
        assert!(p.is_empty(), "{p:?}");
        assert_eq!(t1, t1b);
        let mut f = std::fs::OpenOptions::new().append(true).open(&log).unwrap();
        write!(
            f,
            "{}{}{}{}{}",
            line("wopen", "p/q/b.c", Some(5)),
            line("create", "other/x", None),
            line("rename_to", "p/q/d/e", None),
            line("open_write", "p/qq/no", None),
            line("copy_up", "p/q/.git/index", None),
        )
        .unwrap();
        let (t2, p) = run(&log, &t1);
        assert_eq!(p, ["b.c", "d/e"]);
        // b.c is still open for write: reported again, token held back.
        let (t3, p) = run(&log, &t2);
        assert_eq!(p, ["b.c", "d/e"]);
        assert_eq!(t2, t3);
        // A remount drops opens that were never closed.
        write!(f, "{}{}", line("wopen", "p/q/crash", Some(6)), line("mount", "", None)).unwrap();
        write!(f, "{}", line("wclose", "p/q/b.c", Some(5))).unwrap();
        let (t4, p) = run(&log, &t3);
        assert_eq!(p, ["b.c", "crash", "d/e"]);
        let (_, p) = run(&log, &t4);
        assert!(p.is_empty(), "{p:?}");
        // Partial trailing line is not consumed.
        write!(f, "{{\"op\":\"create\",\"pa").unwrap();
        let (t5, p) = run(&log, &t4);
        assert!(p.is_empty());
        writeln!(f, "th\":\"p/q/late\"}}").unwrap();
        let (_, p) = run(&log, &t5);
        assert_eq!(p, ["late"]);
        // Another index generation: everything.
        let mut out = Vec::new();
        fsmonitor(&log, 8, "p/q", "2", &t5, &mut out).unwrap();
        assert!(out.ends_with(b"\0/\0"));
    }
}
