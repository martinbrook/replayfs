//! `rfsd import` (M3): build a base index from a repo client's manifest
//! without checking anything out.
//!
//! Input: the client top directory (with `.repo/projects/<path>.git`) and a
//! manifest, ideally resolved (`repo manifest -r -o m.xml`, so every
//! project has a commit SHA). Per project, `git ls-tree -r -l -z` lists the
//! tree with blob OIDs and sizes. `<copyfile>` and `<linkfile>` are applied
//! the way `repo` applies them; each project's `.git` is a symlink to its git
//! dir, `.repo` a symlink to the client's, and an empty `out/` directory is
//! added as the mount point for the real output directory (design C1).
//!
//! Replay-divergence risk (design E8): any difference from what `repo sync`
//! would have checked out. V2 diffs the imported tree against a real checkout.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};

use rfs_store::cas::Cas;

use crate::blobs::{unhex20, CatFile};
use crate::index::{Builder, Entry, Kind};

#[derive(Debug, Clone)]
pub struct Project {
    pub name: String,
    pub path: String,
    pub revision: String,
    pub copyfiles: Vec<(String, String)>,
    pub linkfiles: Vec<(String, String)>,
}

fn parse_projects(node: roxmltree::Node, prefix: &str, default_rev: &str, out: &mut Vec<Project>) {
    for p in node.children().filter(|n| n.has_tag_name("project")) {
        let Some(name) = p.attribute("name") else { continue };
        let rel = p.attribute("path").unwrap_or(name);
        let path = if prefix.is_empty() {
            rel.to_string()
        } else {
            format!("{prefix}/{rel}")
        };
        let mut proj = Project {
            name: name.to_string(),
            path: path.clone(),
            revision: p.attribute("revision").unwrap_or(default_rev).to_string(),
            copyfiles: Vec::new(),
            linkfiles: Vec::new(),
        };
        for c in p.children() {
            let (Some(src), Some(dest)) = (c.attribute("src"), c.attribute("dest")) else {
                continue;
            };
            if c.has_tag_name("copyfile") {
                proj.copyfiles.push((src.into(), dest.into()));
            } else if c.has_tag_name("linkfile") {
                proj.linkfiles.push((src.into(), dest.into()));
            }
        }
        out.push(proj);
        parse_projects(p, &path, default_rev, out);
    }
}

pub fn parse_manifest(xml: &str) -> Result<Vec<Project>> {
    let doc = roxmltree::Document::parse(xml).context("parse manifest")?;
    let root = doc.root_element();
    if !root.has_tag_name("manifest") {
        bail!("not a repo manifest");
    }
    let default_rev = root
        .children()
        .find(|n| n.has_tag_name("default"))
        .and_then(|d| d.attribute("revision"))
        .unwrap_or("HEAD")
        .to_string();
    let mut v = Vec::new();
    parse_projects(root, "", &default_rev, &mut v);
    Ok(v)
}

fn git(gitdir: &Path) -> Command {
    let mut c = Command::new("git");
    c.arg("--git-dir").arg(gitdir);
    c
}

pub fn resolve_rev(gitdir: &Path, rev: &str) -> Result<String> {
    if rev.len() == 40 && unhex20(rev).is_some() {
        return Ok(rev.to_string());
    }
    let short = rev.strip_prefix("refs/heads/").unwrap_or(rev);
    for cand in [rev.to_string(), format!("refs/remotes/m/{short}"), "HEAD".to_string()] {
        let o = git(gitdir)
            .args(["rev-parse", "--verify", "-q", &format!("{cand}^{{commit}}")])
            .stderr(Stdio::null())
            .output()?;
        if o.status.success() {
            return Ok(String::from_utf8_lossy(&o.stdout).trim().to_string());
        }
    }
    bail!("{}: cannot resolve {rev}", gitdir.display())
}

struct Listed {
    entries: Vec<(Vec<u8>, Entry)>,
    converted: usize,
}

/// One project as imported (written next to the index as
/// `<index>.projects.json`, read by `rfsd checkout` and `rfsd sync`).
#[derive(Debug, Clone)]
pub struct Imported {
    pub name: String,
    pub path: String,
    pub commit: String,
    pub gitdir: PathBuf,
}

pub fn projects_file(index: &Path) -> PathBuf {
    let mut s = index.as_os_str().to_owned();
    s.push(".projects.json");
    PathBuf::from(s)
}

pub fn write_projects(index: &Path, ps: &[Imported]) -> Result<()> {
    let v: Vec<serde_json::Value> = ps
        .iter()
        .map(|p| {
            serde_json::json!({
                "name": p.name, "path": p.path, "commit": p.commit,
                "gitdir": p.gitdir.to_string_lossy(),
            })
        })
        .collect();
    let f = projects_file(index);
    let tmp = f.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&v)?)?;
    std::fs::rename(&tmp, &f)?;
    Ok(())
}

pub fn read_projects(index: &Path) -> Result<Vec<Imported>> {
    let f = projects_file(index);
    let v: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(&f).with_context(|| f.display().to_string())?)?;
    v.iter()
        .map(|p| {
            let s = |k: &str| {
                p[k].as_str()
                    .map(str::to_string)
                    .ok_or_else(|| anyhow!("{}: missing {k}", f.display()))
            };
            Ok(Imported {
                name: s("name")?,
                path: s("path")?,
                commit: s("commit")?,
                gitdir: PathBuf::from(s("gitdir")?),
            })
        })
        .collect()
}

/// Run `cmd` feeding `input` on stdin from a thread (so large outputs can't
/// deadlock against a full stdin pipe); returns the child and its stdout.
fn pipe_through(
    mut cmd: Command,
    input: Vec<u8>,
) -> Result<(std::process::Child, BufReader<std::process::ChildStdout>)> {
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let mut stdin = child.stdin.take().unwrap();
    std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let out = BufReader::with_capacity(1 << 20, child.stdout.take().unwrap());
    Ok((child, out))
}

fn git_config(gitdir: &Path, key: &str) -> Option<String> {
    let o = git(gitdir)
        .args(["config", "--get", key])
        .stderr(Stdio::null())
        .output()
        .ok()?;
    o.status
        .success()
        .then(|| String::from_utf8_lossy(&o.stdout).trim().to_lowercase())
}

/// Files whose checkout differs from the Git blob because of
/// `.gitattributes` (or `core.autocrlf`/`core.eol`): `eol=crlf`, a `filter`,
/// `ident` or `working-tree-encoding`. Found by `git check-attr`, with
/// attributes read from the commit itself (`--attr-source`), as a checkout of
/// that commit would. Their checked-out bytes come from `git cat-file
/// --filters` (the same conversion code `git checkout` runs), go into the
/// CAS, and the entry carries their size and BLAKE3.
///
/// Replay-divergence risk (design E8): a conversion git applies that this
/// misses. V2 found 617 such files in AOSP 16 (all `eol=crlf`); the tree
/// diff against a real checkout is the check.
fn convert(
    gitdir: &Path,
    commit: &str,
    files: &[(usize, Vec<u8>)],
    entries: &mut [(Vec<u8>, Entry)],
    cas: &Cas,
) -> Result<usize> {
    let autocrlf = matches!(git_config(gitdir, "core.autocrlf").as_deref(), Some("true"));
    let crlf_default = autocrlf || git_config(gitdir, "core.eol").as_deref() == Some("crlf");
    let mut input = Vec::new();
    for (_, rel) in files {
        input.extend_from_slice(rel);
        input.push(0);
    }
    const ATTRS: [&str; 5] = ["eol", "text", "filter", "ident", "working-tree-encoding"];
    let mut cmd = git(gitdir);
    cmd.arg(format!("--attr-source={commit}"))
        .args(["check-attr", "-z", "--stdin"])
        .args(ATTRS);
    let (mut child, mut out) = pipe_through(cmd, input)?;
    let mut buf = Vec::new();
    out.read_to_end(&mut buf)?;
    if !child.wait()?.success() {
        bail!("{}: git check-attr failed", gitdir.display());
    }
    // Output: <path> NUL <attr> NUL <value> NUL, ATTRS.len() per path, in order.
    let fields: Vec<&[u8]> = buf.split(|&b| b == 0).collect();
    let mut cand = Vec::new();
    for (k, (i, rel)) in files.iter().enumerate() {
        let base = k * ATTRS.len() * 3;
        let get = |a: usize| -> Result<&[u8]> {
            let f = fields
                .get(base + a * 3..base + a * 3 + 3)
                .ok_or_else(|| anyhow!("short check-attr output"))?;
            if f[0] != rel.as_slice() || f[1] != ATTRS[a].as_bytes() {
                bail!("check-attr output out of order");
            }
            Ok(f[2])
        };
        let set = |v: &[u8]| v != b"unspecified" && v != b"unset";
        let needs = get(0)? == b"crlf"
            || set(get(2)?)
            || get(3)? == b"set"
            || set(get(4)?)
            || (crlf_default && get(1)? != b"unset");
        if needs {
            if rel.contains(&b'\n') {
                bail!("path with newline needs conversion: {}", String::from_utf8_lossy(rel));
            }
            cand.push((*i, rel.clone()));
        }
    }
    if cand.is_empty() {
        return Ok(0);
    }
    // One `git cat-file --filters` per file: in --batch mode git (2.43)
    // prints the blob's size in the header but the converted bytes after it.
    let mut changed = 0;
    let mut raw = CatFile::spawn(gitdir)?;
    for (i, rel) in &cand {
        let e = &mut entries[*i].1;
        let mut cmd = git(gitdir);
        cmd.arg(format!("--attr-source={commit}"))
            .args(["cat-file", "--filters"])
            .arg(format!("--path={}", String::from_utf8_lossy(rel)))
            .arg(crate::blobs::hex(&e.oid))
            .stdout(Stdio::piped());
        if std::str::from_utf8(rel).is_err() {
            bail!("non-UTF-8 path needs conversion: {}", String::from_utf8_lossy(rel));
        }
        let mut child = cmd.spawn()?;
        let mut out = child.stdout.take().unwrap();
        let mut bytes = Vec::new();
        out.read_to_end(&mut bytes)?;
        if !child.wait()?.success() {
            bail!(
                "{}: git cat-file --filters {} failed",
                gitdir.display(),
                String::from_utf8_lossy(rel)
            );
        }
        let d = cas.put_bytes(&bytes)?;
        let size = bytes.len() as u64;
        let differs = size != e.size || {
            let rs = raw.request(&e.oid)?;
            let rd = rfs_store::Digest::of_reader((&mut raw.stdout).take(rs))?;
            raw.finish()?;
            rd != d
        };
        if differs {
            e.size = size;
            e.converted = Some(d.0);
            changed += 1;
        }
    }
    Ok(changed)
}

/// What a project's listing depends on besides its commit: checkout
/// conversion settings outside the tree. Part of the listing cache key.
fn conversion_inputs(gitdir: &Path) -> Vec<u8> {
    let mut v = Vec::new();
    for key in ["core.autocrlf", "core.eol"] {
        v.extend_from_slice(git_config(gitdir, key).unwrap_or_default().as_bytes());
        v.push(0);
    }
    if let Ok(o) = git(gitdir)
        .args(["config", "--get-regexp", r"^filter\."])
        .stderr(Stdio::null())
        .output()
    {
        v.extend_from_slice(&o.stdout);
    }
    v.push(0);
    v.extend_from_slice(&std::fs::read(gitdir.join("info/attributes")).unwrap_or_default());
    v
}

/// Listing cache (M3): a project's listing is a function of its commit, its
/// path and [`conversion_inputs`], so a re-import after `repo sync` lists
/// only the projects that moved. `<store>/importcache/<key>`, written
/// atomically. Replay-divergence risk (design E8): a stale entry would serve
/// an old tree; the key holds every input of the listing, and converted
/// content must still be in the CAS or the entry is ignored.
struct ListCache {
    dir: PathBuf,
    git_version: Vec<u8>,
}

const LIST_MAGIC: &[u8; 8] = b"RFSLST01";

impl ListCache {
    fn new(store: &Path) -> Result<ListCache> {
        let o = Command::new("git").arg("--version").output()?;
        Ok(ListCache {
            dir: store.join("importcache"),
            git_version: o.stdout,
        })
    }

    fn key(&self, gitdir: &Path, commit: &str, prefix: &str) -> PathBuf {
        let mut h = blake3::Hasher::new();
        // v2 (M5): symlink and gitlink entries carry their OID.
        h.update(b"rfs import listing v2\0");
        h.update(&self.git_version);
        for part in [commit.as_bytes(), prefix.as_bytes(), &conversion_inputs(gitdir)] {
            h.update(&(part.len() as u64).to_le_bytes());
            h.update(part);
        }
        self.dir.join(h.finalize().to_hex().as_str())
    }

    fn load(&self, f: &Path, proj: u32, cas: &Cas) -> Option<Listed> {
        let b = std::fs::read(f).ok()?;
        let mut r = b.get(8..)?;
        if b.get(..8)? != LIST_MAGIC {
            return None;
        }
        fn take<'a>(r: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            let (a, rest) = (r.get(..n)?, r.get(n..)?);
            *r = rest;
            Some(a)
        }
        let u32_ = |r: &mut &[u8]| Some(u32::from_le_bytes(take(r, 4)?.try_into().ok()?));
        let converted = u32_(&mut r)? as usize;
        let mut entries = Vec::new();
        while !r.is_empty() {
            let n = u32_(&mut r)? as usize;
            let path = take(&mut r, n)?.to_vec();
            let kind = Kind::from_u8(take(&mut r, 1)?[0]);
            let flags = take(&mut r, 1)?[0];
            let size = u64::from_le_bytes(take(&mut r, 8)?.try_into().ok()?);
            let oid: [u8; 20] = take(&mut r, 20)?.try_into().ok()?;
            let n = u32_(&mut r)? as usize;
            let link = take(&mut r, n)?.to_vec();
            let conv = if flags & 2 != 0 {
                let d: [u8; 32] = take(&mut r, 32)?.try_into().ok()?;
                if !cas.contains(&rfs_store::Digest(d)) {
                    return None;
                }
                Some(d)
            } else {
                None
            };
            entries.push((
                path,
                Entry {
                    kind,
                    exec: flags & 1 != 0,
                    size,
                    oid,
                    proj: if flags & 8 != 0 { proj } else { u32::MAX },
                    link,
                    converted: conv,
                    readonly: flags & 4 != 0,
                },
            ));
        }
        Some(Listed { entries, converted })
    }

    fn store(&self, f: &Path, l: &Listed) -> Result<()> {
        let mut b = LIST_MAGIC.to_vec();
        b.extend_from_slice(&(l.converted as u32).to_le_bytes());
        for (path, e) in &l.entries {
            b.extend_from_slice(&(path.len() as u32).to_le_bytes());
            b.extend_from_slice(path);
            b.push(e.kind as u8);
            let flags = e.exec as u8
                | (e.converted.is_some() as u8) << 1
                | (e.readonly as u8) << 2
                | ((e.proj != u32::MAX) as u8) << 3;
            b.push(flags);
            b.extend_from_slice(&e.size.to_le_bytes());
            b.extend_from_slice(&e.oid);
            b.extend_from_slice(&(e.link.len() as u32).to_le_bytes());
            b.extend_from_slice(&e.link);
            if let Some(d) = e.converted {
                b.extend_from_slice(&d);
            }
        }
        std::fs::create_dir_all(&self.dir)?;
        let tmp = f.with_extension(format!("tmp.{}", std::process::id()));
        std::fs::write(&tmp, &b)?;
        std::fs::rename(&tmp, f)?;
        Ok(())
    }
}

/// List a project, from the listing cache when its inputs are unchanged.
fn list_cached(
    gitdir: &Path,
    rev: &str,
    proj: u32,
    prefix: &str,
    cas: &Cas,
    cache: Option<&ListCache>,
) -> Result<(Listed, bool, String)> {
    let commit = resolve_rev(gitdir, rev)?;
    let Some(c) = cache else {
        return Ok((list_project(gitdir, &commit, proj, prefix, cas)?, false, commit));
    };
    let f = c.key(gitdir, &commit, prefix);
    if let Some(l) = c.load(&f, proj, cas) {
        return Ok((l, true, commit));
    }
    let l = list_project(gitdir, &commit, proj, prefix, cas)?;
    c.store(&f, &l)?;
    Ok((l, false, commit))
}

fn list_project(gitdir: &Path, commit: &str, proj: u32, prefix: &str, cas: &Cas) -> Result<Listed> {
    let commit = commit.to_string();
    let mut child = git(gitdir)
        .args(["ls-tree", "-r", "-l", "-z", "--full-tree", &commit])
        .stdout(Stdio::piped())
        .spawn()?;
    let mut rd = BufReader::with_capacity(1 << 20, child.stdout.take().unwrap());
    let mut entries = Vec::new();
    let mut links: Vec<(usize, [u8; 20])> = Vec::new();
    let mut files: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut attrs = gitdir.join("info/attributes").is_file();
    let mut rec = Vec::new();
    loop {
        rec.clear();
        if rd.read_until(0, &mut rec)? == 0 {
            break;
        }
        if rec.last() == Some(&0) {
            rec.pop();
        }
        // "<mode> <type> <oid> <size>\t<path>"
        let tab = rec
            .iter()
            .position(|&b| b == b'\t')
            .ok_or_else(|| anyhow!("bad ls-tree line"))?;
        let meta = std::str::from_utf8(&rec[..tab])?;
        let path = &rec[tab + 1..];
        let f: Vec<&str> = meta.split_whitespace().collect();
        let [mode, _ty, oid, size] = f.as_slice() else {
            bail!("bad ls-tree line: {meta}");
        };
        let mut full = prefix.as_bytes().to_vec();
        full.push(b'/');
        full.extend_from_slice(path);
        match *mode {
            "100644" | "100755" | "100664" => {
                let oid = unhex20(oid).ok_or_else(|| anyhow!("bad oid {oid}"))?;
                attrs |= path.rsplit(|&b| b == b'/').next() == Some(b".gitattributes".as_slice());
                files.push((entries.len(), path.to_vec()));
                entries.push((
                    full,
                    Entry {
                        kind: Kind::File,
                        exec: *mode == "100755",
                        size: size.parse()?,
                        oid,
                        proj,
                        link: Vec::new(),
                        converted: None,
                        readonly: false,
                    },
                ));
            }
            "120000" => {
                let oid = unhex20(oid).ok_or_else(|| anyhow!("bad oid {oid}"))?;
                links.push((entries.len(), oid));
                entries.push((full, Entry::symlink(b"")));
            }
            // Submodule (gitlink): an empty directory, as repo leaves it. The
            // commit OID is kept for the generated Git index (M5 G3): a
            // directory with a nonzero OID is a gitlink.
            "160000" => {
                let mut e = Entry::dir();
                e.oid = unhex20(oid).ok_or_else(|| anyhow!("bad oid {oid}"))?;
                e.proj = proj;
                entries.push((full, e))
            }
            m => bail!("{}: unknown mode {m}", gitdir.display()),
        }
    }
    if !child.wait()?.success() {
        bail!("{}: git ls-tree {commit} failed", gitdir.display());
    }
    let crlf_config = git_config(gitdir, "core.autocrlf").as_deref() == Some("true")
        || git_config(gitdir, "core.eol").as_deref() == Some("crlf");
    let converted = if attrs || crlf_config {
        convert(gitdir, &commit, &files, &mut entries, cas)?
    } else {
        0
    };
    if !links.is_empty() {
        let mut cat = CatFile::spawn(gitdir)?;
        for (i, oid) in links {
            let size = cat.request(&oid)?;
            let mut t = vec![0u8; size as usize];
            cat.stdout.read_exact(&mut t)?;
            cat.finish()?;
            let mut e = Entry::symlink(&t);
            e.proj = proj;
            e.oid = oid; // for the generated Git index (M5 G3)
            entries[i].1 = e;
        }
    }
    Ok(Listed { entries, converted })
}

/// `dest`'s symlink target pointing at `src` (both relative to the client
/// top), as a relative path, the way repo's `os.path.relpath` makes it.
fn rel_link(src: &str, dest: &str) -> PathBuf {
    let s: Vec<_> = Path::new(src).components().collect();
    let d: Vec<_> = Path::new(dest).parent().unwrap_or(Path::new("")).components().collect();
    let common = s.iter().zip(&d).take_while(|(a, b)| a == b).count();
    let mut p = PathBuf::new();
    for _ in common..d.len() {
        p.push("..");
    }
    for c in &s[common..] {
        p.push(c);
    }
    if p.as_os_str().is_empty() {
        p.push(".");
    }
    p
}

fn clean_rel(p: &str) -> Result<String> {
    let path = Path::new(p);
    if path
        .components()
        .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        bail!("unsafe manifest path {p}");
    }
    Ok(p.trim_matches('/').to_string())
}

#[derive(Debug)]
pub struct Summary {
    pub projects: usize,
    /// Files whose checkout differs from the blob (.gitattributes).
    pub converted: usize,
    pub skipped: usize,
    /// Manifest projects left out because they are not in
    /// `.repo/project.list` (group filter, or not synced by this client).
    pub not_listed: usize,
    pub entries: usize,
    /// Projects whose listing came from the listing cache.
    pub cached: usize,
    /// Entries whose mtime was kept from `--prev`.
    pub kept: usize,
    pub secs: f64,
}

pub struct Options<'a> {
    pub top: &'a Path,
    pub manifest: &'a Path,
    pub index: &'a Path,
    /// Store whose CAS receives converted (checked-out) content.
    pub store: &'a Path,
    pub jobs: usize,
    /// Reuse listings of unchanged projects from `<store>/importcache`.
    pub cache: bool,
    /// M5 G5: the previous base; unchanged entries keep its mtimes.
    pub prev: Option<&'a Path>,
    /// M5 G1: `.repo` is a directory that `rfsd checkout` fills in the upper
    /// layer, and `<project>/.git` is a relative symlink to
    /// `.repo/projects/<path>.git` (repo's own layout). Off: M3's absolute
    /// symlinks into the source client (D10).
    pub virtual_repo: bool,
    /// Per project path, a revision that replaces the manifest's (`rfsd
    /// sync` keeps a dirty project at its old commit, G6).
    pub revisions: Option<&'a std::collections::HashMap<String, String>>,
}

pub fn import(o: &Options) -> Result<Summary> {
    let t0 = Instant::now();
    let xml = std::fs::read_to_string(o.manifest).with_context(|| o.manifest.display().to_string())?;
    let mut projects = parse_manifest(&xml)?;
    // Only projects this client actually synced (groups); repo writes
    // .repo/project.list after a sync.
    // A project the manifest names but the list lacks is reported, not
    // silently dropped: importing an older manifest into a client synced to
    // a newer one (M6 X4: r3 into an r4 client) loses projects removed since,
    // and the build then fails far from the cause.
    let mut not_listed = 0;
    if let Ok(list) = std::fs::read_to_string(o.top.join(".repo/project.list")) {
        let have: HashSet<&str> = list.lines().map(str::trim).collect();
        let (keep, drop): (Vec<_>, Vec<_>) = projects.into_iter().partition(|p| have.contains(p.path.as_str()));
        projects = keep;
        not_listed = drop.len();
        if not_listed > 0 {
            let names: Vec<&str> = drop.iter().take(20).map(|p| p.path.as_str()).collect();
            eprintln!(
                "rfsd import: {not_listed} manifest projects not in .repo/project.list (group filter, or not synced by this client), left out: {}{}",
                names.join(" "),
                if not_listed > names.len() { " ..." } else { "" }
            );
        }
    }
    projects.sort_by(|a, b| a.path.cmp(&b.path));
    let mut skipped = 0;
    let mut todo = Vec::new();
    for p in projects {
        let path = clean_rel(&p.path)?;
        let mut p = p;
        if let Some(r) = o.revisions.and_then(|m| m.get(&path)) {
            p.revision = r.clone();
        }
        let gitdir = o.top.join(".repo/projects").join(format!("{path}.git"));
        if !gitdir.is_dir() {
            eprintln!("rfsd import: skipping {path}: no {}", gitdir.display());
            skipped += 1;
            continue;
        }
        todo.push((p, path, gitdir));
    }
    let mut b = Builder::new();
    for (_, _, g) in &todo {
        b.add_project(g.clone());
    }
    let cas = Cas::new(o.store.join("cas"));
    let cache = if o.cache { Some(ListCache::new(o.store)?) } else { None };
    let cached = AtomicUsize::new(0);
    let next = AtomicUsize::new(0);
    let times: Mutex<Vec<(f64, usize, String)>> = Mutex::new(Vec::new());
    let t_list = Instant::now();
    type Slot = Option<Result<(Listed, String)>>;
    let results: Mutex<Vec<Slot>> = Mutex::new((0..todo.len()).map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..o.jobs.max(1) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some((p, path, gitdir)) = todo.get(i) else { break };
                let t = Instant::now();
                let r = list_cached(gitdir, &p.revision, i as u32, path, &cas, cache.as_ref()).map(|(l, hit, c)| {
                    if hit {
                        cached.fetch_add(1, Ordering::Relaxed);
                    }
                    (l, c)
                });
                let n = r.as_ref().map(|l| l.0.entries.len()).unwrap_or(0);
                times.lock().unwrap().push((t.elapsed().as_secs_f64(), n, path.clone()));
                results.lock().unwrap()[i] = Some(r);
            });
        }
    });
    // Where the import time goes (M3 V2: 277 s for AOSP 16 at -j 8).
    let mut times = times.into_inner().unwrap();
    times.sort_by(|a, b| b.0.total_cmp(&a.0));
    let busy: f64 = times.iter().map(|t| t.0).sum();
    eprintln!(
        "rfsd import: listing {:.1} s wall, {:.1} s summed over projects; slowest:",
        t_list.elapsed().as_secs_f64(),
        busy
    );
    for (secs, n, path) in times.iter().take(10) {
        eprintln!("  {secs:7.1} s {n:8} entries  {path}");
    }
    let t_build = Instant::now();
    let mut converted = 0;
    let mut imported = Vec::with_capacity(todo.len());
    for (i, r) in results.into_inner().unwrap().into_iter().enumerate() {
        let (p, path, gitdir) = &todo[i];
        let (listed, commit) = r.unwrap().with_context(|| format!("project {}", p.name))?;
        converted += listed.converted;
        b.insert(path.as_bytes(), Entry::dir())?;
        for (fp, e) in listed.entries {
            b.insert(&fp, e)?;
        }
        let target = if o.virtual_repo {
            let depth = path.split('/').count();
            PathBuf::from(format!("{}.repo/projects/{path}.git", "../".repeat(depth)))
        } else {
            std::fs::canonicalize(gitdir)?
        };
        b.insert(
            format!("{path}/.git").as_bytes(),
            Entry::symlink(target.as_os_str().as_bytes()),
        )?;
        imported.push(Imported {
            name: p.name.clone(),
            path: path.clone(),
            commit,
            gitdir: gitdir.clone(),
        });
    }
    for (p, path, _) in &todo {
        for (src, dest) in &p.copyfiles {
            let src = format!("{path}/{}", clean_rel(src)?);
            let mut e = b
                .get(src.as_bytes())
                .filter(|e| e.kind == Kind::File)
                .cloned()
                .ok_or_else(|| anyhow!("copyfile source {src} is not a file"))?;
            // repo's _CopyFile makes the copy read-only.
            e.readonly = true;
            b.insert(clean_rel(dest)?.as_bytes(), e)?;
        }
        for (src, dest) in &p.linkfiles {
            let src = format!("{path}/{}", clean_rel(src)?);
            let dest = clean_rel(dest)?;
            let t = rel_link(&src, &dest);
            b.insert(dest.as_bytes(), Entry::symlink(t.as_os_str().as_bytes()))?;
        }
    }
    if o.virtual_repo {
        b.insert(b".repo", Entry::dir())?;
    } else {
        let repo = std::fs::canonicalize(o.top.join(".repo"))?;
        b.insert(b".repo", Entry::symlink(repo.as_os_str().as_bytes()))?;
    }
    if b.get(b"out").is_none() {
        b.insert(b"out", Entry::dir())?;
    }
    eprintln!("rfsd import: tree build {:.1} s", t_build.elapsed().as_secs_f64());
    let t_write = Instant::now();
    let kept = match o.prev {
        Some(p) => {
            let prev = crate::index::Index::open(p)?;
            let k = b.inherit(&prev);
            eprintln!(
                "rfsd import: {k} of {} entries unchanged against {} (mtime kept)",
                b.len(),
                p.display()
            );
            k
        }
        None => 0,
    };
    // Every entry's ctime is this time (M5 risk M1), so it must be later than
    // any time the previous index handed out.
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64;
    b.write(o.index, now)?;
    write_projects(o.index, &imported)?;
    eprintln!("rfsd import: index write {:.1} s", t_write.elapsed().as_secs_f64());
    Ok(Summary {
        projects: todo.len(),
        converted,
        skipped,
        not_listed,
        entries: b.len(),
        cached: cached.into_inner(),
        kept,
        secs: t0.elapsed().as_secs_f64(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_and_links() {
        let m = r#"<manifest><default revision="main"/>
          <project name="platform/build" path="build/make" revision="abc">
            <copyfile src="core/root.mk" dest="Makefile"/>
            <linkfile src="target" dest="build/target"/>
            <project name="sub" path="inner"/>
          </project>
          <project name="foo"/></manifest>"#;
        let p = parse_manifest(m).unwrap();
        assert_eq!(p.len(), 3);
        assert_eq!(p[0].path, "build/make");
        assert_eq!(p[0].revision, "abc");
        assert_eq!(p[0].copyfiles, [("core/root.mk".to_string(), "Makefile".to_string())]);
        assert_eq!(p[1].path, "build/make/inner");
        assert_eq!(p[1].revision, "main");
        assert_eq!(p[2].path, "foo");
        assert_eq!(rel_link("build/make/target", "build/target"), Path::new("make/target"));
        assert_eq!(
            rel_link("build/make/core/root.mk", "Makefile"),
            Path::new("build/make/core/root.mk")
        );
        assert_eq!(rel_link("a/b", "c/d/e"), Path::new("../../a/b"));
        assert!(clean_rel("../x").is_err());
    }
}
