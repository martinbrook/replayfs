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
use std::io::{BufRead, BufReader, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};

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

fn resolve_rev(gitdir: &Path, rev: &str) -> Result<String> {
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
}

fn list_project(gitdir: &Path, rev: &str, proj: u32, prefix: &str) -> Result<Listed> {
    let commit = resolve_rev(gitdir, rev)?;
    let mut child = git(gitdir)
        .args(["ls-tree", "-r", "-l", "-z", "--full-tree", &commit])
        .stdout(Stdio::piped())
        .spawn()?;
    let mut rd = BufReader::with_capacity(1 << 20, child.stdout.take().unwrap());
    let mut entries = Vec::new();
    let mut links: Vec<(usize, [u8; 20])> = Vec::new();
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
                entries.push((
                    full,
                    Entry {
                        kind: Kind::File,
                        exec: *mode == "100755",
                        size: size.parse()?,
                        oid,
                        proj,
                        link: Vec::new(),
                    },
                ));
            }
            "120000" => {
                let oid = unhex20(oid).ok_or_else(|| anyhow!("bad oid {oid}"))?;
                links.push((entries.len(), oid));
                entries.push((full, Entry::symlink(b"")));
            }
            // Submodule (gitlink): an empty directory, as repo leaves it.
            "160000" => entries.push((full, Entry::dir())),
            m => bail!("{}: unknown mode {m}", gitdir.display()),
        }
    }
    if !child.wait()?.success() {
        bail!("{}: git ls-tree {commit} failed", gitdir.display());
    }
    if !links.is_empty() {
        let mut cat = CatFile::spawn(gitdir)?;
        for (i, oid) in links {
            let size = cat.request(&oid)?;
            let mut t = vec![0u8; size as usize];
            cat.stdout.read_exact(&mut t)?;
            cat.finish()?;
            let mut e = Entry::symlink(&t);
            e.proj = proj;
            entries[i].1 = e;
        }
    }
    Ok(Listed { entries })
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
    pub skipped: usize,
    pub entries: usize,
    pub secs: f64,
}

pub struct Options<'a> {
    pub top: &'a Path,
    pub manifest: &'a Path,
    pub index: &'a Path,
    pub jobs: usize,
}

pub fn import(o: &Options) -> Result<Summary> {
    let t0 = Instant::now();
    let xml = std::fs::read_to_string(o.manifest).with_context(|| o.manifest.display().to_string())?;
    let mut projects = parse_manifest(&xml)?;
    // Only projects this client actually synced (groups); repo writes
    // .repo/project.list after a sync.
    if let Ok(list) = std::fs::read_to_string(o.top.join(".repo/project.list")) {
        let have: HashSet<&str> = list.lines().map(str::trim).collect();
        projects.retain(|p| have.contains(p.path.as_str()));
    }
    projects.sort_by(|a, b| a.path.cmp(&b.path));
    let mut skipped = 0;
    let mut todo = Vec::new();
    for p in projects {
        let path = clean_rel(&p.path)?;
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
    let next = AtomicUsize::new(0);
    let times: Mutex<Vec<(f64, usize, String)>> = Mutex::new(Vec::new());
    let t_list = Instant::now();
    let results: Mutex<Vec<Option<Result<Listed>>>> = Mutex::new((0..todo.len()).map(|_| None).collect());
    std::thread::scope(|s| {
        for _ in 0..o.jobs.max(1) {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some((p, path, gitdir)) = todo.get(i) else { break };
                let t = Instant::now();
                let r = list_project(gitdir, &p.revision, i as u32, path);
                let n = r.as_ref().map(|l| l.entries.len()).unwrap_or(0);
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
    for (i, r) in results.into_inner().unwrap().into_iter().enumerate() {
        let (p, path, gitdir) = &todo[i];
        let listed = r.unwrap().with_context(|| format!("project {}", p.name))?;
        b.insert(path.as_bytes(), Entry::dir())?;
        for (fp, e) in listed.entries {
            b.insert(&fp, e)?;
        }
        let gd = std::fs::canonicalize(gitdir)?;
        b.insert(
            format!("{path}/.git").as_bytes(),
            Entry::symlink(gd.as_os_str().as_bytes()),
        )?;
    }
    for (p, path, _) in &todo {
        for (src, dest) in &p.copyfiles {
            let src = format!("{path}/{}", clean_rel(src)?);
            let e = b
                .get(src.as_bytes())
                .filter(|e| e.kind == Kind::File)
                .cloned()
                .ok_or_else(|| anyhow!("copyfile source {src} is not a file"))?;
            b.insert(clean_rel(dest)?.as_bytes(), e)?;
        }
        for (src, dest) in &p.linkfiles {
            let src = format!("{path}/{}", clean_rel(src)?);
            let dest = clean_rel(dest)?;
            let t = rel_link(&src, &dest);
            b.insert(dest.as_bytes(), Entry::symlink(t.as_os_str().as_bytes()))?;
        }
    }
    let repo = std::fs::canonicalize(o.top.join(".repo"))?;
    b.insert(b".repo", Entry::symlink(repo.as_os_str().as_bytes()))?;
    if b.get(b"out").is_none() {
        b.insert(b"out", Entry::dir())?;
    }
    eprintln!("rfsd import: tree build {:.1} s", t_build.elapsed().as_secs_f64());
    let t_write = Instant::now();
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64;
    b.write(o.index, now)?;
    eprintln!("rfsd import: index write {:.1} s", t_write.elapsed().as_secs_f64());
    Ok(Summary {
        projects: todo.len(),
        skipped,
        entries: b.len(),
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
