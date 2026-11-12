//! `rfsd import | mount | shell` (M3, M4). See docs/m3-design.md, docs/m4-design.md.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use rfsd::{blobs::Blobs, fs, import, index::Index, shell};

const USAGE: &str = "usage:
  rfsd import --top <repo client> --manifest <resolved manifest.xml> --index <file> --store <dir> [-j N] [--no-cache]
              [--prev <index>]      (M5: keep mtimes of entries unchanged against it)
              [--virtual-repo]      (M5: .git -> .repo/projects/<path>.git, .repo from rfsd checkout)
  rfsd checkout --index <file> --upper <dir> --top <repo client> [--objects <dir>]
              [--state <dir>] [--uid N --gid N]   (M5: per-checkout .repo + Git indexes; run unmounted)
  rfsd sync   --index <cur> --new-index <file> --manifest <m.xml> --top <repo client> --store <dir>
              --upper <dir> [--state <dir>] [--objects <dir>] [--uid N --gid N] [-j N]
              (M5: run unmounted after `repo sync -n`; then mount --index <new-index>)
  rfsd fsmonitor --log <changes.jsonl> --gen N --prefix <project path> 2 <token>   (core.fsmonitor hook)
  rfsd mount  --index <file> --store <dir> --upper <dir> --mnt <dir> [--state <dir>]
              [--uid N --gid N] [--strict-ro] [--no-passthrough] [--threads N]
              [--out-store <dir>]   (M4: store whose CAS holds lazy outputs' blobs)
              [--log-out]           (also log changes under out/ to changes.jsonl)
              [--no-file-attr-cache] (upper file attrs with TTL 0, as M3)
              [--backing-cache N] (passthrough backings kept open, default 4096)
  rfsd shell  --mnt <dir> [--out <dir>] [--src /rfs/src] [--cwd rel]
              [--rootfs <image dir> [--bind host:inside]...] -- cmd args...";

struct Args(Vec<String>);

impl Args {
    fn opt(&mut self, name: &str) -> Option<String> {
        let i = self.0.iter().position(|a| a == name)?;
        if i + 1 >= self.0.len() {
            return None;
        }
        let v = self.0.remove(i + 1);
        self.0.remove(i);
        Some(v)
    }
    fn req(&mut self, name: &str) -> Result<String> {
        self.opt(name).with_context(|| format!("missing {name}\n{USAGE}"))
    }
    fn flag(&mut self, name: &str) -> bool {
        match self.0.iter().position(|a| a == name) {
            Some(i) => {
                self.0.remove(i);
                true
            }
            None => false,
        }
    }
    fn done(&self) -> Result<()> {
        if let Some(a) = self.0.first() {
            bail!("unexpected argument {a}\n{USAGE}");
        }
        Ok(())
    }
}

/// Exclusive lock on `<state>/lock` for as long as the returned file lives:
/// held by a mount, and taken by checkout and sync, which must not run
/// while the checkout is mounted (M5 risk M8).
fn lock_state(state: &std::path::Path, what: &str) -> Result<std::fs::File> {
    std::fs::create_dir_all(state)?;
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(state.join("lock"))?;
    use std::os::fd::AsRawFd;
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        bail!("{what}: {} is in use (is the checkout mounted?)", state.display());
    }
    Ok(f)
}

fn env_u32(k: &str) -> Option<u32> {
    std::env::var(k).ok()?.parse().ok()
}

/// The daemon holds a passthrough backing file per open file and git pipes
/// per project: lift the soft descriptor limit (1,024 by default) to the
/// hard one.
fn raise_nofile() {
    let mut r = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) == 0 && r.rlim_cur < r.rlim_max {
            r.rlim_cur = r.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &r);
        }
    }
}

fn main() -> Result<()> {
    let mut all: Vec<String> = std::env::args().skip(1).collect();
    if all.is_empty() {
        bail!("{USAGE}");
    }
    let sub = all.remove(0);
    let (opts, rest) = match all.iter().position(|a| a == "--") {
        Some(i) => (all[..i].to_vec(), all[i + 1..].to_vec()),
        None => (all, Vec::new()),
    };
    let mut a = Args(opts);
    match sub.as_str() {
        "import" => {
            let top = PathBuf::from(a.req("--top")?);
            let manifest = PathBuf::from(a.req("--manifest")?);
            let index = PathBuf::from(a.req("--index")?);
            let store = PathBuf::from(a.req("--store")?);
            let jobs = a.opt("-j").map(|j| j.parse()).transpose()?.unwrap_or(32);
            let cache = !a.flag("--no-cache");
            let prev = a.opt("--prev").map(PathBuf::from);
            let virtual_repo = a.flag("--virtual-repo");
            a.done()?;
            let s = import::import(&import::Options {
                top: &top,
                manifest: &manifest,
                index: &index,
                store: &store,
                jobs,
                cache,
                prev: prev.as_deref(),
                virtual_repo,
                revisions: None,
            })?;
            println!(
                "rfsd import: {} projects ({} skipped, {} not in project.list, {} unchanged from the listing cache), {} entries ({} converted by .gitattributes, {} with mtime kept), {:.1} s -> {}",
                s.projects,
                s.skipped,
                s.not_listed,
                s.cached,
                s.entries,
                s.converted,
                s.kept,
                s.secs,
                index.display()
            );
        }
        "checkout" => {
            let index = PathBuf::from(a.req("--index")?);
            let upper = PathBuf::from(a.req("--upper")?);
            let top = PathBuf::from(a.req("--top")?);
            let objects = a.opt("--objects").map(PathBuf::from);
            let state = a
                .opt("--state")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(format!("{}.state", upper.display())));
            let uid = a
                .opt("--uid")
                .map(|v| v.parse())
                .transpose()?
                .or(env_u32("SUDO_UID"))
                .unwrap_or(0);
            let gid = a
                .opt("--gid")
                .map(|v| v.parse())
                .transpose()?
                .or(env_u32("SUDO_GID"))
                .unwrap_or(0);
            a.done()?;
            let rfsd = std::env::current_exe()?;
            std::fs::create_dir_all(&upper)?;
            let upper = std::fs::canonicalize(&upper)?;
            let _lock = lock_state(&state, "rfsd checkout")?;
            let log = std::fs::canonicalize(&state)?.join("changes.jsonl");
            let s = rfsd::git::checkout(&rfsd::git::CheckoutOptions {
                index: &index,
                upper: &upper,
                top: &top,
                objects: objects.as_deref(),
                log: &log,
                rfsd: &rfsd,
                uid,
                gid,
                only: None,
                keep_index: &[],
                set_head: &[],
            })?;
            println!(
                "rfsd checkout: {} projects, {} index entries -> {}/.repo",
                s.projects,
                s.entries,
                upper.display()
            );
        }
        "sync" => {
            let index = PathBuf::from(a.req("--index")?);
            let new_index = PathBuf::from(a.req("--new-index")?);
            let manifest = PathBuf::from(a.req("--manifest")?);
            let top = PathBuf::from(a.req("--top")?);
            let store = PathBuf::from(a.req("--store")?);
            let upper = std::fs::canonicalize(a.req("--upper")?)?;
            let state = a
                .opt("--state")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(format!("{}.state", upper.display())));
            let objects = a.opt("--objects").map(PathBuf::from);
            let uid = a
                .opt("--uid")
                .map(|v| v.parse())
                .transpose()?
                .or(env_u32("SUDO_UID"))
                .unwrap_or(0);
            let gid = a
                .opt("--gid")
                .map(|v| v.parse())
                .transpose()?
                .or(env_u32("SUDO_GID"))
                .unwrap_or(0);
            let jobs = a.opt("-j").map(|j| j.parse()).transpose()?.unwrap_or(32);
            a.done()?;
            let _lock = lock_state(&state, "rfsd sync")?;
            let s = rfsd::sync::sync(&rfsd::sync::Options {
                index: &index,
                new_index: &new_index,
                manifest: &manifest,
                top: &top,
                store: &store,
                upper: &upper,
                state: &state,
                objects: objects.as_deref(),
                uid,
                gid,
                jobs,
            })?;
            for (p, r) in &s.kept {
                eprintln!("rfsd sync: kept {p} at its old commit: {r}");
            }
            println!(
                "rfsd sync: {} projects moved, {} unchanged, {} kept; {} entries, {} with mtime kept -> {}",
                s.swapped.len(),
                s.unchanged,
                s.kept.len(),
                s.entries,
                s.kept_entries,
                new_index.display()
            );
        }
        "fsmonitor" => {
            let log = PathBuf::from(a.req("--log")?);
            let gen: u64 = a.req("--gen")?.parse()?;
            let prefix = a.req("--prefix")?;
            let pos = std::mem::take(&mut a.0);
            let [version, tok] = pos.as_slice() else {
                bail!("rfsd fsmonitor: want <version> <token>, got {pos:?}");
            };
            let mut out = std::io::BufWriter::new(std::io::stdout().lock());
            rfsd::git::fsmonitor(&log, gen, &prefix, version, tok, &mut out)?;
            std::io::Write::flush(&mut out)?;
        }
        "mount" => {
            raise_nofile();
            let index = PathBuf::from(a.req("--index")?);
            let store = PathBuf::from(a.req("--store")?);
            let upper = PathBuf::from(a.req("--upper")?);
            let mnt = PathBuf::from(a.req("--mnt")?);
            let state = a
                .opt("--state")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(format!("{}.state", upper.display())));
            let uid = a
                .opt("--uid")
                .map(|v| v.parse())
                .transpose()?
                .or(env_u32("SUDO_UID"))
                .unwrap_or(0);
            let gid = a
                .opt("--gid")
                .map(|v| v.parse())
                .transpose()?
                .or(env_u32("SUDO_GID"))
                .unwrap_or(0);
            let out_store = a.opt("--out-store").map(PathBuf::from);
            let strict_ro = a.flag("--strict-ro");
            let log_out = a.flag("--log-out");
            let no_file_attr_cache = a.flag("--no-file-attr-cache");
            let no_passthrough = a.flag("--no-passthrough");
            let backing_cache = a.opt("--backing-cache").map(|v| v.parse()).transpose()?.unwrap_or(4096);
            let threads = a.opt("--threads").map(|v| v.parse()).transpose()?.unwrap_or(32);
            a.done()?;
            let _lock = lock_state(&state, "rfsd mount")?;
            std::fs::create_dir_all(&mnt)?;
            let idx = Index::open(&index)?;
            // The index names the importing host's client gitdirs. Where one
            // is missing (a host with no AOSP client, M6 B2), read through
            // the checkout's own gitdir in the upper layer instead: `rfsd
            // checkout` points it at the (blobless) object store, whose
            // promisor remote fetches blobs on demand. Reads are by OID
            // either way, so the bytes are the ones the index names.
            let mut from_checkout = 0usize;
            let gitdirs: Vec<PathBuf> = (0..idx.n_projects())
                .map(|p| {
                    let g = idx.project(p).unwrap().to_owned();
                    if g.exists() {
                        return g;
                    }
                    let s = g.to_string_lossy();
                    match s.find("/.repo/projects/") {
                        Some(i) => {
                            let c = upper.join(&s[i + 1..]);
                            if c.join("objects").exists() {
                                from_checkout += 1;
                                c
                            } else {
                                g
                            }
                        }
                        None => g,
                    }
                })
                .collect();
            if from_checkout > 0 {
                eprintln!("rfsd: {from_checkout} projects read through the checkout's gitdirs (no client gitdir)");
            }
            let owner = (uid != 0).then_some((uid, gid));
            let blobs = Blobs::open(&store, gitdirs, owner)?;
            let fsys = fs::RfsFs::new(
                idx,
                blobs,
                fs::Config {
                    upper,
                    journal: state.join("whiteouts"),
                    changes: state.join("changes.jsonl"),
                    uid,
                    gid,
                    strict_ro,
                    no_passthrough,
                    log_out,
                    no_file_attr_cache,
                    backing_cache,
                    out_cas: out_store.map(|s| rfs_store::cas::Cas::new(s.join("cas"))),
                },
            )?;
            let mut cfg = fuser::Config::default();
            cfg.mount_options = vec![
                fuser::MountOption::FSName("rfs".into()),
                fuser::MountOption::Subtype("rfs".into()),
                fuser::MountOption::DefaultPermissions,
                fuser::MountOption::NoDev,
                fuser::MountOption::NoAtime,
            ];
            cfg.acl = fuser::SessionACL::All;
            cfg.n_threads = Some(threads);
            cfg.clone_fd = true;
            eprintln!("rfsd: serving {} at {}", index.display(), mnt.display());
            let slot = fsys.notifier_slot();
            let session = fuser::Session::new(fsys, &mnt, &cfg)?;
            let _ = slot.set(session.notifier());
            session.run()?;
            let s = rfsd::blobs::stats();
            eprintln!(
                "rfsd: unmounted; fetched {} blobs ({} bytes), {} hashed only",
                s.fetched, s.fetched_bytes, s.hashed_only
            );
        }
        "shell" => {
            let rootfs = a.opt("--rootfs").map(PathBuf::from);
            let mut binds = Vec::new();
            while let Some(b) = a.opt("--bind") {
                let (h, i) = b
                    .split_once(':')
                    .with_context(|| format!("--bind {b}: want host:inside"))?;
                binds.push((PathBuf::from(h), PathBuf::from(i)));
            }
            let o = shell::Options {
                rootfs,
                binds,
                mnt: PathBuf::from(a.req("--mnt")?),
                out: a.opt("--out").map(PathBuf::from),
                src: PathBuf::from(a.opt("--src").unwrap_or_else(|| "/rfs/src".into())),
                cwd: PathBuf::from(a.opt("--cwd").unwrap_or_default()),
                uid: a
                    .opt("--uid")
                    .map(|v| v.parse())
                    .transpose()?
                    .or(env_u32("SUDO_UID"))
                    .unwrap_or(0),
                gid: a
                    .opt("--gid")
                    .map(|v| v.parse())
                    .transpose()?
                    .or(env_u32("SUDO_GID"))
                    .unwrap_or(0),
                user: std::env::var("SUDO_USER").ok(),
                cmd: rest,
            };
            a.done()?;
            shell::run(&o)?;
        }
        _ => bail!("{USAGE}"),
    }
    Ok(())
}
