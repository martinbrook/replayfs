//! `rfsd import | mount | shell` (M3, M4). See docs/m3-design.md, docs/m4-design.md.

use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use rfsd::{blobs::Blobs, fs, import, index::Index, shell};

const USAGE: &str = "usage:
  rfsd import --top <repo client> --manifest <resolved manifest.xml> --index <file> --store <dir> [-j N] [--no-cache]
  rfsd mount  --index <file> --store <dir> --upper <dir> --mnt <dir> [--state <dir>]
              [--uid N --gid N] [--strict-ro] [--no-passthrough] [--threads N]
              [--out-store <dir>]   (M4: store whose CAS holds lazy outputs' blobs)
              [--log-out]           (also log changes under out/ to changes.jsonl)
              [--no-file-attr-cache] (upper file attrs with TTL 0, as M3)
              [--backing-cache N] (passthrough backings kept open, default 4096)
  rfsd shell  --mnt <dir> [--out <dir>] [--src /rfs/src] [--cwd rel] -- cmd args...";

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
            a.done()?;
            let s = import::import(&import::Options {
                top: &top,
                manifest: &manifest,
                index: &index,
                store: &store,
                jobs,
                cache,
            })?;
            println!(
                "rfsd import: {} projects ({} skipped, {} unchanged from the listing cache), {} entries ({} converted by .gitattributes), {:.1} s -> {}",
                s.projects,
                s.skipped,
                s.cached,
                s.entries,
                s.converted,
                s.secs,
                index.display()
            );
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
            std::fs::create_dir_all(&state)?;
            std::fs::create_dir_all(&mnt)?;
            let idx = Index::open(&index)?;
            let gitdirs = (0..idx.n_projects())
                .map(|p| idx.project(p).unwrap().to_owned())
                .collect();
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
            let o = shell::Options {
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
