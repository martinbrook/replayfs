//! `rfsd shell` (M3, decision D6): run a command with the checkout at the
//! fixed path.
//!
//! Run as root (sudo). In a new mount namespace it bind-mounts the rfsd
//! mount at `src` (default `/rfs/src`) and, with `--out`, a real output
//! directory at `<src>/out` (M3 design C1); without it `out/` is rfsd's own
//! (M4 lazy outputs). Then it
//! drops to the invoking user (`SUDO_UID`/`SUDO_GID`, or `--uid/--gid`) and
//! execs the command in `<src>/<cwd>`. Every record made inside then names
//! `/rfs/src/...` paths only, whichever checkout is mounted.
//!
//! Replay-divergence risk (design E6): the namespace has two more mounts
//! than the host, visible in /proc/self/mountinfo and /etc/mtab; actions that
//! read those already record the read.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

pub struct Options {
    pub mnt: PathBuf,
    /// Real directory bound at `<src>/out`; `None` (M4): `out/` lives in
    /// rfsd's upper layer, where replayed outputs can be lazy.
    pub out: Option<PathBuf>,
    pub src: PathBuf,
    pub cwd: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub user: Option<String>,
    pub cmd: Vec<String>,
}

fn c(p: &Path) -> Result<CString> {
    Ok(CString::new(p.as_os_str().as_bytes())?)
}

fn check(r: libc::c_int, what: &str) -> Result<()> {
    if r != 0 {
        bail!("{what}: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

fn bind(from: &Path, to: &Path) -> Result<()> {
    let (f, t) = (c(from)?, c(to)?);
    check(
        unsafe {
            libc::mount(
                f.as_ptr(),
                t.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REC,
                std::ptr::null(),
            )
        },
        &format!("bind {} -> {}", from.display(), to.display()),
    )
}

pub fn run(o: &Options) -> Result<()> {
    if o.cmd.is_empty() {
        bail!("no command");
    }
    if unsafe { libc::geteuid() } != 0 {
        bail!("rfsd shell must run as root (sudo); it drops to the calling user");
    }
    std::fs::create_dir_all(&o.src).with_context(|| o.src.display().to_string())?;
    if let Some(out) = &o.out {
        std::fs::create_dir_all(out).with_context(|| out.display().to_string())?;
    }
    check(unsafe { libc::unshare(libc::CLONE_NEWNS) }, "unshare(CLONE_NEWNS)")?;
    let root = c(Path::new("/"))?;
    check(
        unsafe {
            libc::mount(
                std::ptr::null(),
                root.as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            )
        },
        "make / private",
    )?;
    bind(&o.mnt, &o.src)?;
    let out_mp = o.src.join("out");
    if !out_mp.is_dir() {
        bail!(
            "{} is not a directory in the checkout (index has no out/)",
            out_mp.display()
        );
    }
    if let Some(out) = &o.out {
        bind(out, &out_mp)?;
    }
    let mut cmd = Command::new(&o.cmd[0]);
    cmd.args(&o.cmd[1..])
        .current_dir(o.src.join(&o.cwd))
        .env("PWD", o.src.join(&o.cwd));
    let (uid, gid, user) = (o.uid, o.gid, o.user.clone());
    unsafe {
        cmd.pre_exec(move || {
            if uid == 0 {
                return Ok(());
            }
            let r = match &user {
                Some(u) => {
                    let cu = CString::new(u.as_str()).unwrap();
                    libc::initgroups(cu.as_ptr(), gid)
                }
                None => libc::setgroups(0, std::ptr::null()),
            };
            if r != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Err(cmd.exec()).context("exec")
}
