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
//!
//! `--rootfs <dir>` (M6, decision D18): run inside a fixed root filesystem
//! image instead of the host's userspace, so a host package update (the
//! 2026-11-09 zlib upgrade) no longer changes the inputs of every action.
//! The image is bound read-only at `/`; `/proc`, `/dev` and `/sys` come from
//! the host; `/tmp` and `/run` are fresh tmpfs; `/rfs` is a tmpfs holding the
//! checkout (`/rfs/src`), an empty `$HOME` (`/rfs/home`, owned by the build
//! user; `LANG=C.UTF-8`, `LC_ALL` unset), `out/` and every `--bind host:inside` (inside must
//! be under `/rfs`, `/run` or `/tmp`, so binds never add entries to the
//! image's own directories). The old root is detached after `pivot_root`, so
//! the eBPF tracer's walk to the namespace root yields image paths, the same
//! on every host. Replay-divergence risk: what still comes from the host
//! (kernel, `/proc`, `/sys`, `/dev`, bound dirs) is read through the tracer
//! like before; the image itself is fixed by its digest (docs/m6-design.md).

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
    /// Fixed root filesystem image (D18); `None` = the host's own root.
    pub rootfs: Option<PathBuf>,
    /// Extra `host:inside` binds, only with `rootfs`.
    pub binds: Vec<(PathBuf, PathBuf)>,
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

fn mount_fs(fstype: &str, to: &Path, flags: libc::c_ulong, data: &str) -> Result<()> {
    let (t, ty, d) = (c(to)?, CString::new(fstype)?, CString::new(data)?);
    check(
        unsafe {
            libc::mount(
                ty.as_ptr(),
                t.as_ptr(),
                ty.as_ptr(),
                flags,
                d.as_ptr() as *const libc::c_void,
            )
        },
        &format!("mount {fstype} on {}", to.display()),
    )
}

/// `inside` (absolute, inside the image) under `root`.
fn under(root: &Path, inside: &Path) -> Result<PathBuf> {
    let rel = inside
        .strip_prefix("/")
        .with_context(|| format!("{} is not absolute", inside.display()))?;
    if rel.components().any(|c| !matches!(c, std::path::Component::Normal(_))) {
        bail!("{}: only plain components allowed", inside.display());
    }
    Ok(root.join(rel))
}

/// Builds the image's mount tree under `r` and pivots into it. Mount
/// targets are created only inside tmpfs (`/rfs`, `/run`, `/tmp`), never
/// in the image itself.
fn enter_rootfs(o: &Options, r: &Path) -> Result<()> {
    let r = std::fs::canonicalize(r).with_context(|| r.display().to_string())?;
    for d in ["proc", "dev", "sys", "tmp", "run", "rfs"] {
        if !r.join(d).is_dir() {
            bail!(
                "rootfs {} has no /{d} (build it with tests/m6/rootfs/build-rootfs.sh)",
                r.display()
            );
        }
    }
    if !o.src.starts_with("/rfs/") {
        bail!("with --rootfs, --src must be under /rfs/ (got {})", o.src.display());
    }
    bind(&r, &r)?;
    let rc = c(&r)?;
    check(
        unsafe {
            libc::mount(
                std::ptr::null(),
                rc.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                std::ptr::null(),
            )
        },
        "remount rootfs read-only",
    )?;
    bind(Path::new("/proc"), &r.join("proc"))?;
    bind(Path::new("/dev"), &r.join("dev"))?;
    bind(Path::new("/sys"), &r.join("sys"))?;
    mount_fs("tmpfs", &r.join("tmp"), libc::MS_NOSUID | libc::MS_NODEV, "mode=1777")?;
    mount_fs("tmpfs", &r.join("run"), libc::MS_NOSUID | libc::MS_NODEV, "mode=755")?;
    mount_fs("tmpfs", &r.join("rfs"), libc::MS_NOSUID | libc::MS_NODEV, "mode=755")?;
    // A fresh, empty $HOME the build user owns: actions probe dotfiles
    // there (~/.rustfmt.toml, ...), so it must not be the host's home.
    let home = r.join("rfs/home");
    std::fs::create_dir_all(&home)?;
    std::os::unix::fs::chown(&home, Some(o.uid), Some(o.gid))?;
    let src = under(&r, &o.src)?;
    std::fs::create_dir_all(&src)?;
    bind(&o.mnt, &src)?;
    if let Some(out) = &o.out {
        let out_mp = src.join("out");
        if !out_mp.is_dir() {
            bail!(
                "{} is not a directory in the checkout (index has no out/)",
                out_mp.display()
            );
        }
        bind(out, &out_mp)?;
    }
    for (host, inside) in &o.binds {
        if !["/rfs/", "/run/", "/tmp/"].iter().any(|p| inside.starts_with(p)) {
            bail!("--bind target {} must be under /rfs, /run or /tmp", inside.display());
        }
        if inside.starts_with(&o.src) {
            bail!("--bind target {} is inside the checkout", inside.display());
        }
        let t = under(&r, inside)?;
        if host.is_dir() {
            std::fs::create_dir_all(&t)?;
        } else {
            std::fs::create_dir_all(t.parent().unwrap())?;
            std::fs::write(&t, b"")?;
        }
        bind(host, &t)?;
    }
    let old = r.join("rfs/.oldroot");
    std::fs::create_dir_all(&old)?;
    let (nr, po) = (c(&r)?, c(&old)?);
    check(
        unsafe { libc::syscall(libc::SYS_pivot_root, nr.as_ptr(), po.as_ptr()) as libc::c_int },
        "pivot_root",
    )?;
    std::env::set_current_dir("/")?;
    let po = c(Path::new("/rfs/.oldroot"))?;
    check(
        unsafe { libc::umount2(po.as_ptr(), libc::MNT_DETACH) },
        "detach old root",
    )?;
    std::fs::remove_dir("/rfs/.oldroot")?;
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
    if o.rootfs.is_none() {
        std::fs::create_dir_all(&o.src).with_context(|| o.src.display().to_string())?;
    }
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
    if let Some(r) = &o.rootfs {
        enter_rootfs(o, r)?;
    } else {
        if !o.binds.is_empty() {
            bail!("--bind needs --rootfs");
        }
        bind_checkout(o)?;
    }
    exec(o)
}

fn bind_checkout(o: &Options) -> Result<()> {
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
    Ok(())
}

fn exec(o: &Options) -> Result<()> {
    let mut cmd = Command::new(&o.cmd[0]);
    cmd.args(&o.cmd[1..])
        .current_dir(o.src.join(&o.cwd))
        .env("PWD", o.src.join(&o.cwd));
    if o.rootfs.is_some() {
        // Host locale and home don't exist in the image.
        cmd.env("HOME", "/rfs/home").env("LANG", "C.UTF-8").env_remove("LC_ALL");
    }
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
