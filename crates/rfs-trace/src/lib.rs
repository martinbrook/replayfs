//! Reference tracer for replayfs (milestone M0): ptrace + seccomp.
//!
//! Runs one command and its whole process tree, and reports:
//!
//! * `reads`: every observation the action made of paths it had not itself
//!   written: content reads, stat/access results, negative lookups
//!   (ENOENT/ENOTDIR), readlink results and directory listings (getdents).
//! * `written`: every path the action created, modified, renamed or deleted.
//! * `taints`: things that make replay unsound or need a note (network,
//!   io_uring, namespaces, foreign syscall ABI, ...).
//!
//! Observations are taken at the moment the syscall returns, while the tracee
//! is stopped, using `rfs_store::observe`, the same code `rfs-exec` uses to
//! re-check them at lookup time.
//!
//! x86_64 only. The production tracer is eBPF (M2); this one is the oracle it
//! gets cross-checked against.

#[cfg(not(target_arch = "x86_64"))]
compile_error!("rfs-trace (M0) only supports x86_64");

mod exec;
mod mem;
mod seccomp;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::{CString, OsString};
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use nix::sys::ptrace::{self, Event, Options};
use nix::sys::signal::Signal;
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{fork, ForkResult, Pid};
use rfs_store::hashcache::HashCache;
use rfs_store::observe::{self, listing_digest};
use rfs_store::{FileKind, Observation, Read};
use serde::Serialize;

use mem::{read_cstr, resolve};

pub struct Command {
    /// argv[0] must be a path (absolute or relative to `cwd`); no PATH search.
    pub argv: Vec<OsString>,
    pub env: Vec<(OsString, OsString)>,
    pub cwd: PathBuf,
    /// Descriptors to dup2 onto the child's 1 and 2 (None: inherit).
    pub stdout: Option<RawFd>,
    pub stderr: Option<RawFd>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Exit {
    Code(i32),
    Signal(i32),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaintKind {
    /// Network use: an AF_NETLINK/AF_PACKET socket, an IP connect, bind,
    /// listen or addressed send, or a socket ioctl (SIOC*). Creating an IP
    /// socket alone is not network use (the JVM probes IPv6 support at start).
    Network,
    /// Successful connect() on an AF_UNIX socket.
    UnixConnect,
    /// getrandom(). Recorded, not necessarily disqualifying.
    Randomness,
    /// io_uring can do file I/O without syscalls we see.
    IoUring,
    /// mount/unshare/chroot/...: our path resolution no longer applies.
    Namespace,
    /// i386 or x32 syscall ABI: not decoded.
    ForeignAbi,
    /// An input directory was renamed or modified as a whole.
    InputDirMoved,
    /// A path could not be observed (permission error, ...).
    Unobservable,
    /// open_by_handle_at and friends.
    FileHandle,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct Taint {
    pub kind: TaintKind,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct Trace {
    pub exit: Exit,
    pub reads: Vec<Read>,
    /// Paths written (created, modified, renamed, deleted), in first-write
    /// order. Their final state is captured by the caller after exit.
    pub written: Vec<PathBuf>,
    pub taints: Vec<Taint>,
    /// Rename destinations. If one is a directory, its whole subtree is
    /// output even though its entries were never opened by path.
    pub renamed_to: Vec<PathBuf>,
    /// Every pid/tid that was part of the action (for /proc/<pid> policy).
    pub pids: BTreeSet<i32>,
}

const PTRACE_GET_SYSCALL_INFO: libc::c_uint = 0x420e;
const OP_EXIT: u8 = 2;
const OP_SECCOMP: u8 = 3;

/// `struct ptrace_syscall_info` (linux/ptrace.h). The union is read as raw
/// u64 words: seccomp = {nr, args[6], ret_data}, exit = {rval, is_error}.
#[repr(C)]
#[derive(Default)]
struct SyscallInfo {
    op: u8,
    _pad: [u8; 3],
    arch: u32,
    _ip: u64,
    _sp: u64,
    data: [u64; 8],
}

/// `None`: the tracee is no longer in a ptrace stop (a sibling thread's
/// exit_group killed it); its exit is reported by a later waitpid.
fn syscall_info(pid: Pid) -> Result<Option<SyscallInfo>> {
    let mut info = SyscallInfo::default();
    let r = unsafe {
        libc::ptrace(
            PTRACE_GET_SYSCALL_INFO,
            pid.as_raw(),
            std::mem::size_of::<SyscallInfo>(),
            &mut info as *mut SyscallInfo,
        )
    };
    if r < 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ESRCH) {
            return Ok(None);
        }
        bail!("PTRACE_GET_SYSCALL_INFO({pid}): {e}");
    }
    Ok(Some(info))
}

/// Decoded syscall, with paths resolved at entry (before the syscall can
/// change cwd or fds).
#[derive(Debug)]
enum Op {
    Open {
        path: PathBuf,
        flags: u64,
    },
    Stat {
        path: PathBuf,
        follow: bool,
    },
    Readlink {
        path: PathBuf,
    },
    Chdir {
        path: PathBuf,
    },
    Getdents {
        fd: i32,
        dir: PathBuf,
        buf: u64,
        legacy: bool,
    },
    /// mkdir, mknod, symlink target path: a new name.
    Create {
        path: PathBuf,
    },
    /// unlink/rmdir.
    Remove {
        path: PathBuf,
    },
    Rename {
        from: PathBuf,
        to: PathBuf,
        exchange: bool,
    },
    /// chmod/chown/utimes/truncate/xattr by path: in-place modification.
    Modify {
        path: PathBuf,
        follow: bool,
    },
    Connect {
        family: u16,
    },
    /// Fully handled at entry.
    Done,
}

#[derive(Default)]
struct Proc {
    pending: Option<Op>,
    /// Registered from a fork event; its initial SIGSTOP is still due.
    fresh: bool,
}

struct Tracer<'a> {
    hc: &'a HashCache,
    reads: Vec<Read>,
    read_set: HashSet<Read>,
    written: Vec<PathBuf>,
    written_set: HashSet<PathBuf>,
    /// The same paths with the parent directory resolved (symlinks and `..`),
    /// so a read spelled differently still matches (sbox runs copied tools
    /// that load `bin/../lib64/libc++.so`).
    written_real: HashSet<PathBuf>,
    /// For reads spelled with `..`: the path the kernel resolved, taken while
    /// it existed (scratch dirs are often gone by the time the action exits).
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
    /// getdents in progress: (tid, fd) -> (dir, names seen so far).
    listings: HashMap<(Pid, i32), (PathBuf, Vec<OsString>)>,
    /// Directories whose listing the action read to the end.
    listed: Vec<(PathBuf, BTreeSet<OsString>)>,
    procs: HashMap<Pid, Proc>,
    pids: BTreeSet<i32>,
    renamed_to: Vec<PathBuf>,
}

fn errno_of(rval: i64) -> Option<i32> {
    (-4095..0).contains(&rval).then_some((-rval) as i32)
}

impl<'a> Tracer<'a> {
    fn taint(&mut self, kind: TaintKind, detail: impl Into<String>) {
        let t = Taint {
            kind,
            detail: detail.into(),
        };
        if self.taint_set.insert(t.clone()) {
            self.taints.push(t);
        }
    }

    fn was_written(&self, p: &Path) -> bool {
        self.written_set.contains(p)
            || (has_dotdot(p) && real_parent(p).is_some_and(|r| self.written_real.contains(&r)))
            // Below a directory the action renamed into place (genrules'
            // `mv temp/absl my_include_dir/`): the entries came with it. A
            // renamed *input* directory already taints the action.
            || p.ancestors().skip(1).any(|a| self.renamed_dirs.contains(a))
    }

    /// Call before `write` for a whole replacement of `p`.
    fn replace(&mut self, p: &Path) {
        if !self.written_set.contains(p) {
            self.replaced.insert(p.to_path_buf());
        }
    }

    fn write(&mut self, p: PathBuf) {
        if self.written_set.insert(p.clone()) {
            if let Some(r) = real_parent(&p) {
                self.written_real.insert(r);
            }
            self.written.push(p);
        }
    }

    /// Record an observation, unless the action already wrote the path
    /// (then it is reading its own output, which is not an input).
    fn observe(&mut self, path: &Path, follow: bool, r: std::io::Result<Observation>) {
        if self.was_written(path) {
            return;
        }
        // `d/..` names a directory, not an entry of its parent: resolve it
        // whole (proto0.tmp/com/google/.. after mkdir -p of the scratch tree).
        let real = has_dotdot(path).then(|| std::fs::canonicalize(path).ok()).flatten();
        if real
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
                    if let Some(r) = real {
                        self.read_real.insert(self.reads.len(), r);
                    }
                    self.reads.push(rd);
                }
            }
            Err(e) => self.taint(TaintKind::Unobservable, format!("{}: {e}", path.display())),
        }
    }

    fn observe_file(&mut self, path: &Path, follow: bool) {
        let r = observe::observe_file(path, follow, self.hc);
        self.observe(path, follow, r);
    }

    fn observe_kind(&mut self, path: &Path, follow: bool) {
        let r = observe::observe_kind(path, follow);
        self.observe(path, follow, r);
    }

    fn observe_stat(&mut self, path: &Path, follow: bool) {
        let r = observe::observe_stat(path, follow);
        self.observe(path, follow, r);
    }

    fn on_exec(&mut self, path: PathBuf) {
        // The binary, plus what the kernel loads for it without a syscall we
        // see (#! interpreter, then that interpreter's ELF loader).
        self.observe_file(&path, true);
        let mut cur = path;
        for _ in 0..2 {
            match exec::implicit_dep(&cur) {
                Some(dep) => {
                    self.observe_file(&dep, true);
                    cur = dep;
                }
                None => break,
            }
        }
    }

    /// Decode a syscall at its seccomp stop and do entry-time work.
    #[allow(non_upper_case_globals)]
    fn on_entry(&mut self, tid: Pid, info: &SyscallInfo) -> Op {
        if info.arch != seccomp::AUDIT_ARCH_X86_64 || info.data[0] & 0x4000_0000 != 0 {
            self.taint(
                TaintKind::ForeignAbi,
                format!("arch {:#x} nr {}", info.arch, info.data[0]),
            );
            return Op::Done;
        }
        let nr = info.data[0] as libc::c_long;
        let a: [u64; 6] = info.data[1..7].try_into().unwrap();
        let s = |addr: u64| read_cstr(tid, addr);
        let at = |dirfd: u64, addr: u64| s(addr).and_then(|p| resolve(tid, dirfd as i32, &p));
        let cwd = |addr: u64| at(AT_FDCWD as u64, addr);
        const NOFOLLOW: u64 = libc::AT_SYMLINK_NOFOLLOW as u64;

        use libc::*;
        let op = match nr {
            SYS_open => cwd(a[0]).map(|path| Op::Open { path, flags: a[1] }),
            SYS_creat => cwd(a[0]).map(|path| Op::Open {
                path,
                flags: (O_CREAT | O_WRONLY | O_TRUNC) as u64,
            }),
            SYS_openat => at(a[0], a[1]).map(|path| Op::Open { path, flags: a[2] }),
            SYS_openat2 => at(a[0], a[1]).map(|path| Op::Open {
                path,
                flags: mem::read_u64(tid, a[2]).unwrap_or(0),
            }),
            SYS_stat => cwd(a[0]).map(|path| Op::Stat { path, follow: true }),
            SYS_lstat => cwd(a[0]).map(|path| Op::Stat { path, follow: false }),
            SYS_newfstatat => at(a[0], a[1]).map(|path| Op::Stat {
                path,
                follow: a[3] & NOFOLLOW == 0,
            }),
            SYS_statx => at(a[0], a[1]).map(|path| Op::Stat {
                path,
                follow: a[2] & NOFOLLOW == 0,
            }),
            SYS_access => cwd(a[0]).map(|path| Op::Stat { path, follow: true }),
            SYS_faccessat => at(a[0], a[1]).map(|path| Op::Stat { path, follow: true }),
            SYS_faccessat2 => at(a[0], a[1]).map(|path| Op::Stat {
                path,
                follow: a[3] & NOFOLLOW == 0,
            }),
            SYS_readlink => cwd(a[0]).map(|path| Op::Readlink { path }),
            SYS_readlinkat => at(a[0], a[1]).map(|path| Op::Readlink { path }),
            SYS_chdir => cwd(a[0]).map(|path| Op::Chdir { path }),
            SYS_getdents | SYS_getdents64 => mem::fd_path(tid, a[0] as i32).map(|dir| Op::Getdents {
                fd: a[0] as i32,
                dir,
                buf: a[1],
                legacy: nr == SYS_getdents,
            }),
            SYS_execve => {
                if let Some(p) = cwd(a[0]) {
                    self.on_exec(p);
                }
                Some(Op::Done)
            }
            SYS_execveat => {
                let p = if a[4] & AT_EMPTY_PATH as u64 != 0 {
                    mem::fd_path(tid, a[0] as i32)
                } else {
                    at(a[0], a[1])
                };
                if let Some(p) = p {
                    self.on_exec(p);
                }
                Some(Op::Done)
            }
            SYS_mkdir => cwd(a[0]).map(|path| Op::Create { path }),
            SYS_mkdirat => at(a[0], a[1]).map(|path| Op::Create { path }),
            SYS_mknod => cwd(a[0]).map(|path| Op::Create { path }),
            SYS_mknodat => at(a[0], a[1]).map(|path| Op::Create { path }),
            SYS_symlink => cwd(a[1]).map(|path| Op::Create { path }),
            SYS_symlinkat => at(a[1], a[2]).map(|path| Op::Create { path }),
            SYS_rmdir | SYS_unlink => cwd(a[0]).map(|path| Op::Remove { path }),
            SYS_unlinkat => at(a[0], a[1]).map(|path| Op::Remove { path }),
            SYS_rename => cwd(a[0]).zip(cwd(a[1])).map(|(from, to)| Op::Rename {
                from,
                to,
                exchange: false,
            }),
            SYS_renameat => at(a[0], a[1]).zip(at(a[2], a[3])).map(|(from, to)| Op::Rename {
                from,
                to,
                exchange: false,
            }),
            SYS_renameat2 => at(a[0], a[1]).zip(at(a[2], a[3])).map(|(from, to)| {
                if a[4] & RENAME_NOREPLACE as u64 != 0 {
                    self.observe_kind(&to, false);
                }
                Op::Rename {
                    from,
                    to,
                    exchange: a[4] & RENAME_EXCHANGE as u64 != 0,
                }
            }),
            SYS_link => cwd(a[0]).zip(cwd(a[1])).map(|(from, to)| {
                self.observe_file(&from, false);
                Op::Create { path: to }
            }),
            SYS_linkat => at(a[0], a[1]).zip(at(a[2], a[3])).map(|(from, to)| {
                self.observe_file(&from, a[4] & AT_SYMLINK_FOLLOW as u64 != 0);
                Op::Create { path: to }
            }),
            SYS_chmod | SYS_chown | SYS_truncate | SYS_utime | SYS_utimes | SYS_setxattr | SYS_removexattr => {
                cwd(a[0]).map(|path| Op::Modify { path, follow: true })
            }
            SYS_lchown | SYS_lsetxattr | SYS_lremovexattr => cwd(a[0]).map(|path| Op::Modify { path, follow: false }),
            SYS_fchmodat | SYS_futimesat => at(a[0], a[1]).map(|path| Op::Modify { path, follow: true }),
            SYS_fchmodat2 => at(a[0], a[1]).map(|path| Op::Modify {
                path,
                follow: a[3] & NOFOLLOW == 0,
            }),
            SYS_fchownat => at(a[0], a[1]).map(|path| Op::Modify {
                path,
                follow: a[4] & NOFOLLOW == 0,
            }),
            // utimensat(fd, NULL, ...) is futimens(): fd-only, already a write.
            SYS_utimensat => at(a[0], a[1]).map(|path| Op::Modify {
                path,
                follow: a[3] & NOFOLLOW == 0,
            }),
            SYS_socket => {
                let dom = a[0] as i32;
                if [AF_NETLINK, AF_PACKET].contains(&dom) {
                    self.taint(TaintKind::Network, format!("socket domain {dom}"));
                }
                Some(Op::Done)
            }
            SYS_connect => {
                let family = mem::read_u16(tid, a[1]).unwrap_or(0);
                // Tainted at entry: a refused connection is information too.
                if is_ip(family) {
                    self.taint(TaintKind::Network, format!("connect family {family}"));
                }
                Some(Op::Connect { family })
            }
            SYS_bind => {
                let family = mem::read_u16(tid, a[1]).unwrap_or(0);
                if is_ip(family) {
                    self.taint(TaintKind::Network, format!("bind family {family}"));
                }
                Some(Op::Done)
            }
            // listen() on an unbound IP socket binds it implicitly. We don't
            // track socket families per fd, so any listen() counts.
            SYS_listen => {
                self.taint(TaintKind::Network, "listen");
                Some(Op::Done)
            }
            SYS_sendto => {
                let family = if a[4] != 0 {
                    mem::read_u16(tid, a[4]).unwrap_or(0)
                } else {
                    0
                };
                if is_ip(family) {
                    self.taint(TaintKind::Network, format!("sendto family {family}"));
                }
                Some(Op::Done)
            }
            SYS_sendmsg | SYS_sendmmsg => {
                // msghdr.msg_name is the first field; mmsghdr is 64 bytes.
                let n = if nr == SYS_sendmsg {
                    1
                } else {
                    (a[2] as usize).min(1024)
                };
                let addressed_ip = (0..n).any(|i| {
                    mem::read_u64(tid, a[1] + 64 * i as u64)
                        .filter(|&name| name != 0)
                        .and_then(|name| mem::read_u16(tid, name))
                        .is_some_and(is_ip)
                });
                if addressed_ip {
                    self.taint(TaintKind::Network, format!("syscall {nr} to an IP address"));
                }
                Some(Op::Done)
            }
            // SIOCGIFCONF and friends reveal host interfaces without connecting.
            SYS_ioctl => {
                if (0x8900..=0x89ff).contains(&a[1]) {
                    self.taint(TaintKind::Network, format!("socket ioctl {:#x}", a[1]));
                }
                Some(Op::Done)
            }
            SYS_getrandom => {
                self.taint(TaintKind::Randomness, "getrandom");
                Some(Op::Done)
            }
            SYS_io_uring_setup => {
                self.taint(TaintKind::IoUring, "io_uring_setup");
                Some(Op::Done)
            }
            SYS_unshare | SYS_setns | SYS_mount | SYS_umount2 | SYS_chroot | SYS_pivot_root | SYS_open_tree
            | SYS_move_mount | SYS_fsopen | SYS_fsmount => {
                self.taint(TaintKind::Namespace, format!("syscall {nr}"));
                Some(Op::Done)
            }
            SYS_name_to_handle_at | SYS_open_by_handle_at => {
                self.taint(TaintKind::FileHandle, format!("syscall {nr}"));
                Some(Op::Done)
            }
            _ => Some(Op::Done),
        };
        let Some(op) = op else {
            // Empty path (fd-only op) or unreadable argument.
            return Op::Done;
        };

        // Entry-time pre-state observations: things the syscall is about to
        // destroy, when the action hasn't written them itself.
        match &op {
            Op::Open { path, flags } => {
                let acc = (*flags as i32) & O_ACCMODE;
                let trunc = (*flags as i32) & O_TRUNC != 0;
                if acc != O_RDONLY && !trunc {
                    // Writing into an existing file keeps (part of) its content.
                    self.observe_file(path, (*flags as i32) & O_NOFOLLOW == 0);
                }
            }
            Op::Remove { path } => self.observe_kind(path, false),
            Op::Modify { path, follow } => self.observe_file(path, *follow),
            Op::Rename { from, to, exchange } => {
                self.observe_file(from, false);
                if *exchange {
                    self.observe_file(to, false);
                }
                if !self.was_written(from) && std::fs::symlink_metadata(from).is_ok_and(|m| m.is_dir()) {
                    self.taint(TaintKind::InputDirMoved, from.display().to_string());
                }
            }
            _ => {}
        }
        op
    }

    #[allow(non_upper_case_globals)]
    fn on_exit(&mut self, tid: Pid, op: Op, rval: i64) {
        let err = errno_of(rval);
        let ok = err.is_none();
        use libc::*;
        match op {
            Op::Open { path, flags } => {
                let f = flags as i32;
                let follow = f & O_NOFOLLOW == 0;
                let writes = f & O_ACCMODE != O_RDONLY || f & (O_CREAT | O_TRUNC) != 0;
                if ok {
                    self.listings.remove(&(tid, rval as i32));
                    if writes {
                        if f & (O_TRUNC | O_EXCL) != 0 {
                            self.replace(&path);
                        }
                        self.write(path);
                    } else if f & (O_DIRECTORY | O_PATH) != 0 {
                        self.observe_kind(&path, follow);
                    } else {
                        self.observe_file(&path, follow);
                    }
                } else if matches!(err, Some(ENOENT) | Some(ENOTDIR)) {
                    self.observe(&path, follow, Ok(Observation::Absent));
                } else {
                    // EEXIST (O_EXCL), EACCES, ELOOP, EISDIR...: capture state.
                    self.observe_stat(&path, follow);
                }
            }
            Op::Stat { path, follow } => {
                if matches!(err, Some(ENOENT) | Some(ENOTDIR)) {
                    self.observe(&path, follow, Ok(Observation::Absent));
                } else {
                    self.observe_stat(&path, follow);
                }
            }
            Op::Readlink { path } => {
                let r = observe::observe_link(&path);
                self.observe(&path, false, r);
            }
            Op::Chdir { path } => self.observe_kind(&path, true),
            Op::Getdents { fd, dir, buf, legacy } => {
                let key = (tid, fd);
                if rval > 0 {
                    let bytes = mem::read_bytes(tid, buf, rval as usize);
                    let names = mem::dirent_names(&bytes, legacy);
                    self.listings
                        .entry(key)
                        .or_insert_with(|| (dir, Vec::new()))
                        .1
                        .extend(names);
                } else if rval == 0 {
                    let (dir, names) = self.listings.remove(&key).unwrap_or((dir, Vec::new()));
                    if !self.was_written(&dir) {
                        self.listed.push((dir, names.into_iter().collect()));
                    }
                }
            }
            Op::Create { path } => {
                if ok {
                    if std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir()) {
                        self.made_dirs.insert(path.clone());
                    }
                    self.write(path);
                } else if err == Some(EEXIST) {
                    self.observe_kind(&path, false);
                } else if matches!(err, Some(ENOENT) | Some(ENOTDIR)) {
                    // Parent directory missing.
                    let parent = path.parent().unwrap_or(Path::new("/")).to_path_buf();
                    self.observe_kind(&parent, true);
                }
            }
            Op::Remove { path } => {
                if ok {
                    self.replace(&path);
                    self.write(path);
                }
            }
            Op::Rename { from, to, .. } => {
                if ok {
                    self.replace(&to);
                    self.write(from);
                    self.write(to.clone());
                    if std::fs::symlink_metadata(&to).is_ok_and(|m| m.is_dir()) {
                        if let Ok(r) = std::fs::canonicalize(&to) {
                            self.renamed_dirs.insert(r);
                        }
                        self.renamed_dirs.insert(to.clone());
                    }
                    self.renamed_to.push(to);
                }
            }
            Op::Modify { path, .. } => {
                if ok {
                    self.write(path);
                }
            }
            Op::Connect { family } => {
                if ok && family == AF_UNIX as u16 {
                    self.taint(TaintKind::UnixConnect, "connect(AF_UNIX)");
                }
            }
            Op::Done => {}
        }
    }

    fn finish(mut self, exit: Exit) -> Trace {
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
            self.observe(&dir, true, Ok(obs));
        }
        // Listings abandoned part-way: fall back to the full current listing,
        // which is at least as specific as what the action saw.
        let partial: Vec<PathBuf> = self.listings.drain().map(|(_, (d, _))| d).collect();
        for dir in partial {
            let written = self.written_set.clone();
            let r = observe::observe_dir(&dir, &|p| written.contains(p));
            self.observe(&dir, true, r);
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

fn has_dotdot(p: &Path) -> bool {
    p.components().any(|c| c == std::path::Component::ParentDir)
}

/// `p` with its parent directory resolved by the kernel (the last component
/// itself is kept, so a written symlink stays distinct from its target).
fn real_parent(p: &Path) -> Option<PathBuf> {
    let name = p.file_name()?;
    if name == ".." {
        return None;
    }
    Some(std::fs::canonicalize(p.parent()?).ok()?.join(name))
}

fn is_ip(family: u16) -> bool {
    family == libc::AF_INET as u16 || family == libc::AF_INET6 as u16
}

fn cstring(s: &std::ffi::OsStr) -> Result<CString> {
    CString::new(s.as_bytes()).context("NUL byte in argument")
}

/// Run `cmd` under the tracer until it and all its descendants exit.
pub fn trace(cmd: &Command, hc: &HashCache) -> Result<Trace> {
    // Everything the child needs is allocated before fork.
    let argv: Vec<CString> = cmd.argv.iter().map(|a| cstring(a)).collect::<Result<_>>()?;
    let envp: Vec<CString> = cmd
        .env
        .iter()
        .map(|(k, v)| {
            let mut kv = k.clone();
            kv.push("=");
            kv.push(v);
            cstring(&kv)
        })
        .collect::<Result<_>>()?;
    let mut argv_p: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
    argv_p.push(std::ptr::null());
    let mut envp_p: Vec<*const libc::c_char> = envp.iter().map(|c| c.as_ptr()).collect();
    envp_p.push(std::ptr::null());
    let cwd = cstring(cmd.cwd.as_os_str())?;
    let prog = seccomp::filter();
    if argv.is_empty() {
        bail!("empty argv");
    }

    let child = match unsafe { fork() }.context("fork")? {
        ForkResult::Child => unsafe {
            // Async-signal-safe only.
            if let Some(fd) = cmd.stdout {
                libc::dup2(fd, 1);
            }
            if let Some(fd) = cmd.stderr {
                libc::dup2(fd, 2);
            }
            if libc::chdir(cwd.as_ptr()) != 0
                || libc::ptrace(libc::PTRACE_TRACEME, 0, 0, 0) != 0
                || libc::raise(libc::SIGSTOP) != 0
                || !seccomp::install(&prog)
            {
                libc::_exit(126);
            }
            libc::execve(argv_p[0], argv_p.as_ptr(), envp_p.as_ptr());
            libc::_exit(127);
        },
        ForkResult::Parent { child } => child,
    };

    match waitpid(child, Some(WaitPidFlag::__WALL | WaitPidFlag::__WNOTHREAD)).context("waiting for child stop")? {
        WaitStatus::Stopped(_, Signal::SIGSTOP) => {}
        other => bail!("tracee did not stop: {other:?}"),
    }
    ptrace::setoptions(
        child,
        Options::PTRACE_O_TRACESECCOMP
            | Options::PTRACE_O_TRACESYSGOOD
            | Options::PTRACE_O_TRACEFORK
            | Options::PTRACE_O_TRACEVFORK
            | Options::PTRACE_O_TRACECLONE
            | Options::PTRACE_O_TRACEEXEC
            | Options::PTRACE_O_EXITKILL,
    )
    .context("PTRACE_SETOPTIONS")?;

    let mut t = Tracer {
        hc,
        reads: Vec::new(),
        read_set: HashSet::new(),
        written: Vec::new(),
        written_set: HashSet::new(),
        written_real: HashSet::new(),
        read_real: HashMap::new(),
        replaced: HashSet::new(),
        renamed_dirs: HashSet::new(),
        made_dirs: HashSet::new(),
        taints: Vec::new(),
        taint_set: HashSet::new(),
        listings: HashMap::new(),
        listed: Vec::new(),
        procs: HashMap::new(),
        pids: BTreeSet::new(),
        renamed_to: Vec::new(),
    };
    t.procs.insert(child, Proc::default());
    t.pids.insert(child.as_raw());
    ptrace::cont(child, None)?;

    // __WNOTHREAD: only our own tracees, so several tracers can run in one
    // process (e.g. parallel tests).
    let mut exit = None;
    // Resume a tracee: through to syscall exit if we're waiting for one.
    let resume = |t: &Tracer, pid: Pid, sig: Option<Signal>| {
        let pending = t.procs.get(&pid).is_some_and(|p| p.pending.is_some());
        // ESRCH: the tracee was killed meanwhile; its exit is reported later.
        let _ = if pending {
            ptrace::syscall(pid, sig)
        } else {
            ptrace::cont(pid, sig)
        };
    };

    let r = trace_loop(&mut t, child, &mut exit, resume);
    if let Err(e) = r {
        // Don't leave tracees stopped: nobody would reap them, and whoever
        // holds their pipes (rfs-exec's tee threads) would wait forever.
        for pid in t.procs.keys() {
            let _ = nix::sys::signal::kill(*pid, Signal::SIGKILL);
        }
        let _ = nix::sys::signal::kill(child, Signal::SIGKILL);
        while !matches!(
            waitpid(None, Some(WaitPidFlag::__WALL | WaitPidFlag::__WNOTHREAD)),
            Err(nix::errno::Errno::ECHILD)
        ) {}
        return Err(e);
    }
    let exit = exit.context("root process exit status never seen")?;
    Ok(t.finish(exit))
}

fn trace_loop(
    t: &mut Tracer,
    child: Pid,
    exit: &mut Option<Exit>,
    resume: impl Fn(&Tracer, Pid, Option<Signal>),
) -> Result<()> {
    loop {
        let status = match waitpid(None, Some(WaitPidFlag::__WALL | WaitPidFlag::__WNOTHREAD)) {
            Ok(s) => s,
            Err(nix::errno::Errno::ECHILD) => break,
            Err(nix::errno::Errno::EINTR) => continue,
            Err(e) => return Err(e).context("waitpid"),
        };
        match status {
            WaitStatus::PtraceEvent(pid, _, ev) if ev == Event::PTRACE_EVENT_SECCOMP as i32 => {
                let Some(info) = syscall_info(pid)? else { continue };
                if info.op != OP_SECCOMP {
                    // Not seen in practice; don't guess what it did.
                    t.taint(
                        TaintKind::Unobservable,
                        format!("seccomp stop of {pid} reported op {}", info.op),
                    );
                    resume(t, pid, None);
                    continue;
                }
                let op = t.on_entry(pid, &info);
                if !matches!(op, Op::Done) {
                    t.procs.entry(pid).or_default().pending = Some(op);
                }
                resume(t, pid, None);
            }
            WaitStatus::PtraceSyscall(pid) => {
                let Some(info) = syscall_info(pid)? else { continue };
                let op = t.procs.get_mut(&pid).and_then(|p| p.pending.take());
                if let (OP_EXIT, Some(op)) = (info.op, op) {
                    t.on_exit(pid, op, info.data[0] as i64);
                }
                resume(t, pid, None);
            }
            WaitStatus::PtraceEvent(pid, _, ev)
                if ev == Event::PTRACE_EVENT_FORK as i32
                    || ev == Event::PTRACE_EVENT_VFORK as i32
                    || ev == Event::PTRACE_EVENT_CLONE as i32 =>
            {
                // ESRCH: killed in the stop; the new child is reported on its own.
                let Ok(new) = ptrace::getevent(pid) else { continue };
                let new = Pid::from_raw(new as i32);
                t.pids.insert(new.as_raw());
                t.procs.entry(new).or_insert(Proc {
                    pending: None,
                    fresh: true,
                });
                resume(t, pid, None);
            }
            WaitStatus::PtraceEvent(pid, _, ev) if ev == Event::PTRACE_EVENT_EXEC as i32 => {
                // A non-leader thread that execs takes over the leader's pid.
                let Ok(former) = ptrace::getevent(pid) else { continue };
                let former = Pid::from_raw(former as i32);
                if former != pid {
                    if let Some(p) = t.procs.remove(&former) {
                        t.procs.insert(pid, p);
                    }
                }
                resume(t, pid, None);
            }
            WaitStatus::PtraceEvent(pid, _, _) => resume(t, pid, None),
            WaitStatus::Stopped(pid, sig) => {
                let known = t.procs.get(&pid).map(|p| p.fresh);
                match (known, sig) {
                    // Initial stop of an auto-attached child, before or after
                    // the parent's fork event.
                    (None, Signal::SIGSTOP) => {
                        t.pids.insert(pid.as_raw());
                        t.procs.insert(pid, Proc::default());
                        resume(t, pid, None);
                    }
                    (Some(true), Signal::SIGSTOP) => {
                        t.procs.get_mut(&pid).unwrap().fresh = false;
                        resume(t, pid, None);
                    }
                    _ => resume(t, pid, Some(sig)),
                }
            }
            WaitStatus::Exited(pid, code) => {
                t.procs.remove(&pid);
                if pid == child {
                    *exit = Some(Exit::Code(code));
                }
            }
            WaitStatus::Signaled(pid, sig, _) => {
                t.procs.remove(&pid);
                if pid == child {
                    *exit = Some(Exit::Signal(sig as i32));
                }
            }
            _ => {}
        }
    }
    Ok(())
}
