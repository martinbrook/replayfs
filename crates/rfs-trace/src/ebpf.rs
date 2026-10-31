//! eBPF backend (M2): reads from the kernel event stream (`rfs-ebpf`), writes
//! through seccomp user notification (docs/decisions.md D4).
//!
//! Both feed the same [`Tracer`] as the ptrace backend:
//!
//! * A write-type syscall stops in seccomp. The supervisor first takes every
//!   event committed so far ([`Session::sync`]), so the reads that came before
//!   it are observed before it can change anything, then runs the ptrace
//!   backend's `on_entry` (path decoding and pre-state observations, while the
//!   task is blocked) and lets the syscall continue. The return value comes
//!   back as an exit event and goes to `on_exit`.
//! * A read-type syscall is decoded from its enter/exit events. Results the
//!   kernel captured (errno, stat buffer, readlink target, directory entries,
//!   inode of an opened file) are used as they are. File content is hashed
//!   when the event is processed, and checked against the inode's size and
//!   timestamps as the kernel saw them at open; a difference makes the action
//!   uncacheable.
//!
//! Where the kernel side couldn't capture a result (a failed lookup with an
//! errno other than ENOENT/ENOTDIR, access() without the fexit hook), the
//! path is observed when the event is processed, like ptrace does at syscall
//! exit, only later. `docs/m2-design.md` lists what that can change.

use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsString};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use nix::sys::signal::Signal;
use nix::sys::wait::{waitpid, WaitPidFlag, WaitStatus};
use nix::unistd::{fork, ForkResult, Pid};
use rfs_ebpf::{classes, Collector, Event, Events, Facts};
use rfs_store::hashcache::HashCache;
use rfs_store::observe;
use rfs_store::{FileKind, Observation};

use crate::mem::{clean, dirent_names};
use crate::state::{has_dotdot, Real, State};
use crate::{cstring, is_ip, real_of, seccomp, Command, Exit, Op, SyscallInfo, TaintKind, Trace, Tracer, OP_SECCOMP};

/// The action's event stream: through `rfs-traced` if `RFS_TRACED` names
/// its socket, or if it is unset and the default socket exists; else (also
/// for an empty `RFS_TRACED`) a collector loaded in this process (needs
/// CAP_BPF + CAP_PERFMON).
pub fn events() -> Result<Box<dyn Events>> {
    let socket = std::env::var_os("RFS_TRACED").map(PathBuf::from);
    let default = Path::new(rfs_ebpf::remote::DEFAULT_SOCKET);
    match socket {
        Some(s) if !s.as_os_str().is_empty() => Ok(Box::new(rfs_ebpf::remote::Remote::connect(&s)?)),
        None if default.exists() => Ok(Box::new(rfs_ebpf::remote::Remote::connect(default)?)),
        _ => Ok(Box::new(Collector::global(&classes())?.local()?)),
    }
}

// struct seccomp_notif / seccomp_notif_resp (linux/seccomp.h).
#[repr(C)]
#[derive(Default)]
struct Notif {
    id: u64,
    pid: u32,
    flags: u32,
    nr: i32,
    arch: u32,
    ip: u64,
    args: [u64; 6],
}

#[repr(C)]
struct NotifResp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}

const NOTIF_RECV: libc::c_ulong = 0xc050_2100;
const NOTIF_SEND: libc::c_ulong = 0xc018_2101;
const NOTIF_ID_VALID: libc::c_ulong = 0x4008_2102;
const USER_NOTIF_FLAG_CONTINUE: u32 = 1;

/// A read-type syscall between its enter and exit events.
struct Pending {
    nr: i64,
    args: [u64; 6],
    tgid: i32,
    /// Path argument as given; `None` until the exit event if it faulted.
    raw: Option<OsString>,
    base: Option<rfs_ebpf::Walked>,
    /// getdents: the directory.
    dir: Option<PathBuf>,
    family: u16,
}

/// A JVM's `/tmp/hsperfdata_<user>/<pid>`: rewritten through mmap the whole
/// time the JVM runs, so it always changes between open and hashing. The
/// policy drops it from every record (rfs-exec `is_hsperfdata`).
fn jvm_perf_data(p: &Path) -> bool {
    p.strip_prefix("/tmp")
        .ok()
        .and_then(|r| r.components().next())
        .and_then(|c| c.as_os_str().to_str())
        .is_some_and(|n| n.starts_with("hsperfdata_"))
}

/// The path pointer of a `Class::Read` syscall (rfs.bpf.c `path_arg`).
#[allow(non_upper_case_globals)]
fn path_ptr(nr: i64, a: &[u64; 6]) -> Option<u64> {
    use libc::*;
    match nr {
        SYS_open | SYS_stat | SYS_lstat | SYS_access | SYS_readlink | SYS_chdir | SYS_execve => Some(a[0]),
        SYS_openat | SYS_newfstatat | SYS_statx | SYS_faccessat | SYS_faccessat2 | SYS_readlinkat | SYS_execveat => {
            Some(a[1])
        }
        _ => None,
    }
}

/// Whether a syscall whose path string was unreadable at entry and exit was
/// an fd-only call with an empty path (`statx(fd, "", AT_EMPTY_PATH)`, as
/// Rust's std does it, with the "" in a page of .rodata not yet faulted in).
/// The kernel short-circuits "" without a path walk (6.12 never even maps the
/// page), while any non-empty path that succeeded went through
/// filename_lookup, whose fexit hook records `lookup`. So: AT_EMPTY_PATH set,
/// success, the lookup hook attached, and no lookup seen. Anything else stays
/// unreadable.
#[allow(non_upper_case_globals)]
fn empty_path_fd_only(nr: i64, a: &[u64; 6], ret: i64, lookup: bool, lookup_facts: bool) -> bool {
    use libc::*;
    let flags = match nr {
        SYS_statx => a[2],
        SYS_newfstatat | SYS_faccessat2 => a[3],
        _ => return false,
    };
    flags & AT_EMPTY_PATH as u64 != 0 && ret == 0 && lookup_facts && !lookup
}

pub(crate) struct Backend<'a> {
    t: Tracer<'a>,
    session: Box<dyn Events>,
    /// Write-type syscalls decoded at their seccomp stop, waiting for the
    /// return value.
    writes: HashMap<i32, (i64, Op)>,
    reads: HashMap<i32, Pending>,
    live: HashSet<i32>,
    lookup_facts: bool,
}

/// Run `cmd` under the eBPF backend until it and all its descendants exit.
pub fn trace(cmd: &Command, hc: &HashCache) -> Result<Trace> {
    let mut session = events()?;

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
    if argv.is_empty() {
        bail!("empty argv");
    }
    let mut argv_p: Vec<*const libc::c_char> = argv.iter().map(|c| c.as_ptr()).collect();
    argv_p.push(std::ptr::null());
    let mut envp_p: Vec<*const libc::c_char> = envp.iter().map(|c| c.as_ptr()).collect();
    envp_p.push(std::ptr::null());
    let cwd = cstring(cmd.cwd.as_os_str())?;
    let prog = seccomp::notify_filter();
    let (sock_parent, sock_child) = socketpair()?;
    let (go_r, go_w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)?;
    let (sock_child_fd, go_r_fd) = (sock_child.as_raw_fd(), go_r.as_raw_fd());

    let child = match unsafe { fork() }.context("fork")? {
        ForkResult::Child => unsafe {
            // Async-signal-safe only.
            if let Some(fd) = cmd.stdout {
                libc::dup2(fd, 1);
            }
            if let Some(fd) = cmd.stderr {
                libc::dup2(fd, 2);
            }
            if libc::chdir(cwd.as_ptr()) != 0 {
                libc::_exit(126);
            }
            let listener = seccomp::install_notify(&prog);
            if listener < 0 || !send_fd(sock_child_fd, listener) {
                libc::_exit(126);
            }
            libc::close(listener);
            let mut b = 0u8;
            if libc::read(go_r_fd, &mut b as *mut u8 as *mut libc::c_void, 1) != 1 {
                libc::_exit(126);
            }
            libc::execve(argv_p[0], argv_p.as_ptr(), envp_p.as_ptr());
            libc::_exit(127);
        },
        ForkResult::Parent { child } => child,
    };
    drop(sock_child);
    drop(go_r);
    let kill_child = || {
        let _ = nix::sys::signal::kill(child, Signal::SIGKILL);
        let _ = waitpid(child, None);
    };
    let listener = match recv_fd(sock_parent.as_raw_fd()) {
        Ok(fd) => fd,
        Err(e) => {
            kill_child();
            return Err(e).context("receiving the seccomp listener");
        }
    };
    if let Err(e) = session.track(child.as_raw()) {
        kill_child();
        return Err(e);
    }
    nix::unistd::write(&go_w, b"x").context("starting the action")?;
    drop(go_w);

    let mut b = Backend::new(hc, session, child);
    let r = b.run(child, listener.as_raw_fd());
    let exit = match r {
        Ok(exit) => exit,
        Err(e) => {
            for pid in b.live.iter() {
                let _ = nix::sys::signal::kill(Pid::from_raw(*pid), Signal::SIGKILL);
            }
            kill_child();
            return Err(e);
        }
    };
    b.finish(exit)
}

impl<'a> Backend<'a> {
    /// `root` must already be tracked by `session`.
    pub(crate) fn new(hc: &'a HashCache, session: Box<dyn Events>, root: Pid) -> Backend<'a> {
        let mut st = State::default();
        st.pids.insert(root.as_raw());
        Backend {
            t: Tracer {
                hc,
                st,
                procs: HashMap::new(),
            },
            lookup_facts: session.lookup_facts(),
            session,
            writes: HashMap::new(),
            reads: HashMap::new(),
            live: HashSet::from([root.as_raw()]),
        }
    }

    /// Once every task of the action has exited.
    pub(crate) fn finish(mut self, exit: Exit) -> Result<Trace> {
        for ev in self.session.sync()? {
            self.event(ev);
        }
        let lost = self.session.lost();
        if lost > 0 {
            self.t
                .taint(TaintKind::Unobservable, format!("{lost} trace events lost"));
        }
        Ok(self.t.st.finish(exit))
    }

    /// Process whatever has arrived, without waiting.
    pub(crate) fn pump(&mut self) -> Result<()> {
        for ev in self.session.take()? {
            self.event(ev);
        }
        Ok(())
    }

    /// `tid` is blocked at the entry of a write-type syscall (a seccomp
    /// notification, or a ptrace stop in dual mode).
    pub(crate) fn stop(&mut self, tid: Pid, info: &SyscallInfo) -> Result<()> {
        // Everything the action did before this syscall, first.
        for ev in self.session.sync()? {
            self.event(ev);
        }
        let op = self.t.on_entry(tid, info);
        if !matches!(op, Op::Done) {
            self.writes.insert(tid.as_raw(), (info.data[0] as i64, op));
        }
        Ok(())
    }

    fn run(&mut self, child: Pid, listener: RawFd) -> Result<Exit> {
        let mut exit = None;
        loop {
            let mut fds = [
                libc::pollfd {
                    fd: listener,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.session.wake_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            unsafe { libc::poll(fds.as_mut_ptr(), 2, 20) };
            self.pump()?;
            if fds[0].revents & libc::POLLIN != 0 {
                self.notification(listener)?;
            }
            if exit.is_none() {
                match waitpid(child, Some(WaitPidFlag::WNOHANG)) {
                    Ok(WaitStatus::Exited(_, code)) => exit = Some(Exit::Code(code)),
                    Ok(WaitStatus::Signaled(_, sig, _)) => exit = Some(Exit::Signal(sig as i32)),
                    _ => {}
                }
            }
            if exit.is_some() {
                for ev in self.session.sync()? {
                    self.event(ev);
                }
                if self.live.is_empty() {
                    break;
                }
                // A lost exit record must not hang us (the loss itself
                // already taints the action).
                if self.session.lost() > 0 {
                    self.live.retain(|tid| Path::new(&format!("/proc/{tid}")).exists());
                }
            }
        }
        Ok(exit.unwrap())
    }

    fn notification(&mut self, listener: RawFd) -> Result<()> {
        let mut n = Notif::default();
        if unsafe { libc::ioctl(listener, NOTIF_RECV, &mut n as *mut Notif) } != 0 {
            // ENOENT: the task died before we read it.
            return Ok(());
        }
        let mut info = SyscallInfo {
            op: OP_SECCOMP,
            arch: n.arch,
            ..Default::default()
        };
        info.data[0] = n.nr as u32 as u64;
        info.data[1..7].copy_from_slice(&n.args);
        self.stop(Pid::from_raw(n.pid as i32), &info)?;
        let mut resp = NotifResp {
            id: n.id,
            val: 0,
            error: 0,
            flags: USER_NOTIF_FLAG_CONTINUE,
        };
        if unsafe { libc::ioctl(listener, NOTIF_ID_VALID, &n.id as *const u64) } == 0 {
            unsafe { libc::ioctl(listener, NOTIF_SEND, &mut resp as *mut NotifResp) };
        }
        Ok(())
    }

    fn event(&mut self, ev: Event) {
        match ev {
            Event::Fork { child_tid, .. } => {
                self.live.insert(child_tid);
                self.t.st.pids.insert(child_tid);
            }
            Event::TaskExit { tid } => {
                self.live.remove(&tid);
                self.reads.remove(&tid);
                self.writes.remove(&tid);
            }
            Event::ExecDone { tid, new, filename } => {
                // An execve whose path faulted at entry: the kernel's copy.
                if let Some(p) = self.reads.remove(&tid) {
                    if matches!(p.nr, libc::SYS_execve | libc::SYS_execveat) && p.raw.is_none() {
                        self.exec(tid, &p, Some(filename));
                    }
                }
                if tid != new {
                    self.live.remove(&tid);
                    self.live.insert(new);
                    self.t.st.pids.insert(new);
                }
            }
            Event::ExecOpen { .. } => {}
            Event::Enter {
                tid,
                tgid,
                nr,
                args,
                path,
                path_fault,
                base,
                family,
                family_truncated,
                compat,
            } => {
                let p = Pending {
                    nr,
                    args,
                    tgid,
                    raw: path,
                    base,
                    dir: None,
                    family,
                };
                self.enter(tid, p, path_fault, family_truncated, compat)
            }
            Event::Exit {
                tid,
                nr,
                ret,
                facts,
                lookup,
                real,
                data,
                data_truncated,
                path,
            } => {
                if let Some((wnr, op)) = self.writes.remove(&tid) {
                    if wnr == nr {
                        self.reads.remove(&tid);
                        self.t.on_exit(Pid::from_raw(tid), op, ret);
                        return;
                    }
                    // An earlier syscall's exit arriving after this thread
                    // stopped for a write: the sync missed a record, so the
                    // order of this action's reads and writes is unknown.
                    self.writes.insert(tid, (wnr, op));
                    self.t.taint(
                        TaintKind::Unobservable,
                        format!("syscall {nr} exit after the stop for syscall {wnr}"),
                    );
                }
                if let Some(mut p) = self.reads.remove(&tid) {
                    if p.nr == nr {
                        if p.raw.is_none() {
                            p.raw = path;
                        }
                        if p.raw.is_none() && empty_path_fd_only(nr, &p.args, ret, lookup.is_some(), self.lookup_facts)
                        {
                            // Names no file, like "" seen at entry.
                            return;
                        }
                        self.exit(tid, p, ret, facts, lookup, real, data, data_truncated);
                    }
                }
            }
        }
    }

    /// The path a syscall named, resolved like `mem::resolve` does it.
    fn resolve(&mut self, tgid: i32, tid: i32, path: &OsString, base: &Option<rfs_ebpf::Walked>) -> Option<PathBuf> {
        if path.is_empty() {
            return None;
        }
        let p = Path::new(path);
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            match base {
                Some(Some(b)) => b.join(p),
                _ => {
                    self.t.taint(
                        TaintKind::Unobservable,
                        format!("{}: base directory not resolved", p.display()),
                    );
                    return None;
                }
            }
        };
        let abs = clean(&abs);
        if let Ok(rest) = abs.strip_prefix("/proc/self") {
            return Some(Path::new("/proc").join(tgid.to_string()).join(rest));
        }
        if let Ok(rest) = abs.strip_prefix("/proc/thread-self") {
            return Some(Path::new(&format!("/proc/{tgid}/task/{tid}")).join(rest));
        }
        Some(abs)
    }

    /// The pending syscall's path, resolved; taints if it is unreadable.
    fn path_of(&mut self, tid: i32, p: &Pending) -> Option<PathBuf> {
        match &p.raw {
            Some(raw) => self.resolve(p.tgid, tid, raw, &p.base),
            None => {
                if std::env::var_os("RFS_EBPF_DEBUG").is_some() {
                    // Diagnosis only: what the string reads as now, from
                    // userspace (the task may have moved on).
                    let ptr = path_ptr(p.nr, &p.args).unwrap_or(0);
                    let now = crate::mem::read_cstr(Pid::from_raw(tid), ptr);
                    eprintln!(
                        "rfs-ebpf debug: tid {tid} tgid {} nr {} args {:x?} path unreadable at entry and exit; reads now as {now:?}",
                        p.tgid, p.nr, p.args
                    );
                }
                self.t.taint(
                    TaintKind::Unobservable,
                    format!("syscall {}: path argument unreadable", p.nr),
                );
                None
            }
        }
    }

    fn exec(&mut self, tid: i32, p: &Pending, kernel_copy: Option<OsString>) {
        let path = if p.nr == libc::SYS_execveat && p.args[4] & libc::AT_EMPTY_PATH as u64 != 0 {
            p.base.clone().flatten()
        } else {
            let raw = kernel_copy.or_else(|| p.raw.clone());
            match raw {
                Some(raw) => self.resolve(p.tgid, tid, &raw, &p.base),
                None => {
                    self.t
                        .taint(TaintKind::Unobservable, "execve: path argument unreadable");
                    None
                }
            }
        };
        if let Some(path) = path {
            self.t.on_exec(path);
        }
    }

    #[allow(non_upper_case_globals)]
    fn enter(&mut self, tid: i32, mut p: Pending, path_fault: bool, family_truncated: bool, compat: bool) {
        use libc::*;
        if compat {
            self.t.taint(TaintKind::ForeignAbi, format!("nr {}", p.nr));
            return;
        }
        let (nr, a, family) = (p.nr, p.args, p.family);
        match nr {
            SYS_execve | SYS_execveat => {
                if path_fault && a[4] & AT_EMPTY_PATH as u64 == 0 {
                    // Wait for the exec record or, if it fails, the exit.
                    self.reads.insert(tid, p);
                } else {
                    self.exec(tid, &p, None);
                }
            }
            SYS_getdents | SYS_getdents64 => match p.base.take() {
                Some(Some(dir)) => {
                    p.dir = Some(dir);
                    self.reads.insert(tid, p);
                }
                _ => self
                    .t
                    .taint(TaintKind::Unobservable, "getdents: directory not resolved"),
            },
            SYS_socket => {
                let dom = a[0] as i32;
                if [AF_NETLINK, AF_PACKET].contains(&dom) {
                    self.t.taint(TaintKind::Network, format!("socket domain {dom}"));
                }
            }
            SYS_connect => {
                if is_ip(family) {
                    self.t.taint(TaintKind::Network, format!("connect family {family}"));
                }
                self.reads.insert(tid, p);
            }
            SYS_bind => {
                if is_ip(family) {
                    self.t.taint(TaintKind::Network, format!("bind family {family}"));
                }
            }
            SYS_listen => self.t.taint(TaintKind::Network, "listen"),
            SYS_sendto | SYS_sendmsg | SYS_sendmmsg => {
                // Same details as the ptrace backend (dual mode compares them).
                if is_ip(family) && nr == SYS_sendto {
                    self.t.taint(TaintKind::Network, format!("sendto family {family}"));
                } else if is_ip(family) {
                    self.t
                        .taint(TaintKind::Network, format!("syscall {nr} to an IP address"));
                } else if family_truncated {
                    self.t.taint(TaintKind::Unobservable, "sendmmsg: more than 8 messages");
                }
            }
            SYS_ioctl => self.t.taint(TaintKind::Network, format!("socket ioctl {:#x}", a[1])),
            SYS_getrandom => self.t.taint(TaintKind::Randomness, "getrandom"),
            SYS_io_uring_setup => self.t.taint(TaintKind::IoUring, "io_uring_setup"),
            SYS_name_to_handle_at | SYS_open_by_handle_at => {
                self.t.taint(TaintKind::FileHandle, format!("syscall {nr}"))
            }
            SYS_unshare | SYS_setns | SYS_mount | SYS_umount2 | SYS_chroot | SYS_pivot_root | SYS_open_tree
            | SYS_move_mount | SYS_fsopen | SYS_fsmount => self.t.taint(TaintKind::Namespace, format!("syscall {nr}")),
            _ => {
                // An empty path is an fd-only operation (fstatat AT_EMPTY_PATH),
                // and so is a NULL one (statx, Linux 6.11+; else EFAULT and no
                // access at all): it names no file. Any other unreadable
                // pointer is re-read at exit.
                let null = path_fault && path_ptr(nr, &a) == Some(0);
                if (path_fault && !null) || p.raw.as_ref().is_some_and(|r| !r.is_empty()) {
                    self.reads.insert(tid, p);
                }
            }
        }
    }

    /// `Real` for a path read: the kernel-resolved file if the syscall opened
    /// one, else resolved now.
    fn real(&self, path: &Path, walked: Option<&Path>) -> Real {
        if !has_dotdot(path) {
            return Real::default();
        }
        match walked {
            Some(w) => Real {
                whole: Some(w.to_path_buf()),
                parent: crate::real_parent(path).or_else(|| Some(w.to_path_buf())),
            },
            None => real_of(path),
        }
    }

    fn obs(&mut self, path: &Path, follow: bool, o: std::io::Result<Observation>, walked: Option<&Path>) {
        let real = self.real(path, walked);
        self.t.st.observe(path, follow, o, &real);
    }

    #[allow(clippy::too_many_arguments, non_upper_case_globals)]
    fn exit(
        &mut self,
        tid: i32,
        p: Pending,
        ret: i64,
        facts: Option<Facts>,
        lookup: Option<Facts>,
        real: Option<rfs_ebpf::Walked>,
        data: Vec<u8>,
        data_truncated: bool,
    ) {
        use libc::*;
        let err = crate::errno_of(ret);
        let absent = matches!(err, Some(ENOENT) | Some(ENOTDIR));
        let a = p.args;
        let nofollow = AT_SYMLINK_NOFOLLOW as u64;
        match p.nr {
            SYS_connect => {
                if err.is_none() && p.family == AF_UNIX as u16 {
                    self.t.taint(TaintKind::UnixConnect, "connect(AF_UNIX)");
                }
            }
            SYS_execve | SYS_execveat => {
                // Failed execve whose path faulted at entry.
                self.exec(tid, &p, None);
            }
            SYS_getdents | SYS_getdents64 => {
                let dir = p.dir.unwrap();
                let key = (tid, a[0] as i32);
                if data_truncated {
                    self.t.taint(
                        TaintKind::Unobservable,
                        format!("{}: getdents batch too large", dir.display()),
                    );
                }
                if ret > 0 {
                    let names = dirent_names(&data, p.nr == SYS_getdents);
                    self.t.st.listing(key, dir, Some(names));
                } else if ret == 0 {
                    self.t.st.listing(key, dir, None);
                }
            }
            SYS_open | SYS_openat => {
                let Some(path) = self.path_of(tid, &p) else { return };
                let flags = (if p.nr == SYS_open { a[1] } else { a[2] }) as i32;
                let follow = flags & O_NOFOLLOW == 0;
                let walked = real.flatten();
                if err.is_none() {
                    self.t.st.fd_opened((tid, ret as i32));
                    if flags & (O_DIRECTORY | O_PATH) != 0 {
                        let o = match facts {
                            Some(f) => Ok(Observation::Kind {
                                kind: kind_of_mode(f.mode),
                            }),
                            None => observe::observe_kind(&path, follow),
                        };
                        self.obs(&path, follow, o, walked.as_deref());
                    } else if self.t.st.was_written(&path, &self.real(&path, walked.as_deref())) {
                        // Its own output (aidl's mkstemp .d file, read back
                        // and renamed): not an input, so not hashed. Hashing
                        // it now could see a later rename and taint for nothing.
                    } else {
                        let o = observe::observe_file(&path, follow, self.t.hc);
                        if let (Ok(Observation::File { .. }), Some(f)) = (&o, facts) {
                            if !same_file(&path, follow, &f) && !jvm_perf_data(&path) {
                                self.t.taint(
                                    TaintKind::Unobservable,
                                    format!("{}: changed between open and hashing", path.display()),
                                );
                            }
                        }
                        self.obs(&path, follow, o, walked.as_deref());
                    }
                } else if absent {
                    self.obs(&path, follow, Ok(Observation::Absent), None);
                } else {
                    let o = observe::observe_stat(&path, follow);
                    self.obs(&path, follow, o, None);
                }
            }
            SYS_stat | SYS_lstat | SYS_newfstatat | SYS_statx | SYS_access | SYS_faccessat | SYS_faccessat2 => {
                let Some(path) = self.path_of(tid, &p) else { return };
                let follow = match p.nr {
                    SYS_lstat => false,
                    SYS_newfstatat | SYS_faccessat2 => a[3] & nofollow == 0,
                    SYS_statx => a[2] & nofollow == 0,
                    _ => true,
                };
                let captured = match p.nr {
                    SYS_access | SYS_faccessat | SYS_faccessat2 => lookup.filter(|_| self.lookup_facts),
                    // STATX_TYPE | STATX_MODE | STATX_SIZE
                    SYS_statx => facts.filter(|f| f.statx_mask & 0x203 == 0x203),
                    _ => facts,
                };
                if absent {
                    self.obs(&path, follow, Ok(Observation::Absent), None);
                } else if let (None, Some(f)) = (err, captured) {
                    let kind = kind_of_mode(f.mode);
                    let o = Observation::Stat {
                        kind,
                        size: (kind == FileKind::File).then_some(f.size as u64),
                        exec: f.mode & 0o111 != 0,
                    };
                    self.obs(&path, follow, Ok(o), None);
                } else {
                    let o = observe::observe_stat(&path, follow);
                    self.obs(&path, follow, o, None);
                }
            }
            SYS_readlink | SYS_readlinkat => {
                let Some(path) = self.path_of(tid, &p) else { return };
                let o = if err.is_none() {
                    Ok(Observation::Link {
                        target: Some(PathBuf::from(std::ffi::OsStr::from_bytes(&data))),
                    })
                } else if err == Some(EINVAL) {
                    Ok(Observation::Link { target: None })
                } else if absent {
                    Ok(Observation::Absent)
                } else {
                    observe::observe_link(&path)
                };
                self.obs(&path, false, o, None);
            }
            SYS_chdir => {
                let Some(path) = self.path_of(tid, &p) else { return };
                let o = if err.is_none() {
                    Ok(Observation::Kind { kind: FileKind::Dir })
                } else if absent {
                    Ok(Observation::Absent)
                } else {
                    observe::observe_kind(&path, true)
                };
                self.obs(&path, true, o, None);
            }
            _ => {}
        }
    }
}

fn kind_of_mode(mode: u32) -> FileKind {
    match mode & libc::S_IFMT {
        libc::S_IFREG => FileKind::File,
        libc::S_IFDIR => FileKind::Dir,
        libc::S_IFLNK => FileKind::Symlink,
        _ => FileKind::Other,
    }
}

/// The file at `path` still has the size and timestamps the kernel saw when
/// the action opened it.
fn same_file(path: &Path, follow: bool, f: &Facts) -> bool {
    let m = if follow {
        std::fs::metadata(path)
    } else {
        std::fs::symlink_metadata(path)
    };
    m.is_ok_and(|m| {
        m.size() == f.size as u64
            && (m.mtime(), m.mtime_nsec() as u32) == (f.mtime.0, f.mtime.1)
            && (m.ctime(), m.ctime_nsec() as u32) == (f.ctime.0, f.ctime.1)
    })
}

fn socketpair() -> Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            fds.as_mut_ptr(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error()).context("socketpair");
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// SCM_RIGHTS send; async-signal-safe.
unsafe fn send_fd(sock: RawFd, fd: RawFd) -> bool {
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: &mut byte as *mut u8 as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cbuf = [0u64; 4];
    let mut msg: libc::msghdr = std::mem::zeroed();
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = libc::CMSG_SPACE(4) as usize;
    let c = libc::CMSG_FIRSTHDR(&msg);
    (*c).cmsg_level = libc::SOL_SOCKET;
    (*c).cmsg_type = libc::SCM_RIGHTS;
    (*c).cmsg_len = libc::CMSG_LEN(4) as usize;
    *(libc::CMSG_DATA(c) as *mut i32) = fd;
    libc::sendmsg(sock, &msg, 0) == 1
}

fn recv_fd(sock: RawFd) -> Result<OwnedFd> {
    let mut byte = 0u8;
    let mut iov = libc::iovec {
        iov_base: &mut byte as *mut u8 as *mut libc::c_void,
        iov_len: 1,
    };
    let mut cbuf = [0u64; 4];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(4) } as usize;
    if unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) } != 1 {
        bail!("child exited before sending the seccomp listener (filter install failed?)");
    }
    let c = unsafe { libc::CMSG_FIRSTHDR(&msg) };
    if c.is_null() || unsafe { (*c).cmsg_type } != libc::SCM_RIGHTS {
        bail!("no fd in the listener message");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(*(libc::CMSG_DATA(c) as *const i32)) })
}

#[cfg(test)]
mod tests {
    use super::empty_path_fd_only;

    #[test]
    fn unreadable_empty_path_is_fd_only_only_without_a_lookup() {
        let statx = [3, 0x7f00_0000_04ca, 0x1000, 0xfff, 0, 0];
        assert!(empty_path_fd_only(libc::SYS_statx, &statx, 0, false, true));
        // A path walk happened: the string was not empty.
        assert!(!empty_path_fd_only(libc::SYS_statx, &statx, 0, true, true));
        // Failed, or no lookup hook to tell: unknown.
        assert!(!empty_path_fd_only(libc::SYS_statx, &statx, -2, false, true));
        assert!(!empty_path_fd_only(libc::SYS_statx, &statx, 0, false, false));
        // No AT_EMPTY_PATH: a real path.
        assert!(!empty_path_fd_only(
            libc::SYS_statx,
            &[3, 1, 0, 0xfff, 0, 0],
            0,
            false,
            true
        ));
        let fstatat = [3, 1, 0, 0x1000, 0, 0];
        assert!(empty_path_fd_only(libc::SYS_newfstatat, &fstatat, 0, false, true));
        assert!(!empty_path_fd_only(libc::SYS_openat, &fstatat, 0, false, true));
    }
}
