//! replayfs M2 tracer, kernel side and its event stream.
//!
//! [`Collector`] loads `src/bpf/rfs.bpf.c` once, reads its ring buffer on a
//! thread and hands each action's records to that action's [`Session`]. One
//! collector serves every action on the machine: the BPF programs see all
//! syscalls system-wide and filter on the `tracked` map, so loading one copy
//! per action would multiply the cost. Loading needs CAP_BPF + CAP_PERFMON
//! (root in practice).
//!
//! Syscall decoding, policy and the seccomp side live in `rfs-trace`; this
//! crate knows nothing about records.

pub mod events;
pub mod remote;

use std::collections::HashMap;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use aya::maps::{Array, HashMap as BpfHashMap, MapData, RingBuf};
use aya::programs::{BtfTracePoint, FExit};
use aya::{Btf, Ebpf, EbpfLoader};

pub use events::{Event, Facts, Walked};

/// Syscalls the eBPF backend decodes, by class. The seccomp side
/// (`rfs-trace`) notifies exactly the [`Class::Write`] ones.
/// Syscalls that create, remove, rename or modify a path: the supervisor
/// takes their entry-time observations while the task is blocked.
/// `open`/`openat` are added conditionally (write access, O_CREAT or
/// O_TRUNC); `openat2` keeps its flags in memory, so it always notifies.
pub const NOTIFY: &[libc::c_long] = &[
    libc::SYS_creat,
    libc::SYS_openat2,
    libc::SYS_mkdir,
    libc::SYS_mkdirat,
    libc::SYS_rmdir,
    libc::SYS_unlink,
    libc::SYS_unlinkat,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_link,
    libc::SYS_linkat,
    libc::SYS_symlink,
    libc::SYS_symlinkat,
    libc::SYS_mknod,
    libc::SYS_mknodat,
    libc::SYS_chmod,
    libc::SYS_fchmodat,
    libc::SYS_fchmodat2,
    libc::SYS_chown,
    libc::SYS_lchown,
    libc::SYS_fchownat,
    libc::SYS_truncate,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_futimesat,
    libc::SYS_utimensat,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
];

/// How the kernel side reports each syscall the ptrace backend decodes.
pub fn classes() -> Vec<(i64, Class)> {
    use libc::*;
    let read = [
        SYS_open,
        SYS_openat,
        SYS_stat,
        SYS_lstat,
        SYS_newfstatat,
        SYS_statx,
        SYS_access,
        SYS_faccessat,
        SYS_faccessat2,
        SYS_readlink,
        SYS_readlinkat,
        SYS_chdir,
        SYS_getdents,
        SYS_getdents64,
        SYS_execve,
        SYS_execveat,
        SYS_connect,
    ];
    let taint = [
        SYS_socket,
        SYS_bind,
        SYS_listen,
        SYS_sendto,
        SYS_sendmsg,
        SYS_sendmmsg,
        SYS_ioctl,
        SYS_getrandom,
        SYS_io_uring_setup,
        SYS_unshare,
        SYS_setns,
        SYS_mount,
        SYS_umount2,
        SYS_chroot,
        SYS_pivot_root,
        SYS_open_tree,
        SYS_move_mount,
        SYS_fsopen,
        SYS_fsmount,
        SYS_name_to_handle_at,
        SYS_open_by_handle_at,
    ];
    read.iter()
        .map(|n| (*n, Class::Read))
        .chain(NOTIFY.iter().map(|n| (*n, Class::Write)))
        .chain(taint.iter().map(|n| (*n, Class::Taint)))
        .collect()
}

pub static BPF_OBJ: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/rfs.bpf.o"));

/// How the kernel side treats a syscall (`sysclass` map; events.h CLS_*).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    /// Enter record (arguments, path, base dir) and exit record with result.
    Read = 1,
    /// Exit record with the return value only: decoded through seccomp.
    Write = 2,
    /// Enter record only.
    Taint = 3,
}

pub enum Msg {
    /// Raw ring-buffer records (see [`events::parse`]), each prefixed with
    /// its length as a native-endian u32. One per action per drain: a send
    /// and an allocation per record made the reader the bottleneck.
    Evs(Vec<u8>),
    /// Everything committed to the ring before the matching
    /// [`Session::sync`] call has been delivered.
    Barrier(u64),
}

struct Sub {
    tx: Sender<Msg>,
    wake: OwnedFd,
}

struct Inner {
    bpf: Mutex<Ebpf>,
    subs: Mutex<HashMap<u64, Sub>>,
    syncs: Mutex<Vec<(u64, u64)>>,
    /// eventfd: wakes the reader for a sync request.
    kick: OwnedFd,
    next_action: AtomicU64,
}

pub struct Collector {
    inner: Arc<Inner>,
    lookup_facts: bool,
    exec_facts: bool,
}

fn eventfd() -> Result<OwnedFd> {
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("eventfd");
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn poke(fd: RawFd) {
    let one = 1u64;
    unsafe { libc::write(fd, &one as *const u64 as *const libc::c_void, 8) };
}

fn drain(fd: RawFd) {
    let mut v = 0u64;
    unsafe { libc::read(fd, &mut v as *mut u64 as *mut libc::c_void, 8) };
}

impl Collector {
    /// Load and attach the programs. `classes` maps syscall numbers to how
    /// the kernel side should report them.
    pub fn load(classes: &[(i64, Class)]) -> Result<Collector> {
        let btf = Btf::from_sys_fs().context("reading kernel BTF (/sys/kernel/btf/vmlinux)")?;
        let cpus = aya::util::nr_cpus().map_err(|(_, e)| e).context("possible CPUs")? as u32;
        let mut bpf = EbpfLoader::new()
            .btf(Some(&btf))
            .set_max_entries("scratch", cpus)
            // 256 MiB: 64 MiB overflowed on a burst of ~32 skia compiles in
            // V3 (180 actions lost events). Test hook: a tiny ring (e.g.
            // 4096) to check that lost records make actions uncacheable.
            .set_max_entries(
                "events",
                std::env::var("RFS_EBPF_RING_BYTES")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(256 << 20),
            )
            .load(BPF_OBJ)
            .context("loading rfs.bpf.o")?;
        for (prog, tp) in [
            ("sys_enter", "sys_enter"),
            ("sys_exit", "sys_exit"),
            ("on_fork", "sched_process_fork"),
            ("on_exit", "sched_process_exit"),
            ("on_exec", "sched_process_exec"),
        ] {
            let p: &mut BtfTracePoint = bpf.program_mut(prog).context(prog)?.try_into()?;
            p.load(tp, &btf).map_err(|e| anyhow!("loading {prog}: {e:?}"))?;
            p.attach().with_context(|| format!("attaching {prog}"))?;
        }
        // fexit hooks add facts the tracepoints can't see (the inode an
        // access() lookup found, the files execve opens). Some kernels refuse
        // them (EPERM in the cloud sandbox); userspace then falls back to
        // observing those paths itself, as ptrace does, only later.
        let mut fexit = Vec::new();
        for (prog, func) in [("lookup_exit", "filename_lookup"), ("open_exec_exit", "do_open_execat")] {
            let p: &mut FExit = bpf.program_mut(prog).context(prog)?.try_into()?;
            let r = p
                .load(func, &btf)
                .map_err(|e| anyhow!("{e:?}"))
                .and_then(|_| p.attach().map(|_| ()).map_err(|e| anyhow!("{e}")));
            match r {
                Ok(()) => fexit.push(prog),
                Err(e) => eprintln!("rfs-ebpf: fexit/{func} unavailable, falling back: {e}"),
            }
        }
        {
            let mut cls: Array<&mut MapData, u8> = Array::try_from(bpf.map_mut("sysclass").context("sysclass")?)?;
            for (nr, c) in classes {
                cls.set(*nr as u32, *c as u8, 0)?;
            }
        }
        let ring = RingBuf::try_from(bpf.take_map("events").context("events map")?)?;
        let inner = Arc::new(Inner {
            bpf: Mutex::new(bpf),
            subs: Mutex::new(HashMap::new()),
            syncs: Mutex::new(Vec::new()),
            kick: eventfd()?,
            next_action: AtomicU64::new(1),
        });
        let lookup_facts = fexit.contains(&"lookup_exit");
        let exec_facts = fexit.contains(&"open_exec_exit");
        let pos = Positions::map(ring.as_raw_fd())?;
        let r = inner.clone();
        std::thread::Builder::new()
            .name("rfs-ebpf-reader".into())
            .spawn(move || reader(r, ring, pos))?;
        Ok(Collector {
            inner,
            lookup_facts,
            exec_facts,
        })
    }

    /// access()-family exits carry the inode the lookup found.
    pub fn has_lookup_facts(&self) -> bool {
        self.lookup_facts
    }

    /// execve reports every file the kernel opened for it.
    pub fn has_exec_facts(&self) -> bool {
        self.exec_facts
    }

    /// One collector per process, loaded on first use.
    pub fn global(classes: &[(i64, Class)]) -> Result<&'static Collector> {
        static C: OnceLock<std::result::Result<Collector, String>> = OnceLock::new();
        C.get_or_init(|| Collector::load(classes).map_err(|e| format!("{e:#}")))
            .as_ref()
            .map_err(|e| anyhow!("{e}"))
    }

    pub fn session(&self) -> Result<Session> {
        let action = self.inner.next_action.fetch_add(1, Ordering::Relaxed) | (std::process::id() as u64) << 32;
        let (tx, rx) = mpsc::channel();
        let wake = eventfd()?;
        let wake_r = wake.try_clone()?;
        self.inner.subs.lock().unwrap().insert(action, Sub { tx, wake });
        Ok(Session {
            inner: self.inner.clone(),
            action,
            rx,
            wake: wake_r,
            sync_seq: 0,
        })
    }
}

/// The ring's producer and consumer positions, from read-only mappings of
/// its control pages (the kernel allows these next to the reader's own).
struct Positions {
    consumer: *const AtomicU64,
    producer: *const AtomicU64,
}

// Read-only views of kernel-shared pages, read atomically: safe to move to
// the reader thread.
unsafe impl Send for Positions {}

impl Positions {
    fn map(ring_fd: RawFd) -> Result<Positions> {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
        let map = |off: usize| -> Result<*const AtomicU64> {
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    page,
                    libc::PROT_READ,
                    libc::MAP_SHARED,
                    ring_fd,
                    off as libc::off_t,
                )
            };
            if p == libc::MAP_FAILED {
                return Err(anyhow!(
                    "mapping ring buffer positions: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(p as *const AtomicU64)
        };
        Ok(Positions {
            consumer: map(0)?,
            producer: map(page)?,
        })
    }

    fn consumer(&self) -> u64 {
        unsafe { (*self.consumer).load(Ordering::Acquire) }
    }

    fn producer(&self) -> u64 {
        unsafe { (*self.producer).load(Ordering::Acquire) }
    }
}

fn reader(inner: Arc<Inner>, mut ring: RingBuf<MapData>, pos: Positions) {
    // The one consumer of the ring competes with the build for CPU (load ~60
    // on 32 CPUs in V3); if it falls behind, events are lost and actions
    // become uncacheable. Raise its priority when allowed (root daemon).
    unsafe { libc::setpriority(libc::PRIO_PROCESS, libc::gettid() as libc::id_t, -10) };
    let ring_fd = ring.as_raw_fd();
    let kick = inner.kick.as_raw_fd();
    // Sync requests waiting for the consumer to pass the producer position
    // seen when they were taken: (action, seq, position).
    let mut waiting: Vec<(u64, u64, u64)> = Vec::new();
    loop {
        let mut fds = [
            libc::pollfd {
                fd: ring_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: kick,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        unsafe { libc::poll(fds.as_mut_ptr(), 2, if waiting.is_empty() { 50 } else { 1 }) };
        drain(kick);
        // Take the sync requests before draining, with the producer position
        // at that moment: every record reserved before the request ends at or
        // below it. A drain can stop early at a record another CPU has
        // reserved but not yet committed (it reads as busy), so a request is
        // answered only once the consumer has passed that position.
        let target = pos.producer();
        waiting.extend(
            std::mem::take(&mut *inner.syncs.lock().unwrap())
                .into_iter()
                .map(|(a, s)| (a, s, target)),
        );
        let mut woken: Vec<u64> = Vec::new();
        {
            let subs = inner.subs.lock().unwrap();
            let mut batches: HashMap<u64, Vec<u8>> = HashMap::new();
            while let Some(item) = ring.next() {
                let Some(action) = events::action_of(&item) else {
                    continue;
                };
                let Some(sub) = subs.get(&action) else { continue };
                let b = batches.entry(action).or_default();
                b.extend_from_slice(&(item.len() as u32).to_ne_bytes());
                b.extend_from_slice(&item);
                // Bound the delay on a long drain.
                if b.len() >= 1 << 20 {
                    let _ = sub.tx.send(Msg::Evs(std::mem::take(b)));
                    poke(sub.wake.as_raw_fd());
                }
            }
            // Before any barrier below: a barrier means all earlier records
            // were delivered.
            for (action, b) in batches {
                if let Some(sub) = subs.get(&action) {
                    if !b.is_empty() {
                        let _ = sub.tx.send(Msg::Evs(b));
                    }
                    if !woken.contains(&action) {
                        woken.push(action);
                    }
                }
            }
            let consumed = pos.consumer();
            waiting.retain(|&(action, seq, target)| {
                if consumed < target {
                    return true;
                }
                if let Some(sub) = subs.get(&action) {
                    let _ = sub.tx.send(Msg::Barrier(seq));
                    if !woken.contains(&action) {
                        woken.push(action);
                    }
                }
                false
            });
            for a in woken {
                if let Some(sub) = subs.get(&a) {
                    poke(sub.wake.as_raw_fd());
                }
            }
        }
    }
}

/// Unpack a [`Msg::Evs`] batch.
fn split(mut b: &[u8], out: &mut Vec<Vec<u8>>) {
    while b.len() >= 4 {
        let n = u32::from_ne_bytes(b[..4].try_into().unwrap()) as usize;
        out.push(b[4..4 + n].to_vec());
        b = &b[4 + n..];
    }
}

/// One action's view of the event stream.
pub struct Session {
    inner: Arc<Inner>,
    action: u64,
    rx: Receiver<Msg>,
    wake: OwnedFd,
    sync_seq: u64,
}

impl Session {
    pub fn action(&self) -> u64 {
        self.action
    }

    /// Start tracing `tgid` (and, from then on, everything it forks).
    pub fn track(&self, tgid: i32) -> Result<()> {
        let mut bpf = self.inner.bpf.lock().unwrap();
        let mut m: BpfHashMap<&mut MapData, u32, u64> =
            BpfHashMap::try_from(bpf.map_mut("tracked").context("tracked")?)?;
        m.insert(tgid as u32, self.action, 0)?;
        Ok(())
    }

    /// Readable when events (or a barrier) are waiting.
    pub fn wake_fd(&self) -> RawFd {
        self.wake.as_raw_fd()
    }

    /// Raw records delivered so far, without waiting.
    pub fn take_raw(&self) -> Vec<Vec<u8>> {
        drain(self.wake.as_raw_fd());
        let mut out = Vec::new();
        while let Ok(m) = self.rx.try_recv() {
            if let Msg::Evs(b) = m {
                split(&b, &mut out);
            }
        }
        out
    }

    /// Every raw record committed before this call (in particular
    /// everything a task now blocked in a seccomp notification did before
    /// it).
    pub fn sync_raw(&mut self) -> Result<Vec<Vec<u8>>> {
        self.sync_seq += 1;
        let seq = self.sync_seq;
        self.inner.syncs.lock().unwrap().push((self.action, seq));
        poke(self.inner.kick.as_raw_fd());
        let mut out = Vec::new();
        loop {
            match self.rx.recv_timeout(Duration::from_secs(10)) {
                Ok(Msg::Evs(b)) => split(&b, &mut out),
                Ok(Msg::Barrier(s)) if s == seq => break,
                Ok(Msg::Barrier(_)) => {}
                Err(e) => return Err(anyhow!("event reader stalled: {e}")),
            }
        }
        drain(self.wake.as_raw_fd());
        Ok(out)
    }

    /// Records the kernel side could not deliver for this action.
    pub fn lost(&self) -> u64 {
        let bpf = self.inner.bpf.lock().unwrap();
        let Some(map) = bpf.map("lost") else { return u64::MAX };
        let Ok(m) = BpfHashMap::<&MapData, u64, u64>::try_from(map) else {
            return u64::MAX;
        };
        m.get(&self.action, 0).unwrap_or(0)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.inner.subs.lock().unwrap().remove(&self.action);
        let mut bpf = self.inner.bpf.lock().unwrap();
        if let Some(map) = bpf.map_mut("tracked") {
            if let Ok(mut m) = BpfHashMap::<&mut MapData, u32, u64>::try_from(map) {
                let mine: Vec<u32> = m
                    .iter()
                    .filter_map(|kv| kv.ok())
                    .filter(|(_, a)| *a == self.action)
                    .map(|(k, _)| k)
                    .collect();
                for k in mine {
                    let _ = m.remove(&k);
                }
            }
        }
        if let Some(map) = bpf.map_mut("lost") {
            if let Ok(mut m) = BpfHashMap::<&mut MapData, u64, u64>::try_from(map) {
                let _ = m.remove(&self.action);
            }
        }
    }
}

/// What the eBPF backend needs from an action's event stream: in-process
/// ([`Session`], as root) or through `rfs-traced` ([`remote::Remote`]).
pub trait Events {
    /// Start tracing `tgid` and everything it forks from then on.
    fn track(&mut self, tgid: i32) -> Result<()>;
    /// Readable when records may be waiting.
    fn wake_fd(&self) -> RawFd;
    /// Records delivered so far, without waiting.
    fn take(&mut self) -> Result<Vec<Event>>;
    /// Every record committed before this call.
    fn sync(&mut self) -> Result<Vec<Event>>;
    /// Records the kernel side could not deliver (valid after a `sync`).
    fn lost(&mut self) -> u64;
    /// access()-family exits carry lookup facts (fexit hook attached).
    fn lookup_facts(&self) -> bool;
}

fn parse_all(raw: Vec<Vec<u8>>) -> Vec<Event> {
    raw.iter().filter_map(|r| events::parse(r)).collect()
}

/// An in-process session plus the collector's capabilities.
pub struct Local {
    pub session: Session,
    lookup_facts: bool,
}

impl Collector {
    pub fn local(&self) -> Result<Local> {
        Ok(Local {
            session: self.session()?,
            lookup_facts: self.lookup_facts,
        })
    }
}

impl Events for Local {
    fn track(&mut self, tgid: i32) -> Result<()> {
        self.session.track(tgid)
    }
    fn wake_fd(&self) -> RawFd {
        self.session.wake_fd()
    }
    fn take(&mut self) -> Result<Vec<Event>> {
        Ok(parse_all(self.session.take_raw()))
    }
    fn sync(&mut self) -> Result<Vec<Event>> {
        Ok(parse_all(self.session.sync_raw()?))
    }
    fn lost(&mut self) -> u64 {
        self.session.lost()
    }
    fn lookup_facts(&self) -> bool {
        self.lookup_facts
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn split_unpacks_a_batch_in_order() {
        let mut b = Vec::new();
        for r in [&b"abc"[..], b"", b"de"] {
            b.extend_from_slice(&(r.len() as u32).to_ne_bytes());
            b.extend_from_slice(r);
        }
        let mut out = Vec::new();
        super::split(&b, &mut out);
        assert_eq!(out, vec![b"abc".to_vec(), vec![], b"de".to_vec()]);
    }
}
