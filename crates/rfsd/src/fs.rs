//! The FUSE filesystem (M3): immutable base layer from the index, writable
//! upper layer in a real directory, content served by passthrough.
//!
//! * Base inode `i + 1` is index node `i`. Inodes of entries that exist only
//!   in the upper layer (or base files renamed elsewhere) are allocated from
//!   `n + 1` up and kept in memory; the kernel forgets them on unmount.
//! * Lookup order for `dir/name`: whiteout -> upper entry -> base entry.
//!   A copied-up base file keeps its base inode number.
//! * Base entries and attributes are cached by the kernel for a day (the base
//!   never changes while mounted); upper attributes are not cached. All
//!   changes come through this mount, so the kernel's own dentry and
//!   readdir-cache invalidation keeps names coherent.
//! * Opens reply with `FOPEN_PASSTHROUGH` on a backing file: the CAS blob for
//!   base files (fetched from Git on first open), the upper file otherwise.
//!   Without passthrough (no `CAP_SYS_ADMIN`), reads and writes go through
//!   the daemon.
//! * `user.rfs.blake3` on a base file returns the BLAKE3 of its content from
//!   the Git OID bridge, so input checks do not read source content (plan M3).
//! * Every change (copy-up, create, unlink, rename, ...) is logged with the
//!   pid and command name of the caller; `strict_ro` refuses them with EROFS.
//!   That log is the read-only source check of the design (decision 3).
//!
//! M4 lazy outputs: a regular upper file with xattr `trusted.rfs.blob`
//! (the BLAKE3 of a CAS blob) is *lazy*: it is a sparse placeholder of the
//! blob's size, opens for read are served from the blob, `user.rfs.blake3`
//! answers the digest, and any open for write (or truncate) turns it into a
//! real file first. rfs-exec makes one by `mknod` + `setxattr(user.rfs.link)`
//! + `rename` through the mount (docs/m4-design.md L2-L5).
//!
//! Directory renames of base directories return EXDEV (as overlayfs without
//! redirect_dir); tools fall back to copy + delete.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::{CString, OsStr, OsString};
use std::fs::{self, File, Metadata};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock, Weak};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fuser::{
    BackingId, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo, InitFlags,
    KernelConfig, LockOwner, OpenFlags, RenameFlags, ReplyAttr, ReplyCreate, ReplyData, ReplyDirectory,
    ReplyDirectoryPlus, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs, ReplyWrite, ReplyXattr, Request, TimeOrNow,
    WriteFlags,
};

use crate::blobs::Blobs;
use crate::index::{Index, Kind};

pub const XATTR_HASH: &str = "user.rfs.blake3";
/// Set by rfs-exec on an empty upper file to make it a lazy copy of a blob.
pub const XATTR_LINK: &str = "user.rfs.link";
/// Stored on a lazy placeholder in the upper dir (needs root to set/read).
const XATTR_BLOB: &std::ffi::CStr = c"trusted.rfs.blob";
/// Scratch directory in the upper root for realizing lazy files; hidden.
const WORK: &str = ".rfs-work";
const BASE_TTL: Duration = Duration::from_secs(86400);
const ZERO: Duration = Duration::ZERO;

pub struct Config {
    /// Upper layer directory.
    pub upper: PathBuf,
    /// Whiteout/opaque journal.
    pub journal: PathBuf,
    /// JSON lines of every change to the tree.
    pub changes: PathBuf,
    /// Owner of base entries.
    pub uid: u32,
    pub gid: u32,
    pub strict_ro: bool,
    /// Serve reads and writes through the daemon even if the kernel
    /// supports passthrough (tests; kernels before 6.9 do this anyway).
    pub no_passthrough: bool,
    /// M4: CAS of the action store whose blobs lazy outputs point at
    /// (rfsd's own CAS is searched too; both are content-addressed).
    pub out_cas: Option<rfs_store::cas::Cas>,
    /// Also log changes under `out/` to the change log (off by default).
    pub log_out: bool,
    /// Serve upper files with attr TTL 0, as M3 did (M4 caches them with
    /// explicit invalidation, design F3).
    pub no_file_attr_cache: bool,
    /// Passthrough backings kept registered after their last close (M4 W4:
    /// open + release of out/ files cost ~320 us; a hit skips the file open
    /// and both backing ioctls). 0 = drop each backing at last close.
    pub backing_cache: usize,
}

#[derive(Clone)]
enum Src {
    Base(u32),
    Upper(Metadata),
}

struct Dyn {
    by_ino: HashMap<u64, (u64, OsString)>,
    by_name: HashMap<(u64, OsString), u64>,
    next_ino: u64,
    whiteouts: HashSet<PathBuf>,
    opaque: HashSet<PathBuf>,
    upper_dirs: HashSet<PathBuf>,
}

struct Open {
    ino: u64,
    /// Opened with write access: counted in `writers`.
    writer: bool,
    /// Shared so that I/O on it (fsync, daemon reads) runs outside the
    /// `files` lock.
    file: Arc<File>,
    /// A CAS blob (base file or lazy output, read-only).
    base: bool,
    _backing: Option<Arc<Backing>>,
    /// Path of a write open, logged again on release (M5 G4: writes go
    /// through passthrough unseen, so the fsmonitor hook pairs `wopen` and
    /// `wclose` lines by `fh` and reports a path while it is open).
    wpath: Option<PathBuf>,
}

/// What a passthrough backing reads: a CAS blob (immutable) or one upper
/// file (dev, ino; the cached fd keeps the inode number from being reused).
#[derive(Clone, PartialEq, Eq)]
enum Ident {
    Blob(PathBuf),
    Upper(u64, u64),
}

struct Backing {
    id: BackingId,
    file: Arc<File>,
    ident: Ident,
}

const INO_SHARDS: usize = 64;

/// How `open` serves a file: own fd (write open), path the backing reads,
/// blob?, FOPEN_KEEP_CACHE?, the upper file's identity from the lookup.
type OpenPlan = (Option<File>, PathBuf, bool, bool, Option<Ident>);

struct DirEnt {
    ino: u64,
    name: OsString,
    src: Src,
}

pub struct RfsFs {
    idx: Index,
    blobs: Blobs,
    cfg: Config,
    d: RwLock<Dyn>,
    files: Mutex<HashMap<u64, Open>>,
    dirs: Mutex<HashMap<u64, Vec<DirEnt>>>,
    next_fh: AtomicU64,
    journal: Mutex<File>,
    changes: Mutex<File>,
    passthrough: AtomicBool,
    warned: AtomicBool,
    backings: Mutex<HashMap<u64, Weak<Backing>>>,
    /// The last `backing_cache` backings created, kept alive.
    recent: Mutex<VecDeque<Arc<Backing>>>,
    /// Serialize backing creation per inode: two different backings for
    /// one inode make the second open fail (EIO).
    ino_locks: [Mutex<()>; INO_SHARDS],
    stats: Arc<OpStats>,
    unlogged: AtomicU64,
    /// Open writable handles per inode (F3: their attrs are not cached).
    writers: Mutex<HashMap<u64, u32>>,
    notifier: Arc<std::sync::OnceLock<fuser::Notifier>>,
}

impl Drop for RfsFs {
    /// Final counters at unmount.
    fn drop(&mut self) {
        if let Some(dir) = self.cfg.changes.parent() {
            let mut j = self.stats.json();
            j["unlogged_out_changes"] = self.unlogged.load(Ordering::Relaxed).into();
            let _ = fs::write(dir.join("ops.json"), j.to_string());
        }
    }
}

/// Per-request counters (M4 W2 profile): count, total and max latency in
/// µs per FUSE op, written to `<state>/ops.json` every 10 s.
const OPS: [&str; 27] = [
    "lookup",
    "getattr",
    "setattr",
    "readlink",
    "mknod",
    "mkdir",
    "unlink",
    "rmdir",
    "symlink",
    "rename",
    "link",
    "open",
    "read",
    "write",
    "flush",
    "release",
    "fsync",
    "opendir",
    "readdir",
    "readdirplus",
    "releasedir",
    "statfs",
    "setxattr",
    "getxattr",
    "listxattr",
    "removexattr",
    "create",
];

pub struct OpStats([[AtomicU64; 3]; OPS.len()]);

impl OpStats {
    fn new() -> OpStats {
        OpStats(std::array::from_fn(|_| std::array::from_fn(|_| AtomicU64::new(0))))
    }

    fn json(&self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        for (i, name) in OPS.iter().enumerate() {
            let [n, t, mx] = &self.0[i];
            let n = n.load(Ordering::Relaxed);
            if n > 0 {
                m.insert(
                    name.to_string(),
                    serde_json::json!({"n": n, "us": t.load(Ordering::Relaxed), "max_us": mx.load(Ordering::Relaxed)}),
                );
            }
        }
        serde_json::Value::Object(m)
    }
}

pub struct OpGuard<'a>(&'a [AtomicU64; 3], std::time::Instant);

impl Drop for OpGuard<'_> {
    fn drop(&mut self) {
        let us = self.1.elapsed().as_micros() as u64;
        self.0[0].fetch_add(1, Ordering::Relaxed);
        self.0[1].fetch_add(us, Ordering::Relaxed);
        self.0[2].fetch_max(us, Ordering::Relaxed);
    }
}

fn err(e: io::Error) -> Errno {
    Errno::from(e)
}

fn cstr(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))
}

fn sys_open(p: &Path, flags: i32, mode: u32) -> io::Result<File> {
    use std::os::fd::FromRawFd;
    let c = cstr(p)?;
    let fd = unsafe { libc::open(c.as_ptr(), flags | libc::O_CLOEXEC, mode as libc::c_uint) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn lchown(p: &Path, uid: u32, gid: u32) -> io::Result<()> {
    std::os::unix::fs::lchown(p, Some(uid), Some(gid))
}

/// Clear suid/sgid after a content change (FUSE_HANDLE_KILLPRIV_V2: the
/// kernel leaves it to the daemon, and rfsd's own writes run as root, which
/// the kernel would not strip for).
fn strip_suid(p: &Path) -> io::Result<()> {
    let m = fs::symlink_metadata(p)?;
    if m.is_file() && m.mode() & (libc::S_ISUID | libc::S_ISGID) != 0 {
        fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(m.mode() & 0o1777))?;
    }
    Ok(())
}

fn touch_dir(p: &Path) {
    let _ = fs::File::open(p).and_then(|f| f.set_modified(SystemTime::now()));
}

fn ftype(ft: fs::FileType) -> FileType {
    if ft.is_dir() {
        FileType::Directory
    } else if ft.is_symlink() {
        FileType::Symlink
    } else if ft.is_fifo() {
        FileType::NamedPipe
    } else if ft.is_socket() {
        FileType::Socket
    } else if ft.is_char_device() {
        FileType::CharDevice
    } else if ft.is_block_device() {
        FileType::BlockDevice
    } else {
        FileType::RegularFile
    }
}

fn ts(sec: i64, nsec: i64) -> SystemTime {
    if sec >= 0 {
        UNIX_EPOCH + Duration::new(sec as u64, nsec as u32)
    } else {
        UNIX_EPOCH
    }
}

fn comm(pid: u32) -> String {
    fs::read_to_string(format!("/proc/{pid}/comm"))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// The blob a lazy placeholder points at, if `up` is one.
fn lazy_blob(up: &Path) -> Option<rfs_store::Digest> {
    let c = cstr(up).ok()?;
    let mut v = [0u8; 32];
    let n = unsafe { libc::lgetxattr(c.as_ptr(), XATTR_BLOB.as_ptr(), v.as_mut_ptr().cast(), v.len()) };
    (n == 32).then_some(rfs_store::Digest(v))
}

/// `lazy_blob` for an upper entry already stat'ed: only non-empty regular
/// files can be lazy (an empty one with the xattr is an unfinished link).
fn lazy_of(up: &Path, m: &Metadata) -> Option<rfs_store::Digest> {
    // Not keyed on st_blocks: an xattr stored outside the inode (ext4)
    // gives a placeholder blocks too.
    (m.is_file() && m.size() > 0).then(|| lazy_blob(up)).flatten()
}

fn copy_times(from: &Metadata, to: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let t = [
        libc::timespec {
            tv_sec: from.atime() as libc::time_t,
            tv_nsec: from.atime_nsec() as libc::c_long,
        },
        libc::timespec {
            tv_sec: from.mtime() as libc::time_t,
            tv_nsec: from.mtime_nsec() as libc::c_long,
        },
    ];
    if unsafe { libc::futimens(to.as_raw_fd(), t.as_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl RfsFs {
    pub fn new(idx: Index, blobs: Blobs, cfg: Config) -> io::Result<RfsFs> {
        fs::create_dir_all(&cfg.upper)?;
        // The upper root is the checkout's top directory: it belongs to the
        // checkout's user, as the top of a `repo sync` client does.
        std::os::unix::fs::lchown(&cfg.upper, Some(cfg.uid), Some(cfg.gid))?;
        let mut d = Dyn {
            by_ino: HashMap::new(),
            by_name: HashMap::new(),
            next_ino: idx.len() as u64 + 1,
            whiteouts: HashSet::new(),
            opaque: HashSet::new(),
            upper_dirs: HashSet::new(),
        };
        // Journal: records of tag byte + path + NUL.
        if let Ok(j) = fs::read(&cfg.journal) {
            for rec in j.split(|&b| b == 0).filter(|r| !r.is_empty()) {
                let p = PathBuf::from(OsStr::from_bytes(&rec[1..]));
                match rec[0] {
                    b'W' => {
                        d.whiteouts.insert(p);
                    }
                    b'U' => {
                        d.whiteouts.remove(&p);
                    }
                    b'O' => {
                        d.opaque.insert(p);
                    }
                    b'P' => {
                        d.opaque.remove(&p);
                    }
                    _ => {}
                }
            }
        }
        // Which upper directories exist (so lookups in untouched base
        // directories skip the upper lstat).
        let work = cfg.upper.join(WORK);
        let _ = fs::remove_dir_all(&work);
        fs::create_dir(&work)?;
        let mut stack = vec![PathBuf::new()];
        while let Some(rel) = stack.pop() {
            for e in fs::read_dir(cfg.upper.join(&rel))?.flatten() {
                if rel.as_os_str().is_empty() && e.file_name() == WORK {
                    continue;
                }
                if e.file_type()?.is_dir() {
                    stack.push(rel.join(e.file_name()));
                }
            }
            d.upper_dirs.insert(rel);
        }
        let open_log = |p: &Path| fs::OpenOptions::new().create(true).append(true).open(p);
        let stats = Arc::new(OpStats::new());
        if let Some(dir) = cfg.changes.parent().map(Path::to_path_buf) {
            let w = Arc::downgrade(&stats);
            std::thread::spawn(move || {
                while let Some(s) = w.upgrade() {
                    let _ = fs::write(dir.join("ops.json"), s.json().to_string());
                    drop(s);
                    std::thread::sleep(Duration::from_secs(10));
                }
            });
        }
        let mut changes = open_log(&cfg.changes)?;
        // M5 G4: tells the fsmonitor hook that handles of an earlier mount
        // (also one that crashed without logging their release) are gone.
        let t = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        changes.write_all(format!("{{\"t\":{t},\"op\":\"mount\"}}\n").as_bytes())?;
        Ok(RfsFs {
            journal: Mutex::new(open_log(&cfg.journal)?),
            changes: Mutex::new(changes),
            idx,
            blobs,
            cfg,
            d: RwLock::new(d),
            files: Mutex::new(HashMap::new()),
            dirs: Mutex::new(HashMap::new()),
            next_fh: AtomicU64::new(1),
            passthrough: AtomicBool::new(false),
            warned: AtomicBool::new(false),
            backings: Mutex::new(HashMap::new()),
            recent: Mutex::new(VecDeque::new()),
            ino_locks: std::array::from_fn(|_| Mutex::new(())),
            stats,
            unlogged: AtomicU64::new(0),
            writers: Mutex::new(HashMap::new()),
            notifier: Arc::new(std::sync::OnceLock::new()),
        })
    }

    fn base_idx(&self, ino: u64) -> Option<u32> {
        (ino >= 1 && ino <= self.idx.len() as u64).then(|| (ino - 1) as u32)
    }

    fn parent_name(&self, d: &Dyn, ino: u64) -> Option<(u64, OsString)> {
        if let Some(pn) = d.by_ino.get(&ino) {
            return Some(pn.clone());
        }
        let i = self.base_idx(ino)?;
        if i == 0 {
            return None;
        }
        Some((self.idx.node(i).parent() as u64 + 1, self.idx.name(i).to_owned()))
    }

    fn path_of(&self, d: &Dyn, ino: u64) -> Option<PathBuf> {
        if ino == 1 {
            return Some(PathBuf::new());
        }
        if let Some((p, n)) = d.by_ino.get(&ino) {
            return Some(self.path_of(d, *p)?.join(n));
        }
        self.base_idx(ino).map(|i| self.idx.path(i))
    }

    /// Base node at `path` when its parent directory is not opaque.
    fn base_at(&self, d: &Dyn, ppath: &Path, parent: u64, name: &OsStr) -> Option<u32> {
        if d.opaque.contains(ppath) {
            return None;
        }
        let pi = self.base_idx(parent)?;
        if d.by_ino.contains_key(&parent) {
            return None;
        }
        self.idx.lookup(pi, name)
    }

    /// Resolve `parent/name` in the merged view.
    fn resolve(&self, parent: u64, name: &OsStr) -> Result<Option<(u64, Src)>, Errno> {
        if parent == 1 && name == WORK {
            return Ok(None);
        }
        let (found, base) = {
            let d = self.d.read().unwrap();
            let ppath = self.path_of(&d, parent).ok_or(Errno::ENOENT)?;
            let cpath = ppath.join(name);
            if d.whiteouts.contains(&cpath) {
                return Ok(None);
            }
            let base = self.base_at(&d, &ppath, parent, name);
            let mut found = None;
            if d.upper_dirs.contains(&ppath) {
                match fs::symlink_metadata(self.cfg.upper.join(&cpath)) {
                    Ok(m) => found = Some(m),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(err(e)),
                }
            }
            if found.is_none() {
                return Ok(base.map(|b| (b as u64 + 1, Src::Base(b))));
            }
            if let Some(&ino) = d.by_name.get(&(parent, name.to_owned())) {
                return Ok(Some((ino, Src::Upper(found.unwrap()))));
            }
            (found.unwrap(), base)
        };
        let ino = match base {
            Some(b) => b as u64 + 1,
            None => self.alloc(parent, name),
        };
        Ok(Some((ino, Src::Upper(found))))
    }

    fn alloc(&self, parent: u64, name: &OsStr) -> u64 {
        let mut d = self.d.write().unwrap();
        if let Some(&i) = d.by_name.get(&(parent, name.to_owned())) {
            return i;
        }
        let ino = d.next_ino;
        d.next_ino += 1;
        d.by_ino.insert(ino, (parent, name.to_owned()));
        d.by_name.insert((parent, name.to_owned()), ino);
        ino
    }

    /// A fresh inode for a newly created entry (never a base inode: a base
    /// entry at that path, if any, is whited out).
    fn fresh(&self, parent: u64, name: &OsStr) -> u64 {
        let mut d = self.d.write().unwrap();
        let ino = d.next_ino;
        d.next_ino += 1;
        if let Some(old) = d.by_name.insert((parent, name.to_owned()), ino) {
            d.by_ino.remove(&old);
        }
        d.by_ino.insert(ino, (parent, name.to_owned()));
        ino
    }

    fn lookup_ino(&self, ino: u64) -> Result<(PathBuf, Src), Errno> {
        if ino == 1 {
            return match fs::symlink_metadata(&self.cfg.upper) {
                Ok(m) => Ok((PathBuf::new(), Src::Upper(m))),
                Err(_) => Ok((PathBuf::new(), Src::Base(0))),
            };
        }
        let (pn, path) = {
            let d = self.d.read().unwrap();
            (self.parent_name(&d, ino), self.path_of(&d, ino))
        };
        let ((parent, name), path) = pn.zip(path).ok_or(Errno::ENOENT)?;
        match self.resolve(parent, &name)? {
            Some((i, src)) if i == ino => Ok((path, src)),
            _ => Err(Errno::ENOENT),
        }
    }

    fn base_attr(&self, ino: u64, i: u32) -> FileAttr {
        let n = self.idx.node(i);
        // G5: per-entry mtime; ctime is this index's import time for every
        // entry (M5 risk M1: no hash-cache entry from an older index matches).
        let t = UNIX_EPOCH + Duration::from_nanos(self.idx.mtime_of(i));
        let ct = UNIX_EPOCH + Duration::from_nanos(self.idx.ctime_ns());
        let (kind, perm) = match n.kind() {
            Kind::Dir => (FileType::Directory, 0o755),
            Kind::Symlink => (FileType::Symlink, 0o777),
            Kind::File => {
                let p = if n.exec() { 0o755 } else { 0o644 };
                (FileType::RegularFile, if n.readonly() { p & 0o555 } else { p })
            }
        };
        FileAttr {
            ino: INodeNo(ino),
            size: n.size(),
            blocks: n.size().div_ceil(512),
            atime: t,
            mtime: t,
            ctime: ct,
            crtime: ct,
            kind,
            perm,
            // 1 for directories too: tells find(1) not to use the leaf
            // optimisation (nlink - 2 = number of subdirectories).
            nlink: 1,
            uid: self.cfg.uid,
            gid: self.cfg.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn upper_attr(ino: u64, m: &Metadata) -> FileAttr {
        FileAttr {
            ino: INodeNo(ino),
            size: m.size(),
            // A lazy placeholder has no blocks; report them as if the data
            // were there, so tools that guess sparseness from st_blocks
            // (tar, cp) read it (design F4).
            blocks: if m.is_file() && m.blocks() == 0 {
                m.size().div_ceil(512)
            } else {
                m.blocks()
            },
            atime: ts(m.atime(), m.atime_nsec()),
            mtime: ts(m.mtime(), m.mtime_nsec()),
            ctime: ts(m.ctime(), m.ctime_nsec()),
            crtime: ts(m.ctime(), m.ctime_nsec()),
            kind: ftype(m.file_type()),
            perm: (m.mode() & 0o7777) as u16,
            nlink: if m.is_dir() { 1 } else { m.nlink() as u32 },
            uid: m.uid(),
            gid: m.gid(),
            rdev: m.rdev() as u32,
            blksize: m.blksize() as u32,
            flags: 0,
        }
    }

    fn attr(&self, ino: u64, src: &Src) -> (FileAttr, Duration) {
        match src {
            Src::Base(i) => (self.base_attr(ino, *i), BASE_TTL),
            // Upper directories (the checkout's top is one) are cached like
            // the base: with default_permissions the kernel re-fetches an
            // expired directory's attrs on every path walk through it, which
            // made every check under /rfs/src a GETATTR round trip (V2). A
            // directory's attrs change only by operations through this
            // mount, after which the kernel drops them itself (E3). Upper
            // files stay uncached: passthrough writes change them.
            Src::Upper(m) if m.is_dir() => (Self::upper_attr(ino, m), BASE_TTL),
            // Upper files (M4 design F3): cached like the base, except
            // while a writable handle is open (a write through a shared
            // mmap changes mtime without telling the kernel; release
            // invalidates) and with hard links (rfsd gives each name its own
            // inode number, so a change through one name would leave the
            // other's cached attrs stale). Changes made through the mount
            // update or drop the kernel's copy; changes rfsd makes itself
            // (lazy link, realize) are followed by an invalidation.
            Src::Upper(m) => {
                let cache =
                    !self.cfg.no_file_attr_cache && m.nlink() == 1 && !self.writers.lock().unwrap().contains_key(&ino);
                (Self::upper_attr(ino, m), if cache { BASE_TTL } else { ZERO })
            }
        }
    }

    fn reply_entry(&self, reply: ReplyEntry, ino: u64, src: &Src) {
        let (a, ttl) = self.attr(ino, src);
        reply.entry_with_ttls(&ttl, &BASE_TTL, &a, Generation(0));
    }

    fn journal(&self, tag: u8, p: &Path) {
        let mut rec = vec![tag];
        rec.extend_from_slice(p.as_os_str().as_bytes());
        rec.push(0);
        let mut j = self.journal.lock().unwrap();
        let _ = j.write_all(&rec);
        let _ = j.sync_data();
    }

    /// Where main() puts the session's notifier once mounted.
    pub fn notifier_slot(&self) -> Arc<std::sync::OnceLock<fuser::Notifier>> {
        self.notifier.clone()
    }

    /// Drop the kernel's cached attributes of `ino` (offset -1: attrs only,
    /// no page cache), after a change the kernel did not see.
    fn inval(&self, ino: u64) {
        if let Some(n) = self.notifier.get() {
            let _ = n.inval_inode(INodeNo(ino), -1, 0);
        }
    }

    fn add_writer(&self, ino: u64) {
        *self.writers.lock().unwrap().entry(ino).or_insert(0) += 1;
    }

    fn op(&self, i: usize) -> OpGuard<'_> {
        OpGuard(&self.stats.0[i], std::time::Instant::now())
    }

    fn log_change(&self, req: &Request, op: &str, p: &Path) {
        self.log_change_fh(req, op, p, None)
    }

    fn log_change_fh(&self, req: &Request, op: &str, p: &Path, fh: Option<u64>) {
        // out/ is the build's own output (M4: it lives in rfsd now); the
        // change log is for source-tree writes (M3 decision 3). Counted only,
        // unless --log-out.
        if !self.cfg.log_out && p.starts_with("out") {
            self.unlogged.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let mut line = serde_json::json!({
            "t": SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64(),
            "op": op,
            "path": p.to_string_lossy(),
            "pid": req.pid(),
            "comm": comm(req.pid()),
        });
        if let Some(fh) = fh {
            line["fh"] = fh.into();
        }
        // One write(2) per line, so a reader (the fsmonitor hook) never sees
        // two lines interleaved; it ignores a trailing partial line.
        let mut buf = line.to_string().into_bytes();
        buf.push(b'\n');
        let _ = self.changes.lock().unwrap().write_all(&buf);
    }

    fn check_writable(&self, req: &Request, op: &str, p: &Path) -> Result<(), Errno> {
        if self.cfg.strict_ro {
            self.log_change(req, &format!("refused:{op}"), p);
            return Err(Errno::EROFS);
        }
        self.log_change(req, op, p);
        Ok(())
    }

    fn whiteout(&self, p: &Path) {
        if self.d.write().unwrap().whiteouts.insert(p.to_owned()) {
            self.journal(b'W', p);
        }
    }

    fn unwhiteout(&self, p: &Path) -> bool {
        let had = self.d.write().unwrap().whiteouts.remove(p);
        if had {
            self.journal(b'U', p);
        }
        had
    }

    /// Create the upper directories along `rel` (base directory metadata).
    fn ensure_upper_dir(&self, rel: &Path) -> io::Result<()> {
        if self.d.read().unwrap().upper_dirs.contains(rel) {
            return Ok(());
        }
        let mut cur = PathBuf::new();
        for c in rel.iter() {
            cur.push(c);
            if self.d.read().unwrap().upper_dirs.contains(&cur) {
                continue;
            }
            let full = self.cfg.upper.join(&cur);
            match fs::create_dir(&full) {
                Ok(()) => {
                    lchown(&full, self.cfg.uid, self.cfg.gid)?;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
            self.d.write().unwrap().upper_dirs.insert(cur.clone());
        }
        Ok(())
    }

    fn copy_up(&self, req: &Request, path: &Path, src: &Src) -> Result<(), Errno> {
        let Src::Base(i) = src else { return Ok(()) };
        let n = self.idx.node(*i);
        self.check_writable(req, "copy_up", path)?;
        let parent = path.parent().unwrap_or(Path::new(""));
        self.ensure_upper_dir(parent).map_err(err)?;
        let dest = self.cfg.upper.join(path);
        match n.kind() {
            Kind::Dir => self.ensure_upper_dir(path).map_err(err)?,
            Kind::Symlink => {
                std::os::unix::fs::symlink(self.idx.link(*i), &dest).map_err(err)?;
                lchown(&dest, self.cfg.uid, self.cfg.gid).map_err(err)?;
            }
            Kind::File => {
                let d = self.content(*i).map_err(err)?;
                self.blobs
                    .cas()
                    .materialize(&d, &dest, n.exec(), 0o022, false)
                    .map_err(err)?;
                lchown(&dest, self.cfg.uid, self.cfg.gid).map_err(err)?;
            }
        }
        Ok(())
    }

    /// Path of CAS blob `d` (the output store first, then rfsd's own).
    fn blob_path(&self, d: &rfs_store::Digest) -> Option<PathBuf> {
        self.cfg
            .out_cas
            .iter()
            .chain(std::iter::once(self.blobs.cas()))
            .map(|c| c.path(d))
            .find(|p| p.exists())
    }

    /// Turn the lazy upper file `up` into a real one with the blob's bytes
    /// (or empty, `trunc`), before anything can write to it (design L5,
    /// F2). Keeps mode, owner and times. A file with one link is rebuilt
    /// in the work dir and renamed over the placeholder, so a crash leaves
    /// either the placeholder or the real file; with hard links it is
    /// filled in place to keep them shared.
    fn realize(&self, up: &Path, trunc: bool) -> io::Result<()> {
        let Some(d) = lazy_blob(up) else { return Ok(()) };
        let m = fs::symlink_metadata(up)?;
        // An empty file with the xattr is a link interrupted before its size
        // was set: its content is empty.
        let blob = if trunc || m.size() == 0 {
            None
        } else {
            Some(File::open(
                self.blob_path(&d)
                    .ok_or_else(|| io::Error::from_raw_os_error(libc::EIO))?,
            )?)
        };
        let fill = |f: &File| -> io::Result<()> {
            f.set_len(0)?;
            if let Some(mut b) = blob.as_ref() {
                io::copy(&mut b, &mut &*f)?;
            }
            copy_times(&m, f)
        };
        if m.nlink() == 1 {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let tmp = self
                .cfg
                .upper
                .join(WORK)
                .join(SEQ.fetch_add(1, Ordering::Relaxed).to_string());
            let f = sys_open(&tmp, libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC, m.mode() & 0o7777)?;
            let r = fill(&f)
                .and_then(|()| {
                    fs::set_permissions(&tmp, std::os::unix::fs::PermissionsExt::from_mode(m.mode() & 0o7777))
                })
                .and_then(|()| lchown(&tmp, m.uid(), m.gid()))
                .and_then(|()| fs::rename(&tmp, up));
            if r.is_err() {
                let _ = fs::remove_file(&tmp);
            }
            r
        } else {
            let f = sys_open(up, libc::O_WRONLY, 0)?;
            fill(&f)?;
            let c = cstr(up)?;
            if unsafe { libc::lremovexattr(c.as_ptr(), XATTR_BLOB.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    /// `setxattr(user.rfs.link, digest)` on an empty upper file: make it a
    /// lazy copy of that blob (design L3).
    fn link_blob(&self, req: &Request, ino: u64, v: &[u8]) -> Result<(), Errno> {
        let (path, src) = self.lookup_ino(ino)?;
        let Src::Upper(m) = src else { return Err(Errno::EPERM) };
        let d: [u8; 32] = v.try_into().map_err(|_| Errno::EINVAL)?;
        if !m.is_file() || m.size() != 0 || (req.uid() != 0 && req.uid() != m.uid()) {
            return Err(Errno::EPERM);
        }
        // An open fd could still write to the placeholder behind rfsd's
        // back (passthrough) and make it differ from the blob (design F2).
        if self.files.lock().unwrap().values().any(|o| o.ino == ino) {
            return Err(Errno::EBUSY);
        }
        let d = rfs_store::Digest(d);
        let blob = self.blob_path(&d).ok_or(Errno::ENOENT)?;
        let size = fs::metadata(&blob).map_err(err)?.len();
        self.check_writable(req, "link_blob", &path)?;
        if size == 0 {
            return Ok(());
        }
        let up = self.cfg.upper.join(&path);
        let c = cstr(&up).map_err(err)?;
        if unsafe { libc::lsetxattr(c.as_ptr(), XATTR_BLOB.as_ptr(), d.0.as_ptr().cast(), 32, 0) } != 0 {
            return Err(err(io::Error::last_os_error()));
        }
        // Size last: a crash in between leaves an empty file (a temporary
        // name of rfs-exec) with a stale xattr, which realize/link handle.
        sys_open(&up, libc::O_WRONLY, 0)
            .and_then(|f| f.set_len(size))
            .map_err(err)?;
        self.inval(ino);
        Ok(())
    }

    /// CAS digest of base file `i`'s checked-out content: the Git blob, or
    /// for files converted by `.gitattributes` the bytes import stored.
    fn content(&self, i: u32) -> io::Result<rfs_store::Digest> {
        let n = self.idx.node(i);
        match self.idx.converted(i) {
            Some(d) => {
                let d = rfs_store::Digest(d);
                if !self.blobs.cas().contains(&d) {
                    eprintln!(
                        "rfsd: converted content of {} missing from the CAS; re-import",
                        self.idx.path(i).display()
                    );
                    return Err(io::Error::from_raw_os_error(libc::EIO));
                }
                Ok(d)
            }
            None => self.blobs.ensure(n.proj(), &n.oid()),
        }
    }

    fn new_fh(&self) -> u64 {
        self.next_fh.fetch_add(1, Ordering::Relaxed)
    }

    /// Passthrough backing for inode `ino`. The kernel allows one backing
    /// file per inode at a time (a second, different one fails the open with
    /// EIO), so concurrent opens share it: the CAS blob for a base file, the
    /// upper file opened read-write for an upper one (the kernel applies the
    /// caller's own open mode). Opening a base file for write while a reader
    /// still holds its blob backing fails with EIO (copy-up changes the
    /// backing); builds never do that to sources.
    fn backing(
        &self,
        ino: u64,
        ident: Ident,
        open_file: impl FnOnce() -> io::Result<File>,
        reply_backing: impl FnOnce(&File) -> io::Result<BackingId>,
    ) -> Option<Arc<Backing>> {
        if !self.passthrough.load(Ordering::Relaxed) {
            return None;
        }
        let _shard = self.ino_locks[ino as usize % INO_SHARDS].lock().unwrap();
        if let Some(b) = self.backings.lock().unwrap().get(&ino).and_then(Weak::upgrade) {
            if b.ident == ident {
                return Some(b);
            }
        }
        // Open and register outside the map lock (an HDD open can take
        // seconds); the shard lock keeps this inode's backing unique.
        match open_file().and_then(|f| reply_backing(&f).map(|id| (id, f))) {
            Ok((id, f)) => {
                let b = Arc::new(Backing {
                    id,
                    file: Arc::new(f),
                    ident,
                });
                self.backings.lock().unwrap().insert(ino, Arc::downgrade(&b));
                if self.cfg.backing_cache > 0 {
                    let mut r = self.recent.lock().unwrap();
                    r.push_back(b.clone());
                    while r.len() > self.cfg.backing_cache {
                        r.pop_front();
                    }
                }
                Some(b)
            }
            Err(e) => {
                if !self.warned.swap(true, Ordering::Relaxed) {
                    eprintln!("rfsd: passthrough unavailable ({e}); serving reads through the daemon");
                }
                None
            }
        }
    }

    fn listing(&self, ino: u64) -> Result<Vec<DirEnt>, Errno> {
        let (path, src) = self.lookup_ino(ino)?;
        let mut names: BTreeMap<OsString, (Option<u32>, Option<Metadata>)> = BTreeMap::new();
        let upper_dir = {
            let d = self.d.read().unwrap();
            if let Some(bi) = self
                .base_idx(ino)
                .filter(|_| !d.opaque.contains(&path) && !d.by_ino.contains_key(&ino))
            {
                if self.idx.node(bi).kind() == Kind::Dir {
                    for c in self.idx.children(bi) {
                        let name = self.idx.name(c);
                        if !d.whiteouts.contains(&path.join(name)) {
                            names.insert(name.to_owned(), (Some(c), None));
                        }
                    }
                }
            }
            d.upper_dirs.contains(&path)
        };
        if let Src::Upper(m) = &src {
            if !m.is_dir() {
                return Err(Errno::ENOTDIR);
            }
        }
        if upper_dir {
            for e in fs::read_dir(self.cfg.upper.join(&path)).map_err(err)?.flatten() {
                if ino == 1 && e.file_name() == WORK {
                    continue;
                }
                let m = e.metadata().map_err(err)?;
                names.entry(e.file_name()).or_insert((None, None)).1 = Some(m);
            }
        }
        let mut out = Vec::with_capacity(names.len());
        for (name, (base, up)) in names {
            let (ino, src) = match (base, up) {
                (Some(b), None) => (b as u64 + 1, Src::Base(b)),
                (b, Some(m)) => {
                    let known = self.d.read().unwrap().by_name.get(&(ino, name.clone())).copied();
                    let i = known
                        .or(b.map(|b| b as u64 + 1))
                        .unwrap_or_else(|| self.alloc(ino, &name));
                    (i, Src::Upper(m))
                }
                (None, None) => continue,
            };
            out.push(DirEnt { ino, name, src });
        }
        Ok(out)
    }

    fn kind_of(src: &Src, idx: &Index) -> FileType {
        match src {
            Src::Base(i) => match idx.node(*i).kind() {
                Kind::Dir => FileType::Directory,
                Kind::Symlink => FileType::Symlink,
                Kind::File => FileType::RegularFile,
            },
            Src::Upper(m) => ftype(m.file_type()),
        }
    }

    fn is_dir(&self, src: &Src) -> bool {
        Self::kind_of(src, &self.idx) == FileType::Directory
    }

    fn child_path(&self, parent: u64, name: &OsStr) -> Result<PathBuf, Errno> {
        let d = self.d.read().unwrap();
        Ok(self.path_of(&d, parent).ok_or(Errno::ENOENT)?.join(name))
    }

    fn base_exists(&self, parent: u64, name: &OsStr) -> bool {
        let d = self.d.read().unwrap();
        let Some(ppath) = self.path_of(&d, parent) else {
            return false;
        };
        self.base_at(&d, &ppath, parent, name).is_some()
    }

    fn forget_name(&self, parent: u64, name: &OsStr) {
        let mut d = self.d.write().unwrap();
        if let Some(ino) = d.by_name.remove(&(parent, name.to_owned())) {
            d.by_ino.remove(&ino);
        }
    }

    fn do_unlink(&self, req: &Request, parent: u64, name: &OsStr, dir: bool) -> Result<(), Errno> {
        let cpath = self.child_path(parent, name)?;
        let (ino, src) = self.resolve(parent, name)?.ok_or(Errno::ENOENT)?;
        match (dir, self.is_dir(&src)) {
            (false, true) => return Err(Errno::EISDIR),
            (true, false) => return Err(Errno::ENOTDIR),
            _ => {}
        }
        if dir && !self.listing(ino)?.is_empty() {
            return Err(Errno::from_i32(libc::ENOTEMPTY));
        }
        self.check_writable(req, if dir { "rmdir" } else { "unlink" }, &cpath)?;
        if let Src::Upper(_) = src {
            let up = self.cfg.upper.join(&cpath);
            if dir {
                fs::remove_dir(&up).map_err(err)?;
                let mut d = self.d.write().unwrap();
                d.upper_dirs.remove(&cpath);
                if d.opaque.remove(&cpath) {
                    drop(d);
                    self.journal(b'P', &cpath);
                }
            } else {
                fs::remove_file(&up).map_err(err)?;
            }
        }
        let ppath = cpath.parent().unwrap_or(Path::new("")).to_owned();
        if self.base_exists(parent, name) {
            self.whiteout(&cpath);
            // Only a whiteout leaves the upper directory untouched; removing
            // an upper entry already moved its mtime (E5).
            self.ensure_upper_dir(&ppath).map_err(err)?;
            touch_dir(&self.cfg.upper.join(&ppath));
        }
        self.forget_name(parent, name);
        Ok(())
    }

    /// Common tail of create/mkdir/symlink: whiteout bookkeeping, inode.
    fn created(&self, parent: u64, name: &OsStr, cpath: &Path, is_dir: bool) -> u64 {
        let base_there = self.base_exists(parent, name);
        if self.unwhiteout(cpath) && is_dir && base_there {
            self.d.write().unwrap().opaque.insert(cpath.to_owned());
            self.journal(b'O', cpath);
        }
        if is_dir {
            self.d.write().unwrap().upper_dirs.insert(cpath.to_owned());
        }
        self.fresh(parent, name)
    }

    fn prepare_create(&self, req: &Request, op: &str, parent: u64, name: &OsStr) -> Result<PathBuf, Errno> {
        let cpath = self.child_path(parent, name)?;
        if self.resolve(parent, name)?.is_some() {
            return Err(Errno::EEXIST);
        }
        self.check_writable(req, op, &cpath)?;
        let ppath = cpath.parent().unwrap_or(Path::new("")).to_owned();
        self.ensure_upper_dir(&ppath).map_err(err)?;
        Ok(cpath)
    }
}

fn time_spec(t: Option<TimeOrNow>) -> libc::timespec {
    match t {
        None => libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        Some(TimeOrNow::Now) => libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_NOW,
        },
        Some(TimeOrNow::SpecificTime(t)) => {
            let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
            libc::timespec {
                tv_sec: d.as_secs() as libc::time_t,
                tv_nsec: d.subsec_nanos() as libc::c_long,
            }
        }
    }
}

impl Filesystem for RfsFs {
    fn init(&mut self, _req: &Request, config: &mut KernelConfig) -> io::Result<()> {
        if self.cfg.no_passthrough {
            eprintln!("rfsd: passthrough disabled");
        } else if config.add_capabilities(InitFlags::FUSE_PASSTHROUGH).is_ok() && config.set_max_stack_depth(2).is_ok()
        {
            self.passthrough.store(true, Ordering::Relaxed);
        } else {
            eprintln!("rfsd: kernel has no FUSE passthrough");
        }
        for f in [
            InitFlags::FUSE_DO_READDIRPLUS,
            InitFlags::FUSE_READDIRPLUS_AUTO,
            InitFlags::FUSE_CACHE_SYMLINKS,
            InitFlags::FUSE_PARALLEL_DIROPS,
            InitFlags::FUSE_ATOMIC_O_TRUNC,
            // The kernel then skips its getxattr(security.capability) round
            // trip on every truncate/write and leaves clearing suid/sgid to
            // rfsd (open with O_TRUNC, setattr size: strip_suid).
            InitFlags::FUSE_HANDLE_KILLPRIV_V2,
        ] {
            let _ = config.add_capabilities(f);
        }
        let _ = config.set_max_readahead(1 << 20);
        Ok(())
    }

    fn lookup(&self, _req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let _op = self.op(0);
        match self.resolve(parent.0, name) {
            Ok(Some((ino, src))) => self.reply_entry(reply, ino, &src),
            // Negative entry, cached like base entries: any create of this
            // name goes through this mount, which replaces the dentry.
            Ok(None) => {
                let mut a = self.base_attr(1, 0);
                a.ino = INodeNo(0);
                reply.entry_with_ttls(&ZERO, &BASE_TTL, &a, Generation(0));
            }
            Err(e) => reply.error(e),
        }
    }

    fn getattr(&self, _req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
        let _op = self.op(1);
        if let Some(fh) = fh {
            let open = self.files.lock().unwrap().get(&fh.0).map(|o| (o.base, o.file.clone()));
            if let Some((base, file)) = open {
                // Open upper files: the fd is the truth (also after unlink).
                if let (false, Ok(m)) = (base, file.metadata()) {
                    let (a, _) = self.attr(ino.0, &Src::Upper(m));
                    return reply.attr(&ZERO, &a);
                }
            }
        }
        match self.lookup_ino(ino.0) {
            Ok((_, src)) => {
                let (a, ttl) = self.attr(ino.0, &src);
                reply.attr(&ttl, &a)
            }
            Err(e) => reply.error(e),
        }
    }

    fn setattr(
        &self,
        req: &Request,
        ino: INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<TimeOrNow>,
        mtime: Option<TimeOrNow>,
        _ctime: Option<SystemTime>,
        fh: Option<FileHandle>,
        _crtime: Option<SystemTime>,
        _chgtime: Option<SystemTime>,
        _bkuptime: Option<SystemTime>,
        _flags: Option<fuser::BsdFileFlags>,
        reply: ReplyAttr,
    ) {
        let _op = self.op(2);
        let r = (|| -> Result<(FileAttr, Duration), Errno> {
            let (path, src) = self.lookup_ino(ino.0)?;
            if mode.is_none() && uid.is_none() && gid.is_none() && size.is_none() && atime.is_none() && mtime.is_none()
            {
                return Ok(self.attr(ino.0, &src));
            }
            self.copy_up(req, &path, &src)?;
            if let Src::Upper(_) = src {
                self.check_writable(req, "setattr", &path)?;
            }
            let up = self.cfg.upper.join(&path);
            if let Some(m) = mode {
                fs::set_permissions(&up, std::os::unix::fs::PermissionsExt::from_mode(m & 0o7777)).map_err(err)?;
            }
            if uid.is_some() || gid.is_some() {
                std::os::unix::fs::lchown(&up, uid, gid).map_err(err)?;
            }
            if let Some(sz) = size {
                if let Src::Upper(_) = src {
                    self.realize(&up, sz == 0).map_err(err)?;
                }
                let fh_file = fh.and_then(|fh| self.files.lock().unwrap().get(&fh.0).map(|o| o.file.clone()));
                let via_fh = fh_file.map(|f| f.set_len(sz));
                match via_fh {
                    Some(r) => r.map_err(err)?,
                    None => sys_open(&up, libc::O_WRONLY, 0)
                        .and_then(|f| f.set_len(sz))
                        .map_err(err)?,
                }
                if mode.is_none() {
                    strip_suid(&up).map_err(err)?;
                }
            }
            if atime.is_some() || mtime.is_some() {
                let t = [time_spec(atime), time_spec(mtime)];
                let c = cstr(&up).map_err(err)?;
                if unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), t.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
                    return Err(err(io::Error::last_os_error()));
                }
            }
            let m = fs::symlink_metadata(&up).map_err(err)?;
            Ok(self.attr(ino.0, &Src::Upper(m)))
        })();
        match r {
            Ok((a, ttl)) => reply.attr(&ttl, &a),
            Err(e) => reply.error(e),
        }
    }

    fn readlink(&self, _req: &Request, ino: INodeNo, reply: ReplyData) {
        let _op = self.op(3);
        match self.lookup_ino(ino.0) {
            Ok((_, Src::Base(i))) if self.idx.node(i).kind() == Kind::Symlink => {
                reply.data(self.idx.link(i).as_bytes())
            }
            Ok((p, Src::Upper(m))) if m.file_type().is_symlink() => match fs::read_link(self.cfg.upper.join(p)) {
                Ok(t) => reply.data(t.as_os_str().as_bytes()),
                Err(e) => reply.error(err(e)),
            },
            Ok(_) => reply.error(Errno::EINVAL),
            Err(e) => reply.error(e),
        }
    }

    /// Regular files, FIFOs and sockets (Soong's `out/.ninja_fifo`); no
    /// device nodes.
    fn mknod(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        _rdev: u32,
        reply: ReplyEntry,
    ) {
        let _op = self.op(4);
        let r = (|| -> Result<(u64, Src), Errno> {
            let fmt = mode & libc::S_IFMT;
            if ![libc::S_IFREG, libc::S_IFIFO, libc::S_IFSOCK].contains(&fmt) {
                return Err(Errno::EPERM);
            }
            let cpath = self.prepare_create(req, "mknod", parent.0, name)?;
            let up = self.cfg.upper.join(&cpath);
            let c = cstr(&up).map_err(err)?;
            if unsafe { libc::mknod(c.as_ptr(), fmt | (mode & !umask & 0o7777), 0) } != 0 {
                return Err(err(io::Error::last_os_error()));
            }
            fs::set_permissions(
                &up,
                std::os::unix::fs::PermissionsExt::from_mode(mode & !umask & 0o7777),
            )
            .map_err(err)?;
            lchown(&up, req.uid(), req.gid()).map_err(err)?;
            let ino = self.created(parent.0, name, &cpath, false);
            Ok((ino, Src::Upper(fs::symlink_metadata(&up).map_err(err)?)))
        })();
        match r {
            Ok((ino, src)) => self.reply_entry(reply, ino, &src),
            Err(e) => reply.error(e),
        }
    }

    fn mkdir(&self, req: &Request, parent: INodeNo, name: &OsStr, mode: u32, umask: u32, reply: ReplyEntry) {
        let _op = self.op(5);
        let r = (|| -> Result<(u64, Src), Errno> {
            let cpath = self.prepare_create(req, "mkdir", parent.0, name)?;
            let up = self.cfg.upper.join(&cpath);
            fs::create_dir(&up).map_err(err)?;
            fs::set_permissions(
                &up,
                std::os::unix::fs::PermissionsExt::from_mode(mode & !umask & 0o7777),
            )
            .map_err(err)?;
            lchown(&up, req.uid(), req.gid()).map_err(err)?;
            let ino = self.created(parent.0, name, &cpath, true);
            Ok((ino, Src::Upper(fs::symlink_metadata(&up).map_err(err)?)))
        })();
        match r {
            Ok((ino, src)) => self.reply_entry(reply, ino, &src),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let _op = self.op(6);
        match self.do_unlink(req, parent.0, name, false) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEmpty) {
        let _op = self.op(7);
        match self.do_unlink(req, parent.0, name, true) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn symlink(&self, req: &Request, parent: INodeNo, link_name: &OsStr, target: &Path, reply: ReplyEntry) {
        let _op = self.op(8);
        let r = (|| -> Result<(u64, Src), Errno> {
            let cpath = self.prepare_create(req, "symlink", parent.0, link_name)?;
            let up = self.cfg.upper.join(&cpath);
            std::os::unix::fs::symlink(target, &up).map_err(err)?;
            lchown(&up, req.uid(), req.gid()).map_err(err)?;
            let ino = self.created(parent.0, link_name, &cpath, false);
            Ok((ino, Src::Upper(fs::symlink_metadata(&up).map_err(err)?)))
        })();
        match r {
            Ok((ino, src)) => self.reply_entry(reply, ino, &src),
            Err(e) => reply.error(e),
        }
    }

    fn rename(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        newparent: INodeNo,
        newname: &OsStr,
        flags: RenameFlags,
        reply: ReplyEmpty,
    ) {
        let _op = self.op(9);
        let r = (|| -> Result<(), Errno> {
            if flags.contains(RenameFlags::RENAME_EXCHANGE) || flags.contains(RenameFlags::RENAME_WHITEOUT) {
                return Err(Errno::EINVAL);
            }
            let spath = self.child_path(parent.0, name)?;
            let dpath = self.child_path(newparent.0, newname)?;
            let (sino, ssrc) = self.resolve(parent.0, name)?.ok_or(Errno::ENOENT)?;
            let dst = self.resolve(newparent.0, newname)?;
            if spath == dpath {
                return Ok(());
            }
            if let Some((dino, dsrc)) = &dst {
                if flags.contains(RenameFlags::RENAME_NOREPLACE) {
                    return Err(Errno::EEXIST);
                }
                match (self.is_dir(&ssrc), self.is_dir(dsrc)) {
                    (false, true) => return Err(Errno::EISDIR),
                    (true, false) => return Err(Errno::ENOTDIR),
                    (true, true) => {
                        if !self.listing(*dino)?.is_empty() {
                            return Err(Errno::from_i32(libc::ENOTEMPTY));
                        }
                        if self.base_exists(newparent.0, newname) {
                            return Err(Errno::EXDEV);
                        }
                    }
                    _ => {}
                }
            }
            let sbase = self.base_exists(parent.0, name);
            if self.is_dir(&ssrc) && sbase {
                return Err(Errno::EXDEV);
            }
            self.check_writable(req, "rename", &spath)?;
            self.log_change(req, "rename_to", &dpath);
            self.copy_up(req, &spath, &ssrc)?;
            let dparent = dpath.parent().unwrap_or(Path::new("")).to_owned();
            self.ensure_upper_dir(&dparent).map_err(err)?;
            fs::rename(self.cfg.upper.join(&spath), self.cfg.upper.join(&dpath)).map_err(err)?;
            if sbase {
                self.whiteout(&spath);
            }
            self.unwhiteout(&dpath);
            {
                let mut d = self.d.write().unwrap();
                if self.is_dir(&ssrc) {
                    let moved: Vec<PathBuf> = d.upper_dirs.iter().filter(|p| p.starts_with(&spath)).cloned().collect();
                    for p in moved {
                        d.upper_dirs.remove(&p);
                        d.upper_dirs.insert(dpath.join(p.strip_prefix(&spath).unwrap()));
                    }
                }
                d.by_name.remove(&(parent.0, name.to_owned()));
                if let Some((dino, _)) = dst {
                    d.by_ino.remove(&dino);
                }
                d.by_name.insert((newparent.0, newname.to_owned()), sino);
                d.by_ino.insert(sino, (newparent.0, newname.to_owned()));
            }
            if sbase {
                touch_dir(&self.cfg.upper.join(spath.parent().unwrap_or(Path::new(""))));
            }
            Ok(())
        })();
        match r {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    /// Hard links (M4: actions in `out/` make them). A base file is copied
    /// up first. Each name gets its own inode number in rfsd (inodes are
    /// per path), but both share the upper file: content, size, mode and
    /// lazy state stay common; `st_ino` differs.
    fn link(&self, req: &Request, ino: INodeNo, newparent: INodeNo, newname: &OsStr, reply: ReplyEntry) {
        let _op = self.op(10);
        let r = (|| -> Result<(u64, Src), Errno> {
            let (spath, ssrc) = self.lookup_ino(ino.0)?;
            if self.is_dir(&ssrc) {
                return Err(Errno::EPERM);
            }
            let cpath = self.prepare_create(req, "link", newparent.0, newname)?;
            self.copy_up(req, &spath, &ssrc)?;
            let up = self.cfg.upper.join(&cpath);
            fs::hard_link(self.cfg.upper.join(&spath), &up).map_err(err)?;
            let new = self.created(newparent.0, newname, &cpath, false);
            // The source's nlink changed: from now on neither name is cached.
            self.inval(ino.0);
            Ok((new, Src::Upper(fs::symlink_metadata(&up).map_err(err)?)))
        })();
        match r {
            Ok((ino, src)) => self.reply_entry(reply, ino, &src),
            Err(e) => reply.error(e),
        }
    }

    fn open(&self, req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        let _op = self.op(11);
        let f = flags.0;
        let write = f & libc::O_ACCMODE != libc::O_RDONLY || f & libc::O_TRUNC != 0;
        // (own fd for a write open, path the backing reads, blob?, keep
        // cache, upper file's (dev, ino) from the lookup's stat)
        let mut wpath = None;
        let r = (|| -> Result<OpenPlan, Errno> {
            let (path, src) = self.lookup_ino(ino.0)?;
            let up = self.cfg.upper.join(&path);
            if write {
                wpath = Some(path.clone());
                self.copy_up(req, &path, &src)?;
                if let Src::Upper(_) = src {
                    self.check_writable(req, "open_write", &path)?;
                    self.realize(&up, f & libc::O_TRUNC != 0).map_err(err)?;
                }
                let keep = f & !(libc::O_CREAT | libc::O_EXCL | libc::O_NOCTTY);
                let file = sys_open(&up, keep, 0).map_err(err)?;
                if f & libc::O_TRUNC != 0 {
                    strip_suid(&up).map_err(err)?;
                }
                return Ok((Some(file), up, false, false, None));
            }
            match src {
                Src::Upper(m) => {
                    if let Some(d) = lazy_of(&up, &m) {
                        // Served from the blob, like a base file, but never
                        // FOPEN_KEEP_CACHE: the inode can become real.
                        let blob = self.blob_path(&d).ok_or(Errno::EIO)?;
                        return Ok((None, blob, true, false, None));
                    }
                    Ok((None, up, false, false, Some(Ident::Upper(m.dev(), m.ino()))))
                }
                Src::Base(i) => {
                    let n = self.idx.node(i);
                    if n.kind() != Kind::File {
                        return Err(Errno::EISDIR);
                    }
                    let d = self.content(i).map_err(err)?;
                    Ok((None, self.blobs.cas().path(&d), true, true, None))
                }
            }
        })();
        let (own, bpath, base, keep, upper_ident) = match r {
            Ok(v) => v,
            Err(e) => return reply.error(e),
        };
        let open_backing_file = |p: &Path, blob: bool| {
            if blob {
                File::open(p)
            } else {
                sys_open(p, libc::O_RDWR, 0).or_else(|_| sys_open(p, libc::O_RDONLY, 0))
            }
        };
        // Identity of what the backing reads: a blob, or the upper file
        // as it is now (stat by path; for a write open, the file just
        // opened, after any realize).
        let ident = match (base, upper_ident, &own) {
            (true, _, _) => Ok(Ident::Blob(bpath.clone())),
            (false, Some(i), _) => Ok(i),
            (false, None, Some(file)) => file.metadata().map(|m| Ident::Upper(m.dev(), m.ino())),
            (false, None, None) => fs::metadata(&bpath).map(|m| Ident::Upper(m.dev(), m.ino())),
        };
        let b = match ident {
            Ok(ident) => self.backing(
                ino.0,
                ident,
                || open_backing_file(&bpath, base),
                |f| reply.open_backing(f),
            ),
            Err(_) => None,
        };
        // The daemon's own fd: the write open's, else the backing's, else
        // (no passthrough) a fresh read-only one.
        let file = match (own, &b) {
            (Some(file), _) => Arc::new(file),
            (None, Some(b)) => b.file.clone(),
            (None, None) => match File::open(&bpath) {
                Ok(file) => Arc::new(file),
                Err(e) => return reply.error(err(e)),
            },
        };
        let fh = self.new_fh();
        if write {
            // Before the reply: from here on attrs are served
            // uncached, and what the kernel held is dropped.
            self.add_writer(ino.0);
            self.inval(ino.0);
            if let Some(p) = &wpath {
                self.log_change_fh(req, "wopen", p, Some(fh));
            }
        }
        let flags = if keep && b.is_none() {
            FopenFlags::FOPEN_KEEP_CACHE
        } else {
            FopenFlags::empty()
        };
        self.files.lock().unwrap().insert(
            fh,
            Open {
                ino: ino.0,
                writer: write,
                file,
                base,
                _backing: b.clone(),
                wpath: wpath.filter(|_| write),
            },
        );
        match b {
            Some(b) => reply.opened_passthrough(FileHandle(fh), flags, &b.id),
            None => reply.opened(FileHandle(fh), flags),
        }
    }

    fn read(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _flags: OpenFlags,
        _lock: Option<LockOwner>,
        reply: ReplyData,
    ) {
        let _op = self.op(12);
        let Some(file) = self.files.lock().unwrap().get(&fh.0).map(|o| o.file.clone()) else {
            return reply.error(Errno::EBADF);
        };
        let mut buf = vec![0u8; size as usize];
        let mut n = 0;
        while n < buf.len() {
            match file.read_at(&mut buf[n..], offset + n as u64) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) => return reply.error(err(e)),
            }
        }
        reply.data(&buf[..n]);
    }

    fn write(
        &self,
        _req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _wf: WriteFlags,
        _flags: OpenFlags,
        _lock: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        let _op = self.op(13);
        let Some(file) = self.files.lock().unwrap().get(&fh.0).map(|o| o.file.clone()) else {
            return reply.error(Errno::EBADF);
        };
        match file.write_all_at(data, offset) {
            Ok(()) => reply.written(data.len() as u32),
            Err(e) => reply.error(err(e)),
        }
    }

    /// ENOSYS on the first call makes the kernel stop sending FLUSH, which
    /// was a round trip on every close() (M4 W2: Ninja closes several
    /// out/ files per edge). rfsd has no locks or write-back to flush.
    fn flush(&self, _req: &Request, _ino: INodeNo, _fh: FileHandle, _lock: LockOwner, reply: ReplyEmpty) {
        let _op = self.op(14);
        reply.error(Errno::ENOSYS);
    }

    fn release(
        &self,
        req: &Request,
        _ino: INodeNo,
        fh: FileHandle,
        _flags: OpenFlags,
        _lock: Option<LockOwner>,
        _flush: bool,
        reply: ReplyEmpty,
    ) {
        let _op = self.op(15);
        let o = self.files.lock().unwrap().remove(&fh.0);
        if let Some(o) = o.filter(|o| o.writer) {
            if let Some(p) = &o.wpath {
                self.log_change_fh(req, "wclose", p, Some(fh.0));
            }
            let last = {
                let mut w = self.writers.lock().unwrap();
                let n = w.get_mut(&o.ino).map(|n| {
                    *n -= 1;
                    *n
                });
                if n == Some(0) {
                    w.remove(&o.ino);
                }
                n == Some(0)
            };
            if last {
                // Writes through a shared mmap may have moved mtime.
                self.inval(o.ino);
            }
        }
        reply.ok();
    }

    fn fsync(&self, _req: &Request, _ino: INodeNo, fh: FileHandle, datasync: bool, reply: ReplyEmpty) {
        let _op = self.op(16);
        // Not under the `files` lock: an fsync on the HDD takes ~140 ms
        // and every open and release needs that lock (M4 W4).
        let file = self.files.lock().unwrap().get(&fh.0).map(|o| o.file.clone());
        let r = match file {
            Some(f) if datasync => f.sync_data(),
            Some(f) => f.sync_all(),
            None => Ok(()),
        };
        match r {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(err(e)),
        }
    }

    fn opendir(&self, _req: &Request, ino: INodeNo, _flags: OpenFlags, reply: ReplyOpen) {
        let _op = self.op(17);
        match self.listing(ino.0) {
            Ok(l) => {
                let fh = self.new_fh();
                self.dirs.lock().unwrap().insert(fh, l);
                reply.opened(
                    FileHandle(fh),
                    FopenFlags::FOPEN_CACHE_DIR | FopenFlags::FOPEN_KEEP_CACHE,
                );
            }
            Err(e) => reply.error(e),
        }
    }

    fn readdir(&self, _req: &Request, ino: INodeNo, fh: FileHandle, offset: u64, mut reply: ReplyDirectory) {
        let _op = self.op(18);
        let dirs = self.dirs.lock().unwrap();
        let Some(l) = dirs.get(&fh.0) else {
            return reply.error(Errno::EBADF);
        };
        let parent = {
            let d = self.d.read().unwrap();
            self.parent_name(&d, ino.0).map(|p| p.0).unwrap_or(1)
        };
        let mut i = offset as usize;
        while i < l.len() + 2 {
            let full = match i {
                0 => reply.add(ino, 1, FileType::Directory, "."),
                1 => reply.add(INodeNo(parent), 2, FileType::Directory, ".."),
                _ => {
                    let e = &l[i - 2];
                    reply.add(INodeNo(e.ino), i as u64 + 1, Self::kind_of(&e.src, &self.idx), &e.name)
                }
            };
            if full {
                break;
            }
            i += 1;
        }
        reply.ok();
    }

    fn readdirplus(&self, _req: &Request, ino: INodeNo, fh: FileHandle, offset: u64, mut reply: ReplyDirectoryPlus) {
        let _op = self.op(19);
        let dirs = self.dirs.lock().unwrap();
        let Some(l) = dirs.get(&fh.0) else {
            return reply.error(Errno::EBADF);
        };
        let mut i = offset as usize;
        // "." and ".." carry no attributes worth caching; the kernel skips
        // lookup accounting for them.
        while i < l.len() + 2 {
            let full = if i < 2 {
                let (a, _) = self.attr(ino.0, &Src::Base(0));
                let mut a = a;
                a.ino = ino;
                reply.add(
                    ino,
                    i as u64 + 1,
                    if i == 0 { "." } else { ".." },
                    &ZERO,
                    &a,
                    Generation(0),
                )
            } else {
                let e = &l[i - 2];
                let (a, ttl) = self.attr(e.ino, &e.src);
                reply.add(INodeNo(e.ino), i as u64 + 1, &e.name, &ttl, &a, Generation(0))
            };
            if full {
                break;
            }
            i += 1;
        }
        reply.ok();
    }

    fn releasedir(&self, _req: &Request, _ino: INodeNo, fh: FileHandle, _flags: OpenFlags, reply: ReplyEmpty) {
        let _op = self.op(20);
        self.dirs.lock().unwrap().remove(&fh.0);
        reply.ok();
    }

    fn statfs(&self, _req: &Request, _ino: INodeNo, reply: ReplyStatfs) {
        let _op = self.op(21);
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        let c = match cstr(&self.cfg.upper) {
            Ok(c) => c,
            Err(e) => return reply.error(err(e)),
        };
        if unsafe { libc::statvfs(c.as_ptr(), &mut s) } != 0 {
            return reply.error(err(io::Error::last_os_error()));
        }
        reply.statfs(
            s.f_blocks,
            s.f_bfree,
            s.f_bavail,
            s.f_files.max(self.idx.len() as u64),
            s.f_ffree,
            s.f_bsize as u32,
            255,
            s.f_frsize as u32,
        );
    }

    fn setxattr(&self, req: &Request, ino: INodeNo, n: &OsStr, v: &[u8], _f: i32, _p: u32, reply: ReplyEmpty) {
        let _op = self.op(22);
        if n != XATTR_LINK {
            return reply.error(Errno::from_i32(libc::ENOTSUP));
        }
        match self.link_blob(req, ino.0, v) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn getxattr(&self, _req: &Request, ino: INodeNo, name: &OsStr, size: u32, reply: ReplyXattr) {
        let _op = self.op(23);
        if name != XATTR_HASH {
            return reply.error(Errno::from_i32(libc::ENODATA));
        }
        let r = match self.lookup_ino(ino.0) {
            Ok((_, Src::Base(i))) if self.idx.node(i).kind() == Kind::File => {
                let n = self.idx.node(i);
                match self.idx.converted(i) {
                    Some(d) => Ok(rfs_store::Digest(d)),
                    None => self.blobs.hash(n.proj(), &n.oid()).map_err(err),
                }
            }
            Ok((p, Src::Upper(m))) => lazy_of(&self.cfg.upper.join(p), &m).ok_or(Errno::from_i32(libc::ENODATA)),
            Ok(_) => Err(Errno::from_i32(libc::ENODATA)),
            Err(e) => Err(e),
        };
        match r {
            Ok(_) if size == 0 => reply.size(32),
            Ok(_) if size < 32 => reply.error(Errno::from_i32(libc::ERANGE)),
            Ok(d) => reply.data(&d.0),
            Err(e) => reply.error(e),
        }
    }

    fn listxattr(&self, _req: &Request, _ino: INodeNo, size: u32, reply: ReplyXattr) {
        let _op = self.op(24);
        // The hash attribute is deliberately not listed, so `cp -a` and
        // tar don't copy it onto files outside replayfs.
        if size == 0 {
            reply.size(0)
        } else {
            reply.data(&[])
        }
    }

    fn removexattr(&self, _req: &Request, _ino: INodeNo, _name: &OsStr, reply: ReplyEmpty) {
        let _op = self.op(25);
        reply.error(Errno::from_i32(libc::ENODATA));
    }

    fn create(
        &self,
        req: &Request,
        parent: INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        flags: i32,
        reply: ReplyCreate,
    ) {
        let _op = self.op(26);
        let mut wpath = None;
        let r = (|| -> Result<(u64, File, Metadata, PathBuf), Errno> {
            let cpath = self.prepare_create(req, "create", parent.0, name)?;
            wpath = Some(cpath.clone());
            let up = self.cfg.upper.join(&cpath);
            let file = sys_open(&up, (flags & !libc::O_NOCTTY) | libc::O_CREAT, mode & !umask & 0o7777).map_err(err)?;
            lchown(&up, req.uid(), req.gid()).map_err(err)?;
            let ino = self.created(parent.0, name, &cpath, false);
            let m = file.metadata().map_err(err)?;
            Ok((ino, file, m, up))
        })();
        match r {
            Ok((ino, file, m, up)) => {
                let fh = self.new_fh();
                let writer = flags & libc::O_ACCMODE != libc::O_RDONLY || flags & libc::O_TRUNC != 0;
                if writer {
                    self.add_writer(ino);
                    if let Some(p) = &wpath {
                        self.log_change_fh(req, "wopen", p, Some(fh));
                    }
                }
                let b = self.backing(
                    ino,
                    Ident::Upper(m.dev(), m.ino()),
                    || sys_open(&up, libc::O_RDWR, 0).or_else(|_| sys_open(&up, libc::O_RDONLY, 0)),
                    |f| reply.open_backing(f),
                );
                self.files.lock().unwrap().insert(
                    fh,
                    Open {
                        ino,
                        writer,
                        file: Arc::new(file),
                        base: false,
                        _backing: b.clone(),
                        wpath: wpath.filter(|_| writer),
                    },
                );
                let a = Self::upper_attr(ino, &m);
                match b {
                    Some(b) => {
                        reply.created_passthrough(&ZERO, &a, Generation(0), FileHandle(fh), FopenFlags::empty(), &b.id)
                    }
                    None => reply.created(&ZERO, &a, Generation(0), FileHandle(fh), FopenFlags::empty()),
                }
            }
            Err(e) => reply.error(e),
        }
    }
}
