//! Stat-keyed file hash cache: `(dev, ino, size, mtime_ns, ctime_ns) -> BLAKE3`.
//!
//! Plan section 3.4 wants input checks to be cheap. Without this cache every
//! lookup would rehash cc1, libc and every header.
//!
//! Replay-divergence risk (racy-clean, as in Git's index): Linux ctime has
//! jiffy granularity on most filesystems, so a file rewritten with the same
//! size within one tick keeps the same key. We only cache a hash when the
//! file's ctime is at least [`MIN_AGE`] old at hashing time, so a later rewrite
//! always produces a newer ctime and therefore a different key.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use std::sync::{Arc, OnceLock};

use crate::hashindex::{Index, Key, DEFAULT_SLOTS};
use crate::Digest;

pub const MIN_AGE: Duration = Duration::from_secs(2);

/// Per-process counters for the replay profile (M1+ P1). `rfs-exec` runs one
/// action per process, so these are per-action.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// `hash_file` calls answered from the cache.
    pub hits: u64,
    /// `hash_file` calls that read the file.
    pub misses: u64,
    /// Bytes read to hash files on a miss.
    pub hashed_bytes: u64,
    /// Time spent reading and hashing on a miss.
    pub hash_ns: u64,
    /// Time spent on stat + cache-entry lookup (hits and misses).
    pub lookup_ns: u64,
    /// Entries written by `seed`.
    pub seeded: u64,
    /// Misses answered by rfsd's `user.rfs.blake3` (M3: base files of a
    /// virtual checkout, from their Git OID) instead of reading content.
    pub oid: u64,
}

static HITS: AtomicU64 = AtomicU64::new(0);
static MISSES: AtomicU64 = AtomicU64::new(0);
static HASHED_BYTES: AtomicU64 = AtomicU64::new(0);
static HASH_NS: AtomicU64 = AtomicU64::new(0);
static LOOKUP_NS: AtomicU64 = AtomicU64::new(0);
static SEEDED: AtomicU64 = AtomicU64::new(0);
static OID: AtomicU64 = AtomicU64::new(0);

pub fn counters() -> Counters {
    Counters {
        hits: HITS.load(Ordering::Relaxed),
        misses: MISSES.load(Ordering::Relaxed),
        hashed_bytes: HASHED_BYTES.load(Ordering::Relaxed),
        hash_ns: HASH_NS.load(Ordering::Relaxed),
        lookup_ns: LOOKUP_NS.load(Ordering::Relaxed),
        seeded: SEEDED.load(Ordering::Relaxed),
        oid: OID.load(Ordering::Relaxed),
    }
}

impl std::ops::Sub for Counters {
    type Output = Counters;
    fn sub(self, o: Counters) -> Counters {
        Counters {
            hits: self.hits - o.hits,
            misses: self.misses - o.misses,
            hashed_bytes: self.hashed_bytes - o.hashed_bytes,
            hash_ns: self.hash_ns - o.hash_ns,
            lookup_ns: self.lookup_ns - o.lookup_ns,
            seeded: self.seeded - o.seeded,
            oid: self.oid - o.oid,
        }
    }
}

fn ns(t: Instant) -> u64 {
    t.elapsed().as_nanos() as u64
}

/// Current value of the clock the kernel stamps inode times from.
fn coarse_now() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_REALTIME_COARSE, &mut ts) };
    Duration::new(ts.tv_sec.max(0) as u64, ts.tv_nsec.max(0) as u32)
}

fn ctime_of(m: &fs::Metadata) -> Duration {
    Duration::new(m.ctime().max(0) as u64, m.ctime_nsec().max(0) as u32)
}

/// Lookups go to the shared table ([`crate::hashindex`], M1+); entries of
/// the old one-file-per-entry layout under `dir` are still read on a table
/// miss and copied into the table, so an existing store keeps its cache.
#[derive(Clone)]
pub struct HashCache {
    dir: Option<PathBuf>,
    index: Arc<OnceLock<Option<Index>>>,
}

impl std::fmt::Debug for HashCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashCache").field("dir", &self.dir).finish()
    }
}

fn index_key(hex: &str) -> Option<Key> {
    let d = Digest::from_hex(hex)?;
    d.0[..16].try_into().ok()
}

fn stat_key(m: &fs::Metadata) -> String {
    let k = format!(
        "{}:{}:{}:{}.{}:{}.{}",
        m.dev(),
        m.ino(),
        m.size(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec()
    );
    Digest::of(k.as_bytes()).to_hex()
}

fn ctime_old_enough(m: &fs::Metadata) -> bool {
    let ctime = UNIX_EPOCH + Duration::new(m.ctime().max(0) as u64, m.ctime_nsec().max(0) as u32);
    match SystemTime::now().duration_since(ctime) {
        Ok(age) => age >= MIN_AGE,
        Err(_) => false, // ctime in the future: never trust it
    }
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Write `bytes` to `dest` atomically (temp file in the same directory, then
/// rename). Concurrent writers of identical content are harmless.
pub(crate) fn atomic_write(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = dest.parent().expect("dest has a parent");
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".tmp.{}.{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, dest).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

impl HashCache {
    pub fn new(dir: PathBuf) -> HashCache {
        HashCache {
            dir: Some(dir),
            index: Arc::default(),
        }
    }

    pub fn disabled() -> HashCache {
        HashCache {
            dir: None,
            index: Arc::default(),
        }
    }

    /// `<store>/hashindex`, opened on first use. If it can't be opened, the
    /// cache falls back to per-file entries.
    fn index(&self) -> Option<&Index> {
        let dir = self.dir.as_ref()?;
        self.index
            .get_or_init(|| {
                Index::open(dir.with_file_name("hashindex"), DEFAULT_SLOTS)
                    .inspect_err(|e| eprintln!("rfs: hash index unavailable, using per-file cache: {e}"))
                    .ok()
            })
            .as_ref()
    }

    fn entry(&self, key: &str) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join(&key[..2]).join(&key[2..]))
    }

    fn get(&self, key: &str) -> Option<Digest> {
        let ik = index_key(key)?;
        if let Some(i) = self.index() {
            if let Some(d) = i.get(&ik) {
                return Some(Digest(d));
            }
        }
        let s = fs::read_to_string(self.entry(key)?).ok()?;
        let d = Digest::from_hex(s.trim())?;
        if let Some(i) = self.index() {
            i.put(&ik, &d.0);
        }
        Some(d)
    }

    fn put(&self, key: &str, d: &Digest) -> bool {
        match (self.index(), index_key(key)) {
            (Some(i), Some(ik)) => {
                i.put(&ik, &d.0);
                true
            }
            _ => self
                .entry(key)
                .is_some_and(|e| atomic_write(&e, d.to_hex().as_bytes()).is_ok()),
        }
    }

    /// Hash the content of a regular file (symlinks followed).
    pub fn hash_file(&self, path: &Path) -> std::io::Result<Digest> {
        let t = Instant::now();
        let before = fs::metadata(path)?;
        let key = stat_key(&before);
        if let Some(d) = self.get(&key) {
            LOOKUP_NS.fetch_add(ns(t), Ordering::Relaxed);
            HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(d);
        }
        LOOKUP_NS.fetch_add(ns(t), Ordering::Relaxed);
        let t = Instant::now();
        let d = match rfsd_hash(path) {
            Some(d) => {
                OID.fetch_add(1, Ordering::Relaxed);
                d
            }
            None => {
                let d = Digest::of_file(path)?;
                HASHED_BYTES.fetch_add(before.size(), Ordering::Relaxed);
                d
            }
        };
        HASH_NS.fetch_add(ns(t), Ordering::Relaxed);
        MISSES.fetch_add(1, Ordering::Relaxed);
        if self.dir.is_some() {
            // Only cache if nothing changed while hashing and the file is not
            // racily new.
            if let Ok(after) = fs::metadata(path) {
                if stat_key(&after) == key && ctime_old_enough(&after) {
                    self.put(&key, &d);
                }
            }
        }
        Ok(d)
    }

    /// Hash-cache seeding (plan risk 8): record that the regular file at
    /// `path`, just renamed into place with content `d` (a CAS blob, so the
    /// content is known without reading it), has that hash. Keyed on its
    /// final stat. Returns the file's ctime if an entry was written.
    ///
    /// Not seeded: files whose ctime has no sub-second part (a filesystem with
    /// 1 s or 2 s timestamps, where a same-size rewrite keeps the key for too
    /// long). The caller must call [`wait_past`] with the largest returned
    /// ctime before anything that depends on the file can run; see there.
    pub fn seed(&self, path: &Path, d: &Digest) -> Option<Duration> {
        let m = fs::symlink_metadata(path).ok()?;
        if !m.is_file() || m.ctime_nsec() == 0 {
            return None;
        }
        if !self.put(&stat_key(&m), d) {
            return None;
        }
        SEEDED.fetch_add(1, Ordering::Relaxed);
        Some(ctime_of(&m))
    }
}

const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;

/// M3: the content hash of a base file of an rfsd checkout, answered by the
/// daemon from the file's Git OID (`user.rfs.blake3`), without reading the
/// content. Only trusted on a FUSE filesystem, so a stray xattr on a real
/// file can't stand in for its content. `None`: read the content instead.
///
/// Replay-divergence risk: rfsd computes the value from the bytes Git holds
/// for that OID, the same bytes it serves on open (design E1).
fn rfsd_hash(path: &Path) -> Option<Digest> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut sf) } != 0 || sf.f_type as i64 != FUSE_SUPER_MAGIC {
        return None;
    }
    let mut v = [0u8; 32];
    let n = unsafe { libc::getxattr(c.as_ptr(), c"user.rfs.blake3".as_ptr(), v.as_mut_ptr().cast(), v.len()) };
    (n == 32).then_some(Digest(v))
}

/// Block until the kernel's timestamp clock has moved past `ctime`, so that
/// any later change to a seeded file gets a newer ctime and therefore a new
/// cache key. Before this returns, only processes that don't depend on the
/// action (Ninja has not seen it finish) could rewrite its outputs in the
/// same tick; such a writer makes a clean build racy as well. Bounded by
/// one clock tick (1-10 ms).
pub fn wait_past(ctime: Duration) {
    let deadline = Instant::now() + Duration::from_millis(100);
    while coarse_now() <= ctime && Instant::now() < deadline {
        std::thread::sleep(Duration::from_micros(500));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_files_are_not_cached() {
        let t = tempfile::tempdir().unwrap();
        let hc = HashCache::new(t.path().join("hc"));
        let f = t.path().join("f");
        fs::write(&f, b"one").unwrap();
        assert_eq!(hc.hash_file(&f).unwrap(), Digest::of(b"one"));
        // Same size, same tick: must not be served from cache.
        fs::write(&f, b"two").unwrap();
        assert_eq!(hc.hash_file(&f).unwrap(), Digest::of(b"two"));
        assert!(!t.path().join("hc").exists());
    }

    #[test]
    fn seeded_entries_hit_until_the_file_changes() {
        let t = tempfile::tempdir().unwrap();
        let hc = HashCache::new(t.path().join("hc"));
        let f = t.path().join("f");
        fs::write(&f, b"one").unwrap();
        let ct = hc.seed(&f, &Digest::of(b"one")).expect("seeded");
        wait_past(ct);
        assert!(coarse_now() > ct);
        let c0 = counters();
        assert_eq!(hc.hash_file(&f).unwrap(), Digest::of(b"one"));
        assert_eq!((counters() - c0).hits, 1);
        // Same size, rewritten in place after wait_past: new ctime, new key.
        fs::write(&f, b"two").unwrap();
        assert_eq!(hc.hash_file(&f).unwrap(), Digest::of(b"two"));
    }
}
