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
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::Digest;

pub const MIN_AGE: Duration = Duration::from_secs(2);

#[derive(Clone, Debug)]
pub struct HashCache {
    dir: Option<PathBuf>,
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
        HashCache { dir: Some(dir) }
    }

    pub fn disabled() -> HashCache {
        HashCache { dir: None }
    }

    fn entry(&self, key: &str) -> Option<PathBuf> {
        self.dir.as_ref().map(|d| d.join(&key[..2]).join(&key[2..]))
    }

    /// Hash the content of a regular file (symlinks followed).
    pub fn hash_file(&self, path: &Path) -> std::io::Result<Digest> {
        let before = fs::metadata(path)?;
        let key = stat_key(&before);
        if let Some(e) = self.entry(&key) {
            if let Ok(s) = fs::read_to_string(&e) {
                if let Some(d) = Digest::from_hex(s.trim()) {
                    return Ok(d);
                }
            }
        }
        let d = Digest::of_file(path)?;
        if let Some(e) = self.entry(&key) {
            // Only cache if nothing changed while hashing and the file is not
            // racily new.
            if let Ok(after) = fs::metadata(path) {
                if stat_key(&after) == key && ctime_old_enough(&after) {
                    let _ = atomic_write(&e, d.to_hex().as_bytes());
                }
            }
        }
        Ok(d)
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
}
