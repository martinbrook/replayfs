//! Shared, memory-mapped table behind [`crate::hashcache::HashCache`] (M1+).
//!
//! The P1 replay profile (docs/m1.md) found the one-file-per-entry cache
//! costing 343 us per hit on the build VM's HDD: 73M source-file checks, all
//! hits, 25,170 action-seconds. This table is one file that every `rfs-exec`
//! process maps, so after the first touch a lookup is a few memory reads from
//! the shared page cache.
//!
//! Layout: a 4 KiB header, then `slots` 64-byte slots (open addressing,
//! linear probing, at most [`PROBE`] slots per key):
//!
//! ```text
//! 0  tag    u64   0 empty, 1 being written, else key[0..8] with bit 1 set
//! 8  key    [u8; 16]  first 16 bytes of the stat key (BLAKE3 of the stat tuple)
//! 24 digest [u8; 32]
//! 56 check  u64   first 8 bytes of BLAKE3(key || digest)
//! ```
//!
//! A writer claims an empty slot by CAS 0 -> 1, fills it, then publishes the
//! tag. Readers only trust a slot whose tag, key and check all match, so a
//! slot torn by a crash or a partial writeback reads as a miss, never as a
//! wrong digest. A crash between claim and publish leaves a dead slot.
//!
//! Generations: when the table is half full, the next writer renames it to
//! `<path>.old` and starts a new one. Lookups fall back to `.old` and copy
//! hits forward, so live entries survive one rotation and dead ones (outputs
//! replaced by later builds) age out.
//!
//! Replay-divergence risk: the table answers exactly the question the old
//! per-file cache answered (stat key -> digest), with the same racy-clean
//! rules in `HashCache`. A wrong answer needs a 128-bit key collision, or a
//! corrupted slot whose 64-bit check still matches.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use memmap2::MmapMut;

const MAGIC: &[u8; 8] = b"RFSHIDX1";
const HEADER: usize = 4096;
const SLOT: usize = 64;
pub const PROBE: usize = 64;
/// 2^23 slots: 512 MiB, about 4M live entries before rotation.
pub const DEFAULT_SLOTS: u64 = 1 << 23;
const EMPTY: u64 = 0;
const BUSY: u64 = 1;

pub type Key = [u8; 16];

fn tag_of(key: &Key) -> u64 {
    u64::from_le_bytes(key[..8].try_into().unwrap()) | 2
}

fn check_of(key: &Key, digest: &[u8; 32]) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(key);
    h.update(digest);
    u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().unwrap())
}

pub struct Table {
    map: MmapMut,
    slots: u64,
    ino: u64,
}

impl Table {
    /// Open the table at `path`, creating it (sparse) if missing.
    pub fn open_or_create(path: &Path, slots: u64) -> io::Result<Table> {
        match Table::open(path) {
            Ok(t) => return Ok(t),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let dir = path.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(dir)?;
        let tmp = dir.join(format!(".hidx.tmp.{}", std::process::id()));
        {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp)?;
            f.set_len(HEADER as u64 + slots * SLOT as u64)?;
            let mut m = unsafe { MmapMut::map_mut(&f)? };
            m[8..16].copy_from_slice(&slots.to_le_bytes());
            m[..8].copy_from_slice(MAGIC);
            m.flush()?;
        }
        // Another process may have created it meanwhile: keep theirs.
        let r = fs::hard_link(&tmp, path);
        let _ = fs::remove_file(&tmp);
        match r {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        Table::open(path)
    }

    pub fn open(path: &Path) -> io::Result<Table> {
        let f = OpenOptions::new().read(true).write(true).open(path)?;
        let md = f.metadata()?;
        let map = unsafe { MmapMut::map_mut(&f)? };
        let bad = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: not a hash index", path.display()),
            )
        };
        if map.len() < HEADER || &map[..8] != MAGIC {
            return Err(bad());
        }
        let slots = u64::from_le_bytes(map[8..16].try_into().unwrap());
        if slots == 0 || !slots.is_power_of_two() || map.len() as u64 != HEADER as u64 + slots * SLOT as u64 {
            return Err(bad());
        }
        use std::os::unix::fs::MetadataExt;
        Ok(Table {
            map,
            slots,
            ino: md.ino(),
        })
    }

    fn word(&self, off: usize) -> &AtomicU64 {
        debug_assert!(off.is_multiple_of(8) && off + 8 <= self.map.len());
        // SAFETY: in bounds, 8-aligned (mmap is page-aligned), and the memory
        // lives as long as `self`.
        unsafe { &*(self.map.as_ptr().add(off) as *const AtomicU64) }
    }

    fn count(&self) -> &AtomicU64 {
        self.word(16)
    }

    fn slot_off(&self, i: u64) -> usize {
        HEADER + (i & (self.slots - 1)) as usize * SLOT
    }

    fn home(&self, key: &Key) -> u64 {
        u64::from_le_bytes(key[8..16].try_into().unwrap())
    }

    pub fn get(&self, key: &Key) -> Option<[u8; 32]> {
        let tag = tag_of(key);
        let h = self.home(key);
        for p in 0..PROBE as u64 {
            let off = self.slot_off(h + p);
            match self.word(off).load(Ordering::Acquire) {
                EMPTY => return None,
                t if t == tag => {
                    let s = &self.map[off..off + SLOT];
                    if &s[8..24] != key {
                        continue;
                    }
                    let d: [u8; 32] = s[24..56].try_into().unwrap();
                    let c = u64::from_le_bytes(s[56..64].try_into().unwrap());
                    if c == check_of(key, &d) {
                        return Some(d);
                    }
                }
                _ => {}
            }
        }
        None
    }

    /// Insert; returns false if no free slot within [`PROBE`].
    pub fn put(&self, key: &Key, digest: &[u8; 32]) -> bool {
        let tag = tag_of(key);
        let h = self.home(key);
        for p in 0..PROBE as u64 {
            let off = self.slot_off(h + p);
            let w = self.word(off);
            let cur = w.load(Ordering::Acquire);
            if cur == tag && &self.map[off + 8..off + 24] == key && self.get(key).is_some() {
                return true; // already there (published by someone else)
            }
            if cur != EMPTY
                || w.compare_exchange(EMPTY, BUSY, Ordering::AcqRel, Ordering::Acquire)
                    .is_err()
            {
                continue;
            }
            // SAFETY: we own this slot (tag == BUSY); nobody else writes it.
            unsafe {
                let base = self.map.as_ptr().add(off) as *mut u8;
                std::ptr::copy_nonoverlapping(key.as_ptr(), base.add(8), 16);
                std::ptr::copy_nonoverlapping(digest.as_ptr(), base.add(24), 32);
                std::ptr::copy_nonoverlapping(check_of(key, digest).to_le_bytes().as_ptr(), base.add(56), 8);
            }
            w.store(tag, Ordering::Release);
            self.count().fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }

    pub fn len(&self) -> u64 {
        self.count().load(Ordering::Relaxed)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn slots(&self) -> u64 {
        self.slots
    }

    pub fn full(&self) -> bool {
        self.len() * 2 >= self.slots
    }
}

/// Current table plus the previous generation.
pub struct Index {
    path: PathBuf,
    slots: u64,
    cur: std::sync::RwLock<Table>,
    old: std::sync::RwLock<Option<Table>>,
}

impl Index {
    pub fn open(path: PathBuf, slots: u64) -> io::Result<Index> {
        let cur = Table::open_or_create(&path, slots)?;
        let old = Table::open(&old_path(&path)).ok();
        Ok(Index {
            path,
            slots,
            cur: cur.into(),
            old: old.into(),
        })
    }

    pub fn get(&self, key: &Key) -> Option<[u8; 32]> {
        if let Some(d) = self.cur.read().unwrap().get(key) {
            return Some(d);
        }
        let d = self.old.read().unwrap().as_ref()?.get(key)?;
        self.put(key, &d);
        Some(d)
    }

    pub fn put(&self, key: &Key, digest: &[u8; 32]) {
        let ok = self.cur.read().unwrap().put(key, digest);
        if !ok || self.cur.read().unwrap().full() {
            let _ = self.rotate();
            self.cur.read().unwrap().put(key, digest);
        }
    }

    /// Move a full table to `.old` and start a new one. Serialized across
    /// processes with a lock file; a process that loses the race just
    /// reopens what the winner made.
    fn rotate(&self) -> io::Result<()> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.path.with_extension("lock"))?;
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) };
        let on_disk = Table::open(&self.path).ok();
        let mine = self.cur.read().unwrap().ino;
        if on_disk.as_ref().is_some_and(|t| t.ino == mine && t.full()) {
            fs::rename(&self.path, old_path(&self.path))?;
        }
        let fresh = Table::open_or_create(&self.path, self.slots)?;
        *self.old.write().unwrap() = Table::open(&old_path(&self.path)).ok();
        *self.cur.write().unwrap() = fresh;
        Ok(())
    }
}

fn old_path(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(".old");
    s.into()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: u64) -> Key {
        let d = blake3::hash(&i.to_le_bytes());
        d.as_bytes()[..16].try_into().unwrap()
    }

    #[test]
    fn put_get_and_torn_slots() {
        let t = tempfile::tempdir().unwrap();
        let tab = Table::open_or_create(&t.path().join("i"), 1 << 10).unwrap();
        for i in 0..300 {
            assert!(tab.put(&key(i), &[i as u8; 32]));
        }
        for i in 0..300 {
            assert_eq!(tab.get(&key(i)), Some([i as u8; 32]));
        }
        assert_eq!(tab.get(&key(1000)), None);
        assert_eq!(tab.len(), 300);
        // Corrupt one digest byte: the check makes it a miss, not a wrong hit.
        let k = key(7);
        let mut off = None;
        for p in 0..PROBE as u64 {
            let o = tab.slot_off(tab.home(&k) + p);
            if tab.map[o + 8..o + 24] == k {
                off = Some(o);
                break;
            }
        }
        let o = off.unwrap();
        unsafe { *(tab.map.as_ptr().add(o + 30) as *mut u8) ^= 1 };
        assert_eq!(tab.get(&k), None);
    }

    #[test]
    fn rotation_keeps_live_entries() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("i");
        let idx = Index::open(p.clone(), 64).unwrap();
        idx.put(&key(1), &[1; 32]);
        for i in 100..200 {
            idx.put(&key(i), &[2; 32]);
        }
        assert!(old_path(&p).exists());
        // Reopened by another process: the first entry is found in .old (or
        // was carried forward) and copied into the current table.
        let idx2 = Index::open(p, 64).unwrap();
        assert_eq!(idx2.get(&key(199)), Some([2; 32]));
    }

    #[test]
    fn concurrent_writers() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("i");
        Table::open_or_create(&p, 1 << 12).unwrap();
        std::thread::scope(|s| {
            for w in 0..8u64 {
                let p = p.clone();
                s.spawn(move || {
                    let tab = Table::open(&p).unwrap();
                    for i in 0..200 {
                        assert!(tab.put(&key(w * 1000 + i), &[w as u8; 32]));
                    }
                });
            }
        });
        let tab = Table::open(&p).unwrap();
        for w in 0..8u64 {
            for i in 0..200 {
                assert_eq!(tab.get(&key(w * 1000 + i)), Some([w as u8; 32]));
            }
        }
    }
}
