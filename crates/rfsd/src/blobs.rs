//! Lazy fetch of base-layer content (M3), and the Git OID -> BLAKE3 bridge
//! (plan 3.1).
//!
//! A base file is identified by (project, Git blob OID). The first time its
//! content or its hash is needed, the blob is streamed out of the project's
//! git dir by a long-lived `git cat-file --batch` and either written into the
//! CAS (content, for opens) or only hashed (for `user.rfs.blake3`, so an input
//! check of a file nobody opens does not cost disk). Either way the bridge
//! records OID -> BLAKE3, so later checks of the same OID, in any checkout,
//! need neither Git nor the content.
//!
//! Replay-divergence risk (design E1): a wrong bridge entry would answer an
//! input check with a stale hash. Entries are written only here, from the
//! bytes Git returned for that OID, and keyed by the full 20-byte OID.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use rfs_store::cas::Cas;
use rfs_store::hashindex;
use rfs_store::Digest;

pub(crate) struct CatFile {
    child: Child,
    stdin: ChildStdin,
    pub(crate) stdout: BufReader<ChildStdout>,
}

impl CatFile {
    pub(crate) fn spawn(gitdir: &Path) -> io::Result<CatFile> {
        let mut child = Command::new("git")
            .arg("--git-dir")
            .arg(gitdir)
            .args(["cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::with_capacity(1 << 20, child.stdout.take().unwrap());
        Ok(CatFile { child, stdin, stdout })
    }

    /// Ask for `oid`; returns the size, with the content ready to read.
    pub(crate) fn request(&mut self, oid: &[u8; 20]) -> io::Result<u64> {
        // On a blobless store "missing" can be a failed promisor fetch (a
        // DNS blip killed the first B2 Soong run with EIO): ask again after
        // 1 s and 4 s before giving up. Same OID, so a retry can't change
        // what is read, only whether it arrives.
        let mut wait = Duration::from_secs(1);
        for _ in 0..2 {
            match self.request_once(oid) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    std::thread::sleep(wait);
                    wait *= 4;
                }
                r => return r,
            }
        }
        self.request_once(oid)
    }

    fn request_once(&mut self, oid: &[u8; 20]) -> io::Result<u64> {
        writeln!(self.stdin, "{}", hex(oid))?;
        self.stdin.flush()?;
        let mut line = String::new();
        self.stdout.read_line(&mut line)?;
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.as_slice() {
            [_, "blob", size] => size.parse().map_err(|_| bad(&line)),
            [_, "missing"] => Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("blob {} missing", hex(oid)),
            )),
            _ => Err(bad(&line)),
        }
    }

    pub(crate) fn finish(&mut self) -> io::Result<()> {
        let mut nl = [0u8; 1];
        self.stdout.read_exact(&mut nl)?;
        if nl[0] != b'\n' {
            return Err(bad("no newline after blob"));
        }
        Ok(())
    }
}

impl Drop for CatFile {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn bad(s: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("git cat-file: {}", s.trim()))
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex20(s: &str) -> Option<[u8; 20]> {
    if s.len() != 40 {
        return None;
    }
    let mut o = [0u8; 20];
    for (i, c) in o.iter_mut().enumerate() {
        *c = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(o)
}

fn bridge_key(oid: &[u8; 20]) -> hashindex::Key {
    let mut h = blake3::Hasher::new();
    h.update(b"rfs git blob oid\0");
    h.update(oid);
    h.finalize().as_bytes()[..16].try_into().unwrap()
}

/// Idle `cat-file` processes kept across all projects (two pipes each). AOSP
/// has ~1,000 projects, so one per project would use ~2,000 descriptors.
const MAX_IDLE: usize = 128;

pub struct Blobs {
    cas: Cas,
    bridge: hashindex::Index,
    gitdirs: Vec<PathBuf>,
    /// A small pool of `cat-file` processes per project, spawned on demand.
    pools: Vec<Mutex<Vec<CatFile>>>,
    /// Owner for what rfsd (root) creates in the store, so the user's
    /// `rfsd import` and `rfs-exec` can keep writing to the same store.
    owner: Option<(u32, u32)>,
    idle: AtomicUsize,
}

#[derive(Default, Debug, Clone, Copy)]
pub struct Stats {
    pub fetched: u64,
    pub fetched_bytes: u64,
    pub hashed_only: u64,
}

static STATS: Mutex<Stats> = Mutex::new(Stats {
    fetched: 0,
    fetched_bytes: 0,
    hashed_only: 0,
});

pub fn stats() -> Stats {
    *STATS.lock().unwrap()
}

impl Blobs {
    /// `store` is the replayfs store root (CAS in `<store>/cas`, bridge in
    /// `<store>/gitbridge`).
    pub fn open(store: &Path, gitdirs: Vec<PathBuf>, owner: Option<(u32, u32)>) -> io::Result<Blobs> {
        let pools = gitdirs.iter().map(|_| Mutex::new(Vec::new())).collect();
        let b = Blobs {
            cas: Cas::new(store.join("cas")),
            bridge: hashindex::Index::open(store.join("gitbridge"), hashindex::DEFAULT_SLOTS)?,
            gitdirs,
            pools,
            owner,
            idle: AtomicUsize::new(0),
        };
        b.chown(store);
        b.chown(&store.join("gitbridge"));
        Ok(b)
    }

    pub fn cas(&self) -> &Cas {
        &self.cas
    }

    pub fn known(&self, oid: &[u8; 20]) -> Option<Digest> {
        self.bridge.get(&bridge_key(oid)).map(Digest)
    }

    fn with_cat<T>(&self, proj: u32, f: impl FnOnce(&mut CatFile) -> io::Result<T>) -> io::Result<T> {
        let p = proj as usize;
        let gitdir = self.gitdirs.get(p).ok_or_else(|| bad("no project for blob"))?;
        let mut cat = match self.pools[p].lock().unwrap().pop() {
            Some(c) => {
                self.idle.fetch_sub(1, Ordering::Relaxed);
                c
            }
            None => CatFile::spawn(gitdir)?,
        };
        let r = f(&mut cat);
        // A failed exchange may leave the pipe mid-object: drop that process.
        // Past the idle cap, drop it too (its project respawns on demand).
        if r.is_ok() && self.idle.fetch_add(1, Ordering::Relaxed) < MAX_IDLE {
            self.pools[p].lock().unwrap().push(cat);
        } else if r.is_ok() {
            self.idle.fetch_sub(1, Ordering::Relaxed);
        }
        r
    }

    /// CAS digest of blob `oid`, fetching it from Git into the CAS if needed.
    pub fn ensure(&self, proj: u32, oid: &[u8; 20]) -> io::Result<Digest> {
        if let Some(d) = self.known(oid) {
            if self.cas.contains(&d) {
                return Ok(d);
            }
        }
        let d = self.with_cat(proj, |c| {
            let size = c.request(oid)?;
            let d = self.cas.put_reader(&mut (&mut c.stdout).take(size), size)?;
            c.finish()?;
            let mut s = STATS.lock().unwrap();
            s.fetched += 1;
            s.fetched_bytes += size;
            Ok(d)
        })?;
        // The CAS may have created its root and the shard dir as root.
        let blob = self.cas.path(&d);
        for p in blob.ancestors().take(3) {
            self.chown(p);
        }
        self.bridge.put(&bridge_key(oid), &d.0);
        Ok(d)
    }

    fn chown(&self, p: &Path) {
        if let Some((u, g)) = self.owner {
            let _ = std::os::unix::fs::lchown(p, Some(u), Some(g));
        }
    }

    /// BLAKE3 of blob `oid`, without storing its content.
    pub fn hash(&self, proj: u32, oid: &[u8; 20]) -> io::Result<Digest> {
        if let Some(d) = self.known(oid) {
            return Ok(d);
        }
        let d = self.with_cat(proj, |c| {
            let size = c.request(oid)?;
            let d = Digest::of_reader((&mut c.stdout).take(size))?;
            c.finish()?;
            STATS.lock().unwrap().hashed_only += 1;
            Ok(d)
        })?;
        self.bridge.put(&bridge_key(oid), &d.0);
        Ok(d)
    }

    /// Whole content of a small blob (symlink targets at import).
    pub fn read_small(&self, proj: u32, oid: &[u8; 20]) -> io::Result<Vec<u8>> {
        self.with_cat(proj, |c| {
            let size = c.request(oid)?;
            let mut v = vec![0u8; size as usize];
            c.stdout.read_exact(&mut v)?;
            c.finish()?;
            Ok(v)
        })
    }
}
