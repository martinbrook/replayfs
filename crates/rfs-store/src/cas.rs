//! Write-once, BLAKE3-keyed blob store: `<root>/<hex[0..2]>/<hex[2..]>`.
//!
//! Blobs are made read-only. GC is out of scope until M7.

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::Digest;

const FICLONE: libc::c_ulong = 0x40049409;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn tmp_name(dir: &Path) -> PathBuf {
    dir.join(format!(
        ".tmp.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ))
}

#[derive(Clone, Debug)]
pub struct Cas {
    root: PathBuf,
}

impl Cas {
    pub fn new(root: PathBuf) -> Cas {
        Cas { root }
    }

    pub fn path(&self, d: &Digest) -> PathBuf {
        let h = d.to_hex();
        self.root.join(&h[..2]).join(&h[2..])
    }

    pub fn contains(&self, d: &Digest) -> bool {
        self.path(d).exists()
    }

    fn commit(&self, tmp: &Path, d: &Digest) -> io::Result<()> {
        let dest = self.path(d);
        if dest.exists() {
            fs::remove_file(tmp)?;
            return Ok(());
        }
        fs::set_permissions(tmp, fs::Permissions::from_mode(0o444))?;
        fs::create_dir_all(dest.parent().unwrap())?;
        fs::rename(tmp, &dest)
    }

    pub fn put_bytes(&self, bytes: &[u8]) -> io::Result<Digest> {
        let d = Digest::of(bytes);
        if self.contains(&d) {
            return Ok(d);
        }
        fs::create_dir_all(&self.root)?;
        let tmp = tmp_name(&self.root);
        fs::write(&tmp, bytes)?;
        self.commit(&tmp, &d)?;
        Ok(d)
    }

    /// Copy a file into the store, hashing the bytes actually copied (so the
    /// digest always matches the blob, even if the source changes meanwhile).
    /// On reflink filesystems (btrfs, XFS) the blob shares the source's
    /// extents, so a full AOSP `out/` doesn't need its size again in the store;
    /// the clone is then hashed from the blob itself.
    pub fn put_file(&self, src: &Path) -> io::Result<Digest> {
        fs::create_dir_all(&self.root)?;
        let tmp = tmp_name(&self.root);
        let mut out = fs::File::create(&tmp)?;
        let inp = fs::File::open(src)?;
        let cloned = unsafe { libc::ioctl(out.as_raw_fd(), FICLONE as _, inp.as_raw_fd()) } == 0;
        let mut rd = if cloned { fs::File::open(&tmp)? } else { inp };
        let mut h = blake3::Hasher::new();
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            let n = rd.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            if !cloned {
                out.write_all(&buf[..n])?;
            }
        }
        drop(out);
        let d = Digest(*h.finalize().as_bytes());
        self.commit(&tmp, &d)?;
        Ok(d)
    }

    /// Stream exactly `len` bytes from `r` into the store (M3: blobs from
    /// `git cat-file`), hashing the bytes written.
    pub fn put_reader(&self, r: &mut impl Read, len: u64) -> io::Result<Digest> {
        fs::create_dir_all(&self.root)?;
        let tmp = tmp_name(&self.root);
        let res = (|| {
            let mut out = io::BufWriter::with_capacity(256 * 1024, fs::File::create(&tmp)?);
            let mut h = blake3::Hasher::new();
            let mut buf = vec![0u8; 256 * 1024];
            let mut left = len;
            while left > 0 {
                let want = left.min(buf.len() as u64) as usize;
                let n = r.read(&mut buf[..want])?;
                if n == 0 {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                h.update(&buf[..n]);
                out.write_all(&buf[..n])?;
                left -= n as u64;
            }
            out.flush()?;
            Ok(Digest(*h.finalize().as_bytes()))
        })();
        match res {
            Ok(d) => {
                self.commit(&tmp, &d)?;
                Ok(d)
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                Err(e)
            }
        }
    }

    /// M6: start writing a blob whose digest is known in advance (a fetch
    /// from the shared cache). [`BlobWriter::finish`] commits it only if the
    /// bytes hash to that digest, so a corrupt or truncated transfer never
    /// enters the store.
    pub fn writer(&self, expected: Digest) -> io::Result<BlobWriter<'_>> {
        fs::create_dir_all(&self.root)?;
        let tmp = tmp_name(&self.root);
        let file = io::BufWriter::with_capacity(256 * 1024, fs::File::create(&tmp)?);
        Ok(BlobWriter {
            cas: self,
            tmp,
            file: Some(file),
            hasher: blake3::Hasher::new(),
            expected,
        })
    }

    /// [`Cas::writer`] for bytes already in memory.
    pub fn put_verified(&self, bytes: &[u8], expected: &Digest) -> io::Result<()> {
        let got = Digest::of(bytes);
        if got != *expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("blob {} has digest {}", expected.to_hex(), got.to_hex()),
            ));
        }
        self.put_bytes(bytes).map(|_| ())
    }

    pub fn read(&self, d: &Digest) -> io::Result<Vec<u8>> {
        fs::read(self.path(d))
    }

    /// Atomically replace `dest` with a copy of blob `d` (reflink if the
    /// filesystem supports it). Mode is 0666/0777 minus the process umask,
    /// which is what the original tool would have produced. Returns whether
    /// the blob was reflinked (false: byte copy).
    /// `copy` forces a byte copy whatever the size (the action's depfile,
    /// which Ninja reads right away on its single thread).
    pub fn materialize(&self, d: &Digest, dest: &Path, exec: bool, umask: u32, copy: bool) -> io::Result<bool> {
        let dir = dest.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(dir)?;
        let tmp = tmp_name(dir);
        let src = fs::File::open(self.path(d))?;
        let dst = fs::File::create(&tmp)?;
        // FICLONE; fall back to a byte copy. The depfile (and files under
        // RFS_COPY_BELOW) are always copied (M1+ dispatch profile): a clone shares disk blocks but not page
        // cache, so whoever reads the output next (Ninja's single thread
        // reading every depfile) waits on a disk read even when the blob is
        // cached; a copy leaves the bytes in the page cache, and skips the
        // XFS log work of a clone.
        let small = copy || src.metadata()?.len() < copy_below();
        let cloned = !small && unsafe { libc::ioctl(dst.as_raw_fd(), FICLONE as _, src.as_raw_fd()) } == 0;
        if small {
            // Not io::copy: between two files std uses copy_file_range,
            // which XFS turns into a reflink (shared blocks, cold page
            // cache) -- exactly what this branch avoids.
            let mut buf = Vec::new();
            (&src).read_to_end(&mut buf)?;
            (&dst).write_all(&buf)?;
        } else if !cloned {
            io::copy(&mut &src, &mut &dst)?;
        }
        drop(dst);
        let mode = if exec { 0o777 } else { 0o666 } & !umask;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
        fs::rename(&tmp, dest).inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })?;
        Ok(cloned)
    }
}

impl Cas {
    /// M4 lazy output (docs/m4-design.md L3): on an rfsd mount, create
    /// `dest` as a lazy copy of blob `d` without writing any data: `mknod` a
    /// temporary file, `setxattr(user.rfs.link, d)` (rfsd checks the blob
    /// exists and gives the file its size), chmod, rename into place, all
    /// through the mount so the kernel's caches stay coherent.
    ///
    /// `Ok(false)`: the filesystem doesn't take the link (not rfsd, or rfsd
    /// can't see the blob); nothing is left behind and the caller
    /// materializes instead. The size is checked after the rename, so a
    /// filesystem that silently stores the xattr can't leave an empty file
    /// in place of the output.
    pub fn link_lazy(&self, d: &Digest, dest: &Path, exec: bool, umask: u32) -> io::Result<bool> {
        use std::os::unix::ffi::OsStrExt;
        let size = fs::metadata(self.path(d))?.len();
        let dir = dest.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(dir)?;
        let tmp = tmp_name(dir);
        let c = std::ffi::CString::new(tmp.as_os_str().as_bytes())?;
        if unsafe { libc::mknod(c.as_ptr(), libc::S_IFREG | 0o600, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let r = unsafe { libc::setxattr(c.as_ptr(), c"user.rfs.link".as_ptr(), d.0.as_ptr().cast(), 32, 0) };
        if r != 0 {
            let e = io::Error::last_os_error();
            let _ = fs::remove_file(&tmp);
            return match e.raw_os_error() {
                Some(libc::ENOTSUP) | Some(libc::ENOENT) | Some(libc::EPERM) => Ok(false),
                _ => Err(e),
            };
        }
        let mode = if exec { 0o777 } else { 0o666 } & !umask;
        let placed = fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).and_then(|()| fs::rename(&tmp, dest));
        if let Err(e) = placed {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        let got = fs::symlink_metadata(dest)?.len();
        if got != size {
            return Err(io::Error::other(format!(
                "lazy link of {} has size {got}, blob has {size}",
                dest.display()
            )));
        }
        Ok(true)
    }
}

/// A blob being written by [`Cas::writer`]. Dropped without `finish`: the
/// temporary file is removed.
pub struct BlobWriter<'a> {
    cas: &'a Cas,
    tmp: PathBuf,
    file: Option<io::BufWriter<fs::File>>,
    hasher: blake3::Hasher,
    expected: Digest,
}

impl BlobWriter<'_> {
    pub fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.hasher.update(data);
        self.file.as_mut().expect("not finished").write_all(data)
    }

    pub fn finish(mut self) -> io::Result<()> {
        let mut f = self.file.take().expect("not finished");
        f.flush()?;
        drop(f);
        let got = Digest(*self.hasher.finalize().as_bytes());
        if got != self.expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("blob {} has digest {}", self.expected.to_hex(), got.to_hex()),
            ));
        }
        let r = self.cas.commit(&self.tmp, &got);
        if r.is_err() {
            let _ = fs::remove_file(&self.tmp);
        }
        self.tmp = PathBuf::new();
        r
    }
}

impl Drop for BlobWriter<'_> {
    fn drop(&mut self) {
        if !self.tmp.as_os_str().is_empty() {
            self.file.take();
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

/// Outputs smaller than this many bytes are byte-copied, not cloned.
/// Default 0 (only the depfile is copied): run J copied every output under
/// 64 KiB, and reading their cold blobs cost more than it saved.
/// `RFS_COPY_BELOW` overrides it.
fn copy_below() -> u64 {
    static V: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *V.get_or_init(|| {
        std::env::var("RFS_COPY_BELOW")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_and_materialize() {
        let t = tempfile::tempdir().unwrap();
        let cas = Cas::new(t.path().join("cas"));
        let src = t.path().join("src");
        fs::write(&src, b"blob").unwrap();
        let d = cas.put_file(&src).unwrap();
        assert_eq!(d, Digest::of(b"blob"));
        assert_eq!(cas.put_bytes(b"blob").unwrap(), d);
        let out = t.path().join("out/x");
        cas.materialize(&d, &out, true, 0o022, false).unwrap();
        cas.materialize(&d, &t.path().join("out/y"), false, 0o022, true)
            .unwrap();
        assert_eq!(fs::read(t.path().join("out/y")).unwrap(), b"blob");
        assert_eq!(fs::read(&out).unwrap(), b"blob");
        assert_eq!(fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o755);
    }

    #[test]
    fn verified_writes() {
        let t = tempfile::tempdir().unwrap();
        let cas = Cas::new(t.path().join("cas"));
        let d = Digest::of(b"hello world");
        let mut w = cas.writer(d).unwrap();
        w.write(b"hello ").unwrap();
        w.write(b"world").unwrap();
        w.finish().unwrap();
        assert_eq!(cas.read(&d).unwrap(), b"hello world");
        // Truncated transfer: rejected, nothing left behind.
        let d2 = Digest::of(b"other bytes");
        let mut w = cas.writer(d2).unwrap();
        w.write(b"other").unwrap();
        assert!(w.finish().is_err());
        assert!(!cas.contains(&d2));
        assert!(cas.put_verified(b"wrong", &d2).is_err());
        assert!(!cas.contains(&d2));
        drop(cas.writer(d2).unwrap());
        let left: Vec<_> = fs::read_dir(t.path().join("cas"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".tmp"))
            .collect();
        assert!(left.is_empty());
    }
}
