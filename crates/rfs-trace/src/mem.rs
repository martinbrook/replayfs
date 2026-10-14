//! Reading tracee memory and resolving tracee-relative paths.

use std::ffi::OsString;
use std::io::IoSliceMut;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

use nix::sys::uio::{process_vm_readv, RemoteIoVec};
use nix::unistd::Pid;

pub const AT_FDCWD: i32 = libc::AT_FDCWD;
const PAGE: usize = 4096;
const PATH_MAX: usize = 4096;

/// Read up to `len` bytes; stops early at an unmapped page.
pub fn read_bytes(pid: Pid, addr: u64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut addr = addr as usize;
    while out.len() < len {
        let chunk = (PAGE - addr % PAGE).min(len - out.len());
        let mut buf = vec![0u8; chunk];
        let n = match process_vm_readv(
            pid,
            &mut [IoSliceMut::new(&mut buf)],
            &[RemoteIoVec { base: addr, len: chunk }],
        ) {
            Ok(n) if n > 0 => n,
            _ => break,
        };
        out.extend_from_slice(&buf[..n]);
        addr += n;
    }
    out
}

/// Read a NUL-terminated string. `None` for a NULL pointer or unreadable
/// memory.
pub fn read_cstr(pid: Pid, addr: u64) -> Option<OsString> {
    if addr == 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut a = addr as usize;
    while out.len() < PATH_MAX {
        let chunk = PAGE - a % PAGE;
        let bytes = read_bytes(pid, a as u64, chunk);
        if bytes.is_empty() {
            return None;
        }
        if let Some(i) = bytes.iter().position(|b| *b == 0) {
            out.extend_from_slice(&bytes[..i]);
            return Some(OsString::from_vec(out));
        }
        out.extend_from_slice(&bytes);
        a += bytes.len();
    }
    None
}

pub fn read_u64(pid: Pid, addr: u64) -> Option<u64> {
    let b = read_bytes(pid, addr, 8);
    (b.len() == 8).then(|| u64::from_ne_bytes(b.try_into().unwrap()))
}

pub fn read_u16(pid: Pid, addr: u64) -> Option<u16> {
    let b = read_bytes(pid, addr, 2);
    (b.len() == 2).then(|| u16::from_ne_bytes(b.try_into().unwrap()))
}

pub fn fd_path(tid: Pid, fd: i32) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{tid}/fd/{fd}")).ok()
}

fn tgid_of(tid: Pid) -> Option<i32> {
    let s = std::fs::read_to_string(format!("/proc/{tid}/status")).ok()?;
    s.lines()
        .find_map(|l| l.strip_prefix("Tgid:"))
        .and_then(|v| v.trim().parse().ok())
}

/// Lexical clean-up that is safe under symlinks: drop `.` and empty
/// components, keep `..`.
pub fn clean(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Resolve a path argument the way the kernel would see it from `tid`:
/// relative paths are joined to the cwd or to `dirfd`'s path.
/// `/proc/self` and `/proc/thread-self` are rewritten to the tracee's ids,
/// because the tracer has a different "self".
/// Returns `None` for an empty path (an fd-only operation).
pub fn resolve(tid: Pid, dirfd: i32, p: &OsString) -> Option<PathBuf> {
    if p.is_empty() {
        return None;
    }
    let p = Path::new(p);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        let base = if dirfd == AT_FDCWD {
            std::fs::read_link(format!("/proc/{tid}/cwd")).ok()?
        } else {
            fd_path(tid, dirfd)?
        };
        base.join(p)
    };
    let abs = clean(&abs);
    if let Ok(rest) = abs.strip_prefix("/proc/self") {
        let tgid = tgid_of(tid)?;
        return Some(Path::new("/proc").join(tgid.to_string()).join(rest));
    }
    if let Ok(rest) = abs.strip_prefix("/proc/thread-self") {
        let tgid = tgid_of(tid)?;
        return Some(Path::new(&format!("/proc/{tgid}/task/{tid}")).join(rest));
    }
    Some(abs)
}

/// Parse a `linux_dirent64` (or legacy `linux_dirent`) buffer into names.
pub fn dirent_names(buf: &[u8], legacy: bool) -> Vec<OsString> {
    let mut names = Vec::new();
    let mut off = 0usize;
    // dirent64: ino u64, off i64, reclen u16, type u8, name[]
    // dirent:   ino ulong, off ulong, reclen u16, name[] ... type at end
    let name_off = if legacy { 18 } else { 19 };
    while off + name_off <= buf.len() {
        let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
        if reclen == 0 || off + reclen > buf.len() {
            break;
        }
        let rec = &buf[off + name_off..off + reclen];
        let end = rec.iter().position(|b| *b == 0).unwrap_or(rec.len());
        names.push(std::ffi::OsStr::from_bytes(&rec[..end]).to_os_string());
        off += reclen;
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_keeps_dotdot() {
        assert_eq!(clean(Path::new("/a/./b//../c")), PathBuf::from("/a/b/../c"));
    }
}
