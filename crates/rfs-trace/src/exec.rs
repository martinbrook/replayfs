//! Files the kernel reads on execve without a traced syscall: the `#!`
//! interpreter and the ELF `PT_INTERP` dynamic loader. Missing these would let
//! a changed interpreter or loader go unnoticed at replay time.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const PT_INTERP: u32 = 3;

fn shebang(head: &[u8]) -> Option<PathBuf> {
    let rest = head.strip_prefix(b"#!")?;
    let line = rest.split(|b| *b == b'\n').next()?;
    let line = std::str::from_utf8(line).ok()?.trim_start();
    let interp = line.split([' ', '\t']).next()?;
    (!interp.is_empty()).then(|| PathBuf::from(interp))
}

fn elf_interp(f: &mut File, head: &[u8]) -> Option<PathBuf> {
    // ELF64, little-endian only (x86_64).
    if head.len() < 64 || &head[..4] != b"\x7fELF" || head[4] != 2 || head[5] != 1 {
        return None;
    }
    let u16_at = |o: usize| u16::from_le_bytes([head[o], head[o + 1]]);
    let phoff = u64::from_le_bytes(head[0x20..0x28].try_into().ok()?);
    let phentsize = u16_at(0x36) as u64;
    let phnum = u16_at(0x38) as u64;
    for i in 0..phnum.min(64) {
        let mut ph = [0u8; 56];
        f.seek(SeekFrom::Start(phoff + i * phentsize)).ok()?;
        f.read_exact(&mut ph).ok()?;
        if u32::from_le_bytes(ph[0..4].try_into().ok()?) != PT_INTERP {
            continue;
        }
        let off = u64::from_le_bytes(ph[8..16].try_into().ok()?);
        let size = u64::from_le_bytes(ph[32..40].try_into().ok()?).min(4096);
        let mut buf = vec![0u8; size as usize];
        f.seek(SeekFrom::Start(off)).ok()?;
        f.read_exact(&mut buf).ok()?;
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        return Some(PathBuf::from(String::from_utf8_lossy(&buf[..end]).into_owned()));
    }
    None
}

/// The interpreter/loader `path` asks the kernel to load, if any.
pub fn implicit_dep(path: &Path) -> Option<PathBuf> {
    let mut f = File::open(path).ok()?;
    let mut head = vec![0u8; 256];
    let n = f.read(&mut head).ok()?;
    head.truncate(n);
    shebang(&head).or_else(|| elf_interp(&mut f, &head))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_interpreters() {
        assert_eq!(
            shebang(b"#! /usr/bin/env python3\n"),
            Some(PathBuf::from("/usr/bin/env"))
        );
        let ld = implicit_dep(Path::new("/bin/sh")).expect("dynamic /bin/sh");
        assert!(ld.to_string_lossy().contains("ld-linux"), "{ld:?}");
    }
}
