//! Decoding ring-buffer records. Mirrors `src/bpf/events.h`.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

const EV_ENTER: u32 = 1;
const EV_EXIT: u32 = 2;
const EV_FORK: u32 = 3;
const EV_TASK_EXIT: u32 = 4;
const EV_EXEC_OPEN: u32 = 5;
const EV_EXEC_DONE: u32 = 6;
const EXIT_PATH_OFF: usize = 32768;

const HDR: usize = 24;
const FACTS: usize = 72;

/// Inode identity and stat-like facts, taken in the kernel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Facts {
    /// Kernel dev_t (major << 20 | minor).
    pub dev: u64,
    pub ino: u64,
    pub size: i64,
    pub version: u64,
    pub ctime: (i64, u32),
    pub mtime: (i64, u32),
    pub mode: u32,
    pub statx_mask: u32,
}

/// A path walked from dentries in the kernel. `None` if the walk stopped
/// before reaching the root (too deep, unreadable name).
pub type Walked = Option<PathBuf>;

#[derive(Debug, Clone)]
pub enum Event {
    Enter {
        tid: i32,
        tgid: i32,
        nr: i64,
        args: [u64; 6],
        /// Path argument as given (`None`: no path argument, or `path_fault`).
        path: Option<OsString>,
        /// The path wasn't readable at entry; the exit record (or, for a
        /// successful execve, the exec record) carries it.
        path_fault: bool,
        /// Directory a relative path (or a getdents fd) refers to.
        base: Option<Walked>,
        /// sockaddr family for connect/bind/sendto/sendmsg.
        family: u16,
        family_truncated: bool,
        compat: bool,
    },
    Exit {
        tid: i32,
        nr: i64,
        ret: i64,
        facts: Option<Facts>,
        /// From the path lookup the syscall did (access family).
        lookup: Option<Facts>,
        /// Real path of a file the syscall opened.
        real: Option<Walked>,
        /// readlink target or getdents buffer.
        data: Vec<u8>,
        data_truncated: bool,
        /// Path argument re-read at exit when it faulted at entry.
        path: Option<OsString>,
    },
    Fork {
        tid: i32,
        child_tid: i32,
        child_tgid: i32,
    },
    TaskExit {
        tid: i32,
    },
    /// A successful execve. `new` differs from `tid` when a non-leader
    /// thread exec'd: it now has the leader's tid.
    ExecDone {
        tid: i32,
        new: i32,
        /// The filename argument, as the kernel copied it.
        filename: OsString,
    },
    ExecOpen {
        tid: i32,
        name: OsString,
        real: Walked,
        facts: Option<Facts>,
    },
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_ne_bytes(b[o..o + 2].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_ne_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_ne_bytes(b[o..o + 8].try_into().unwrap())
}

fn facts_at(b: &[u8], o: usize) -> Option<Facts> {
    (u32_at(b, o + 64) != 0).then(|| Facts {
        dev: u64_at(b, o),
        ino: u64_at(b, o + 8),
        size: u64_at(b, o + 16) as i64,
        version: u64_at(b, o + 24),
        // Since 6.13 the top bits of i_ctime_nsec are multigrain flags.
        ctime: (u64_at(b, o + 32) as i64, u32_at(b, o + 48) & 0x3fff_ffff),
        mtime: (u64_at(b, o + 40) as i64, u32_at(b, o + 52)),
        mode: u32_at(b, o + 56),
        statx_mask: u32_at(b, o + 60),
    })
}

fn cstr(b: &[u8]) -> OsString {
    let end = b.iter().position(|c| *c == 0).unwrap_or(b.len());
    OsString::from_vec(b[..end].to_vec())
}

/// Components were written leaf first, each NUL-terminated.
fn walked(b: &[u8], off: usize, len: usize, complete: bool) -> Walked {
    if !complete || off + len > b.len() {
        return None;
    }
    let mut p = PathBuf::from("/");
    let names: Vec<&[u8]> = b[off..off + len].split(|c| *c == 0).filter(|n| !n.is_empty()).collect();
    for n in names.iter().rev() {
        p.push(OsString::from_vec(n.to_vec()));
    }
    Some(p)
}

/// The action id a record belongs to (for demultiplexing).
pub fn action_of(b: &[u8]) -> Option<u64> {
    (b.len() >= HDR).then(|| u64_at(b, 16))
}

pub fn parse(b: &[u8]) -> Option<Event> {
    if b.len() < HDR {
        return None;
    }
    let ty = u32_at(b, 0);
    let tid = u32_at(b, 4) as i32;
    let tgid = u32_at(b, 8) as i32;
    let b = &b[..(u32_at(b, 12) as usize).min(b.len())];
    Some(match ty {
        EV_ENTER => {
            // nr@24 args@32..80 path_len@80 base_off@84 base_len@88
            // has_base@92 base_complete@94 family@96 family_truncated@98
            // compat@100 path_fault@102; tail @104
            const TAIL: usize = 104;
            let path_len = u32_at(b, 80) as usize;
            let has_path = path_len > 0 && u16_at(b, 102) == 0;
            let base = (u16_at(b, 92) != 0)
                .then(|| walked(b, u32_at(b, 84) as usize, u32_at(b, 88) as usize, u16_at(b, 94) != 0));
            let mut args = [0u64; 6];
            for (i, a) in args.iter_mut().enumerate() {
                *a = u64_at(b, 32 + 8 * i);
            }
            Event::Enter {
                tid,
                tgid,
                nr: u64_at(b, 24) as i64,
                args,
                path: has_path.then(|| cstr(&b[TAIL..(TAIL + path_len).min(b.len())])),
                path_fault: u16_at(b, 102) != 0,
                base,
                family: u16_at(b, 96),
                family_truncated: u16_at(b, 98) != 0,
                compat: u16_at(b, 100) != 0,
            }
        }
        EV_EXIT => {
            // nr@24 ret@32 facts@40 lookup@112 real_off@184 real_len@188
            // data_off@192 data_len@196 real_complete@200 data_truncated@202
            let real_len = u32_at(b, 188) as usize;
            let data_off = u32_at(b, 192) as usize;
            let data_len = u32_at(b, 196) as usize;
            Event::Exit {
                tid,
                nr: u64_at(b, 24) as i64,
                ret: u64_at(b, 32) as i64,
                facts: facts_at(b, 40),
                lookup: facts_at(b, 40 + FACTS),
                real: (real_len > 0 || u16_at(b, 200) != 0)
                    .then(|| walked(b, u32_at(b, 184) as usize, real_len, u16_at(b, 200) != 0)),
                data: b
                    .get(data_off..data_off + data_len)
                    .map(<[u8]>::to_vec)
                    .unwrap_or_default(),
                data_truncated: u16_at(b, 202) != 0,
                path: match u32_at(b, 204) as usize {
                    0 => None,
                    n => b.get(EXIT_PATH_OFF..EXIT_PATH_OFF + n).map(cstr),
                },
            }
        }
        EV_FORK => Event::Fork {
            tid,
            child_tid: u32_at(b, 24) as i32,
            child_tgid: u32_at(b, 28) as i32,
        },
        EV_TASK_EXIT => Event::TaskExit { tid },
        EV_EXEC_DONE => {
            let n = u32_at(b, 28) as usize;
            Event::ExecDone {
                tid,
                new: u32_at(b, 24) as i32,
                filename: cstr(&b[32..(32 + n).min(b.len())]),
            }
        }
        EV_EXEC_OPEN => {
            // facts@24 name_len@96 real_off@100 real_len@104 real_complete@108; tail@112
            const TAIL: usize = 112;
            let name_len = u32_at(b, 96) as usize;
            Event::ExecOpen {
                tid,
                name: cstr(&b[TAIL..(TAIL + name_len).min(b.len())]),
                real: walked(b, u32_at(b, 100) as usize, u32_at(b, 104) as usize, u16_at(b, 108) != 0),
                facts: facts_at(b, 24),
            }
        }
        _ => return None,
    })
}
