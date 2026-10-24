//! `ActionRecord` schema (plan section 3.1).
//!
//! Paths are absolute and recorded exactly as the action resolved them
//! (cwd/dirfd joined, `.` and `//` removed, `..` kept), so records only replay
//! in the same checkout location. Fixed mount path vs. root rewriting is still
//! an open decision (plan section 7); M0 does neither.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::Digest;

/// Bump when the meaning of any recorded field changes. Part of `key0`, so
/// old records are simply never looked up again.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    File,
    Dir,
    Symlink,
    Other,
}

/// What an action learned about a path. Each variant is re-checked at lookup
/// time with [`crate::observe::verify`]; a record replays only if every one
/// still holds.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Observation {
    /// Lookup failed with ENOENT or ENOTDIR (negative lookup).
    Absent,
    /// Path exists with this kind; nothing else was learned
    /// (O_PATH/O_DIRECTORY opens, chdir, mkdir EEXIST, unlink of an input).
    Kind { kind: FileKind },
    /// stat()/access()-family result. `size` only for regular files.
    /// mtime/ctime are deliberately excluded (see docs/m0-design.md, risk R4).
    Stat {
        kind: FileKind,
        size: Option<u64>,
        exec: bool,
    },
    /// File content was read (open for reading, execve, pre-state of an
    /// in-place modification).
    File { hash: Digest },
    /// Directory was listed with getdents. Hash of the sorted entry names the
    /// action saw, minus names the action itself wrote.
    Dir { listing: Digest },
    /// readlink() result. `None`: path exists but is not a symlink (EINVAL).
    Link { target: Option<PathBuf> },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Read {
    pub path: PathBuf,
    /// Whether the final path component was followed if it is a symlink.
    pub follow: bool,
    pub obs: Observation,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Output {
    File { blob: Digest, exec: bool },
    Symlink { target: PathBuf },
    Dir,
    Deleted,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Write {
    pub path: PathBuf,
    pub out: Output,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// "local" in M0. "ci" records arrive with the shared cache (M6).
    pub origin: String,
    pub created_unix: u64,
    pub host: String,
    pub rule: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ActionRecord {
    pub schema: u32,
    pub key0: Digest,
    pub reads: Vec<Read>,
    pub writes: Vec<Write>,
    pub exit_code: i32,
    pub stdout: Digest,
    pub stderr: Digest,
    /// Hash over the out-of-tree (host) reads in `reads`. In M0 those reads are
    /// also verified one by one; the fingerprint is informational until the
    /// shared cache (M6) needs a per-host identity.
    pub host_fingerprint: Digest,
    pub provenance: Provenance,
}
