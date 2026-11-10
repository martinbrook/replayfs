//! replayfs FUSE daemon (milestone M3): a virtual checkout served from a
//! base index of Git trees, with a writable upper layer, lazy blob fetch into
//! the CAS and FUSE passthrough. See docs/m3-design.md.

pub mod blobs;
pub mod fs;
pub mod git;
pub mod import;
pub mod index;
pub mod shell;
pub mod sync;
