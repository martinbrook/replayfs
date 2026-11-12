//! replayfs local content store (milestone M0).
//!
//! * [`Digest`]: BLAKE3 content hash, serialized as hex.
//! * [`cas`]: write-once, sharded blob store.
//! * [`record`]: the `ActionRecord` schema from plan section 3.1.
//! * [`observe`]: how a read is observed on the real filesystem. The tracer
//!   uses it at record time and `rfs-exec` uses it again at lookup time, so
//!   both sides compute observations with the same code.
//! * [`hashcache`]: stat-keyed cache of file hashes, kept in [`hashindex`].
//! * [`Store`]: ties the above together under one directory.
//! * [`remote`]: client of the M6 `rfs-remote` daemon (shared cache).

pub mod cas;
pub mod digest;
pub mod hashcache;
pub mod hashindex;
pub mod observe;
pub mod record;
pub mod remote;
mod store;

/// Record file encoding, shared with `rfs-store-convert`.
pub mod store_files {
    pub use crate::store::{compress_record, record_json, record_stem};
}

pub use digest::Digest;
pub use record::{ActionRecord, FileKind, Observation, Output, Provenance, Read, Write, SCHEMA_VERSION};
pub use store::{Store, MAX_RECORDS_PER_KEY};
