//! replayfs M6 shared cache (docs/m6-design.md): records and blobs in a
//! REAPI v2 cache (Buildbarn), the local store staying the first tier
//! (decisions D16, D17).
//!
//! * [`client`]: REAPI calls with the BLAKE3 digest function (S1).
//! * [`ac`]: one Action Cache entry per key0 (S2).
//! * [`sync`]: push (spool, blobs before AC) and pull (lookup, fetch) (S4, S5, S7).
//! * [`daemon`]: the `rfs-remote serve` daemon `rfs-exec` talks to (S3).
//! * [`fake`]: an in-memory cache for tests.

pub mod ac;
pub mod client;
pub mod daemon;
pub mod fake;
pub mod proto;
pub mod sync;
