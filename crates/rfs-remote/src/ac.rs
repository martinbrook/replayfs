//! How records map onto the REAPI Action Cache (docs/m6-design.md S2).
//!
//! One AC entry per `key0`. Its key is the digest of a fixed synthetic
//! `Action` whose `Command` is `[NAMESPACE, key0]`. Its `ActionResult`
//! lists, as output files:
//!
//! ```text
//! r/<created_unix>/<id>    a record blob (zstd JSON; id = BLAKE3 of the JSON)
//! b/<id>/<digest>          every blob that record references
//! ```
//!
//! Listing the referenced blobs as outputs means bb-storage's completeness
//! check stops returning the entry as soon as any of them is evicted, so a
//! reader never sees a record whose outputs are gone.

use std::collections::BTreeSet;

use prost::Message;
use rfs_store::Digest;

use crate::client::{from_rdigest, rdigest, Blob};
use crate::proto::re::{self, Action, ActionResult, Command, ExecutedActionMetadata, OutputFile};

/// Bump to start a fresh AC namespace (part of every AC key).
pub const NAMESPACE: &str = "replayfs/m6/v1";

/// Plan 3.1 / rfs-store: records kept per key0.
pub const MAX_RECORDS: usize = rfs_store::MAX_RECORDS_PER_KEY;

/// The synthetic Command and Action blobs for `key0`, and the Action's
/// digest (the AC key).
pub struct ActionKey {
    pub command: (Digest, Vec<u8>),
    pub action: (Digest, Vec<u8>),
    pub digest: re::Digest,
}

pub fn action_key(key0: &Digest) -> ActionKey {
    let cmd = Command {
        arguments: vec![NAMESPACE.to_owned(), key0.to_hex()],
    }
    .encode_to_vec();
    let cd = Digest::of(&cmd);
    let act = Action {
        command_digest: Some(rdigest(&cd, cmd.len() as u64)),
        input_root_digest: Some(rdigest(&Digest::of(b""), 0)),
        do_not_cache: false,
        salt: Vec::new(),
    }
    .encode_to_vec();
    let ad = Digest::of(&act);
    ActionKey {
        digest: rdigest(&ad, act.len() as u64),
        command: (cd, cmd),
        action: (ad, act),
    }
}

/// One record as listed in an AC entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteRecord {
    pub created: u64,
    /// BLAKE3 of the record JSON, hex (its file name in the local store).
    pub id: String,
    /// The zstd record blob.
    pub blob: Blob,
    /// Every blob the record references (outputs, stdout, stderr).
    pub blobs: BTreeSet<Blob>,
}

pub fn decode(r: &ActionResult) -> Vec<RemoteRecord> {
    let mut recs: Vec<RemoteRecord> = Vec::new();
    let mut refs: Vec<(String, Blob)> = Vec::new();
    for f in &r.output_files {
        let Some(b) = f.digest.as_ref().and_then(from_rdigest) else {
            continue;
        };
        let parts: Vec<&str> = f.path.split('/').collect();
        match parts.as_slice() {
            ["r", created, id] => {
                if let Ok(created) = created.parse() {
                    recs.push(RemoteRecord {
                        created,
                        id: (*id).to_owned(),
                        blob: b,
                        blobs: BTreeSet::new(),
                    })
                }
            }
            ["b", id, _] => refs.push(((*id).to_owned(), b)),
            _ => {}
        }
    }
    for (id, b) in refs {
        if let Some(r) = recs.iter_mut().find(|r| r.id == id) {
            r.blobs.insert(b);
        }
    }
    sort(&mut recs);
    recs
}

/// Newest first; ties broken by id so the order is deterministic.
pub fn sort(recs: &mut [RemoteRecord]) {
    recs.sort_by(|a, b| b.created.cmp(&a.created).then_with(|| a.id.cmp(&b.id)));
}

/// Union by id, newest first, at most [`MAX_RECORDS`].
pub fn merge(mut a: Vec<RemoteRecord>, b: Vec<RemoteRecord>) -> Vec<RemoteRecord> {
    for r in b {
        if !a.iter().any(|x| x.id == r.id) {
            a.push(r);
        }
    }
    sort(&mut a);
    a.truncate(MAX_RECORDS);
    a
}

/// Largest encoded ActionResult we publish: bb-storage's gRPC server
/// rejects requests over its default 4 MiB receive limit (r4 baseline,
/// 2026-11-11: 524 entries of ~4.6 MB, all from merging new records with
/// older ones under the same key0); keep 64 KiB for the request around it.
pub const AC_MAX_BYTES: usize = (4 << 20) - (64 << 10);

/// Drop the oldest records (`recs` is newest first, as [`merge`] returns)
/// until the entry fits in `limit` bytes. Empty if even the newest record
/// alone doesn't fit. Dropped records only cost misses on other hosts.
pub fn fit(mut recs: Vec<RemoteRecord>, limit: usize) -> Vec<RemoteRecord> {
    use prost::Message;
    while !recs.is_empty() && encode(&recs).encoded_len() > limit {
        recs.pop();
    }
    recs
}

pub fn encode(recs: &[RemoteRecord]) -> ActionResult {
    let mut files = Vec::new();
    for r in recs {
        files.push(OutputFile {
            path: format!("r/{}/{}", r.created, r.id),
            digest: Some(rdigest(&r.blob.0, r.blob.1)),
            is_executable: false,
        });
        for (d, n) in &r.blobs {
            files.push(OutputFile {
                path: format!("b/{}/{}", r.id, d.to_hex()),
                digest: Some(rdigest(d, *n)),
                is_executable: false,
            });
        }
    }
    ActionResult {
        output_files: files,
        exit_code: 0,
        stdout_digest: None,
        stderr_digest: None,
        execution_metadata: Some(ExecutedActionMetadata {
            worker: "replayfs".to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rr(created: u64, id: &str, blobs: &[&[u8]]) -> RemoteRecord {
        RemoteRecord {
            created,
            id: id.into(),
            blob: (Digest::of(id.as_bytes()), id.len() as u64),
            blobs: blobs.iter().map(|b| (Digest::of(b), b.len() as u64)).collect(),
        }
    }

    #[test]
    fn roundtrip_and_merge() {
        let a = vec![rr(5, "aa", &[b"x", b"y"]), rr(3, "bb", &[b"x"])];
        assert_eq!(decode(&encode(&a)), a);
        let many: Vec<_> = (0..12).map(|i| rr(i, &format!("id{i}"), &[b"z"])).collect();
        let m = merge(a.clone(), many);
        assert_eq!(m.len(), MAX_RECORDS);
        assert_eq!(m[0].created, 11);
        // Merging the same record twice keeps one copy.
        assert_eq!(merge(a.clone(), a.clone()), a);
    }

    #[test]
    fn fit_drops_oldest_first() {
        use prost::Message;
        let mk = |c: u64, n: usize| RemoteRecord {
            created: c,
            id: Digest::of(&c.to_le_bytes()).to_hex(),
            blob: (Digest::of(b"r"), 1),
            blobs: (0..n)
                .map(|i| (Digest::of(&(c * 1_000_000 + i as u64).to_le_bytes()), 1))
                .collect(),
        };
        let recs = vec![mk(3, 100), mk(2, 100), mk(1, 100)];
        let one = encode(&recs[..1]).encoded_len();
        let two = encode(&recs[..2]).encoded_len();
        let f = fit(recs.clone(), two);
        assert_eq!(f.iter().map(|r| r.created).collect::<Vec<_>>(), vec![3, 2]);
        assert_eq!(fit(recs.clone(), one).len(), 1);
        assert!(fit(recs, one - 1).is_empty());
    }

    #[test]
    fn key_is_stable_and_per_key0() {
        let k1 = action_key(&Digest::of(b"k1"));
        assert_eq!(k1.digest, action_key(&Digest::of(b"k1")).digest);
        assert_ne!(k1.digest, action_key(&Digest::of(b"k2")).digest);
    }
}
