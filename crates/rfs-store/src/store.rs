use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result};

use crate::cas::Cas;
use crate::hashcache::{atomic_write, HashCache};
use crate::{ActionRecord, Digest};

/// Plan 3.1: keep the N most recent records per key0.
pub const MAX_RECORDS_PER_KEY: usize = 8;

/// On-disk layout:
///
/// ```text
/// <root>/cas/ab/cdef...            blobs
/// <root>/ac/ab/cdef.../<h>.json.zst  ActionRecords for key0 abcdef...
///                                  (zstd JSON, h = BLAKE3 of the JSON;
///                                  plain <h>.json from older stores is read too)
/// <root>/hashindex                 stat-key -> content hash (shared table)
/// <root>/hashcache/ab/cdef...      same, older one-file-per-entry layout (read only)
/// <root>/log/<name>.jsonl          append-only logs (exec decisions, ...)
/// ```
#[derive(Clone, Debug)]
pub struct Store {
    root: PathBuf,
    pub cas: Cas,
    pub hashes: HashCache,
}

impl Store {
    /// `$RFS_STORE`, else `$XDG_CACHE_HOME/replayfs`, else `~/.cache/replayfs`.
    pub fn default_root() -> PathBuf {
        if let Some(p) = std::env::var_os("RFS_STORE") {
            return p.into();
        }
        if let Some(p) = std::env::var_os("XDG_CACHE_HOME") {
            return PathBuf::from(p).join("replayfs");
        }
        let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
        PathBuf::from(home).join(".cache/replayfs")
    }

    pub fn open(root: &Path) -> Result<Store> {
        fs::create_dir_all(root).with_context(|| format!("creating store {}", root.display()))?;
        Ok(Store {
            root: root.to_path_buf(),
            cas: Cas::new(root.join("cas")),
            hashes: HashCache::new(root.join("hashcache")),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn key_dir(&self, key0: &Digest) -> PathBuf {
        let h = key0.to_hex();
        self.root.join("ac").join(&h[..2]).join(&h[2..])
    }

    pub fn put_record(&self, rec: &ActionRecord) -> Result<PathBuf> {
        let json = serde_json::to_vec(rec).context("serializing record")?;
        self.put_record_json(&rec.key0, &json)
    }

    /// M6: store a record exactly as `json` (a record fetched from the
    /// shared cache keeps its id, the BLAKE3 of these bytes). The caller has
    /// checked that `json` parses as a record under `key0`.
    pub fn put_record_json(&self, key0: &Digest, json: &[u8]) -> Result<PathBuf> {
        let dir = self.key_dir(key0);
        let path = dir.join(format!("{}.json.zst", Digest::of(json).to_hex()));
        atomic_write(&path, &compress_record(json)?)?;
        self.prune(&dir);
        Ok(path)
    }

    /// Record files under one key0, newest first. A record present both as
    /// `.json` and `.json.zst` (a conversion interrupted between writing one
    /// and deleting the other) is listed once.
    fn entries_newest_first(dir: &Path) -> Vec<PathBuf> {
        let mut v: Vec<(SystemTime, PathBuf)> = fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| record_stem(&e.path()).is_some())
            .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
            .collect();
        v.sort_by(|a, b| b.cmp(a));
        let mut seen = std::collections::HashSet::new();
        v.into_iter()
            .map(|(_, p)| p)
            .filter(|p| seen.insert(record_stem(p).unwrap().to_owned()))
            .collect()
    }

    /// Every record file in the store (for the converter).
    pub fn all_record_files(&self) -> impl Iterator<Item = PathBuf> {
        let ls = |d: &Path| fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path());
        ls(&self.root.join("ac"))
            .flat_map(move |a| ls(&a).collect::<Vec<_>>())
            .flat_map(move |k| ls(&k).collect::<Vec<_>>())
            .filter(|p| record_stem(p).is_some())
    }

    fn prune(&self, dir: &Path) {
        for old in Self::entries_newest_first(dir).into_iter().skip(MAX_RECORDS_PER_KEY) {
            let _ = fs::remove_file(old);
        }
    }

    /// All records stored under `key0`, newest first. Unreadable records are
    /// skipped (a schema change bumps key0 anyway).
    pub fn records(&self, key0: &Digest) -> Vec<ActionRecord> {
        self.records_sized(key0).0
    }

    /// [`Store::records`] plus the total bytes of JSON read (replay profile).
    pub fn records_sized(&self, key0: &Digest) -> (Vec<ActionRecord>, u64) {
        let mut bytes = 0;
        let recs = Self::entries_newest_first(&self.key_dir(key0))
            .into_iter()
            .filter_map(|p| {
                let b = fs::read(&p).ok()?;
                bytes += b.len() as u64;
                serde_json::from_slice(&record_json(&p, b).ok()?).ok()
            })
            .collect();
        (recs, bytes)
    }

    /// M6: record files under `key0`, newest first.
    pub fn record_files(&self, key0: &Digest) -> Vec<PathBuf> {
        Self::entries_newest_first(&self.key_dir(key0))
    }

    /// M6: whether the record with id `id` (BLAKE3 of its JSON) is stored
    /// under `key0`.
    pub fn has_record(&self, key0: &Digest, id: &str) -> bool {
        let d = self.key_dir(key0);
        d.join(format!("{id}.json.zst")).exists() || d.join(format!("{id}.json")).exists()
    }

    /// M6: every key0 that has a record directory.
    pub fn all_keys(&self) -> impl Iterator<Item = Digest> {
        let ls = |d: &Path| fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path());
        ls(&self.root.join("ac")).flat_map(move |a| {
            let pre = a.file_name().and_then(|n| n.to_str()).unwrap_or("").to_owned();
            ls(&a)
                .filter_map(|k| Digest::from_hex(&format!("{pre}{}", k.file_name()?.to_str()?)))
                .collect::<Vec<_>>()
        })
    }

    /// M6 push spool: `<root>/push/<key0>`, one empty file per key0 whose
    /// records still have to go to the shared cache (docs/m6-design.md S5).
    pub fn spool_dir(&self) -> PathBuf {
        self.root.join("push")
    }

    /// Queue `key0` for upload. Creating the entry again while a push of it
    /// is in flight is fine: the pusher renames an entry away before it
    /// reads the records, so a record added later is pushed next round.
    pub fn spool(&self, key0: &Digest) -> Result<()> {
        let dir = self.spool_dir();
        fs::create_dir_all(&dir)?;
        fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join(key0.to_hex()))?;
        Ok(())
    }

    /// Append one JSON line to `<root>/log/<name>.jsonl`, or to
    /// `$RFS_LOG_DIR/<name>.jsonl` when that is set (M1+ dispatch profile:
    /// tells the cost of appending to a large shared file on the store's
    /// disk from the rest of process exit). Lines are written with a single
    /// O_APPEND write so concurrent actions don't interleave.
    pub fn log(&self, name: &str, value: &serde_json::Value) -> Result<()> {
        let dir = match std::env::var_os("RFS_LOG_DIR") {
            Some(d) if !d.is_empty() => PathBuf::from(d),
            _ => self.root.join("log"),
        };
        fs::create_dir_all(&dir)?;
        let mut line = serde_json::to_vec(value)?;
        line.push(b'\n');
        fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(format!("{name}.jsonl")))?
            .write_all(&line)?;
        Ok(())
    }
}

/// zstd level for records: JSON with long repeated paths compresses well
/// even at a fast level.
const ZSTD_LEVEL: i32 = 3;

pub fn compress_record(json: &[u8]) -> std::io::Result<Vec<u8>> {
    zstd::bulk::compress(json, ZSTD_LEVEL)
}

/// The JSON of a record file, given its bytes.
pub fn record_json(path: &Path, bytes: Vec<u8>) -> std::io::Result<Vec<u8>> {
    if path.extension().is_some_and(|e| e == "zst") {
        zstd::stream::decode_all(&bytes[..])
    } else {
        Ok(bytes)
    }
}

/// `<h>` for `<h>.json` or `<h>.json.zst`.
pub fn record_stem(p: &Path) -> Option<&str> {
    let n = p.file_name()?.to_str()?;
    n.strip_suffix(".json.zst")
        .or_else(|| n.strip_suffix(".json"))
        .filter(|s| !s.starts_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{record::SCHEMA_VERSION as SCHEMA, Provenance};

    fn rec(key0: Digest, exit_code: i32) -> ActionRecord {
        ActionRecord {
            schema: SCHEMA,
            key0,
            reads: vec![],
            writes: vec![],
            exit_code,
            stdout: Digest::of(b""),
            stderr: Digest::of(b""),
            host_fingerprint: Digest::of(b""),
            provenance: Provenance {
                origin: "local".into(),
                created_unix: 0,
                host: "h".into(),
                rule: None,
            },
        }
    }

    #[test]
    fn records_roundtrip_and_prune() {
        let t = tempfile::tempdir().unwrap();
        let s = Store::open(t.path()).unwrap();
        let k = Digest::of(b"key");
        for i in 0..(MAX_RECORDS_PER_KEY as i32 + 3) {
            s.put_record(&rec(k, i)).unwrap();
        }
        let got = s.records(&k);
        assert_eq!(got.len(), MAX_RECORDS_PER_KEY);
        assert!(s.records(&Digest::of(b"other")).is_empty());
    }

    #[test]
    fn plain_json_records_still_read() {
        let t = tempfile::tempdir().unwrap();
        let s = Store::open(t.path()).unwrap();
        let k = Digest::of(b"key");
        let r = rec(k, 3);
        let json = serde_json::to_vec(&r).unwrap();
        let dir = s.key_dir(&k);
        fs::create_dir_all(&dir).unwrap();
        let h = Digest::of(&json).to_hex();
        fs::write(dir.join(format!("{h}.json")), &json).unwrap();
        assert_eq!(s.records(&k), vec![r.clone()]);
        // Same record in both forms (interrupted conversion): listed once.
        fs::write(dir.join(format!("{h}.json.zst")), compress_record(&json).unwrap()).unwrap();
        assert_eq!(s.records(&k), vec![r]);
        assert_eq!(s.all_record_files().count(), 2);
    }
}
