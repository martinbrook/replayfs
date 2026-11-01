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
/// <root>/ac/ab/cdef.../<h>.json    ActionRecords for key0 abcdef...
/// <root>/hashcache/ab/cdef...      stat-key -> content hash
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
        let dir = self.key_dir(&rec.key0);
        let path = dir.join(format!("{}.json", Digest::of(&json).to_hex()));
        atomic_write(&path, &json)?;
        self.prune(&dir);
        Ok(path)
    }

    fn entries_newest_first(dir: &Path) -> Vec<PathBuf> {
        let mut v: Vec<(SystemTime, PathBuf)> = fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
            .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
            .collect();
        v.sort_by(|a, b| b.cmp(a));
        v.into_iter().map(|(_, p)| p).collect()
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
                let b = fs::read(p).ok()?;
                bytes += b.len() as u64;
                serde_json::from_slice(&b).ok()
            })
            .collect();
        (recs, bytes)
    }

    /// Append one JSON line to `<root>/log/<name>.jsonl`. Lines are written
    /// with a single O_APPEND write so concurrent actions don't interleave.
    pub fn log(&self, name: &str, value: &serde_json::Value) -> Result<()> {
        let dir = self.root.join("log");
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
}
