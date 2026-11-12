//! Push records to the shared cache and pull them back
//! (docs/m6-design.md S4, S5, S7).

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use anyhow::{bail, Context, Result};
use rfs_store::store_files::{compress_record, record_json};
use rfs_store::{ActionRecord, Digest, Output, Store, SCHEMA_VERSION};

use crate::ac::{self, RemoteRecord};
use crate::client::{Blob, Remote};

/// Which records a host pushes (D17: writer hosts push their `ci` records).
#[derive(Clone, Debug)]
pub struct PushOpts {
    /// Push only records whose `provenance.origin` is one of these.
    pub origins: Vec<String>,
    /// Backfill (`push-all --origin-override ci`): push every record with
    /// this origin instead. Only for a store a writer host made before M6.
    pub origin_override: Option<String>,
}

impl Default for PushOpts {
    fn default() -> Self {
        PushOpts {
            origins: vec!["ci".into()],
            origin_override: None,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PushStats {
    pub keys: u64,
    pub records: u64,
    pub skipped: u64,
    pub blobs_uploaded: u64,
    pub bytes_uploaded: u64,
    pub errors: u64,
    /// Keys whose newest record alone is over [`ac::AC_MAX_BYTES`]: not
    /// published (local only), and dropped from the spool so they don't retry.
    pub too_big: u64,
}

impl PushStats {
    pub fn add(&mut self, o: &PushStats) {
        self.keys += o.keys;
        self.records += o.records;
        self.skipped += o.skipped;
        self.blobs_uploaded += o.blobs_uploaded;
        self.bytes_uploaded += o.bytes_uploaded;
        self.errors += o.errors;
        self.too_big += o.too_big;
    }

    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({"keys": self.keys, "records": self.records, "skipped": self.skipped,
            "blobs_uploaded": self.blobs_uploaded, "bytes_uploaded": self.bytes_uploaded, "errors": self.errors, "too_big": self.too_big})
    }
}

/// Blobs a record references, with their sizes from the local CAS.
/// `None` if one is missing locally (that record can't be pushed).
fn referenced(store: &Store, rec: &ActionRecord) -> Option<BTreeSet<Blob>> {
    let mut ds: Vec<Digest> = vec![rec.stdout, rec.stderr];
    for w in &rec.writes {
        if let Output::File { blob, .. } = &w.out {
            ds.push(*blob);
        }
    }
    ds.into_iter()
        .map(|d| Some((d, fs::metadata(store.cas.path(&d)).ok()?.len())))
        .collect()
}

/// Push the local records under `key0` (S5): referenced blobs and record
/// blobs first, then the merged AC entry. Nothing is written to the AC
/// unless every blob upload succeeded.
pub async fn push_key(remote: &Remote, store: &Store, key0: &Digest, opts: &PushOpts) -> Result<PushStats> {
    let mut st = PushStats {
        keys: 1,
        ..PushStats::default()
    };
    let mut recs: Vec<RemoteRecord> = Vec::new();
    let mut rec_blobs: Vec<(Digest, Vec<u8>)> = Vec::new();
    for p in store.record_files(key0) {
        let Ok(bytes) = fs::read(&p) else { continue };
        let Ok(json) = record_json(&p, bytes) else { continue };
        let Ok(mut rec) = serde_json::from_slice::<ActionRecord>(&json) else {
            continue;
        };
        if rec.key0 != *key0 || rec.schema != SCHEMA_VERSION {
            continue;
        }
        let json = match &opts.origin_override {
            Some(o) => {
                rec.provenance.origin = o.clone();
                serde_json::to_vec(&rec)?
            }
            None if opts.origins.contains(&rec.provenance.origin) => json,
            None => {
                st.skipped += 1;
                continue;
            }
        };
        let Some(blobs) = referenced(store, &rec) else {
            st.skipped += 1;
            continue;
        };
        let id = Digest::of(&json).to_hex();
        if recs.iter().any(|r| r.id == id) {
            continue;
        }
        let z = compress_record(&json)?;
        let zd = Digest::of(&z);
        recs.push(RemoteRecord {
            created: rec.provenance.created_unix,
            id,
            blob: (zd, z.len() as u64),
            blobs,
        });
        rec_blobs.push((zd, z));
    }
    if recs.is_empty() {
        return Ok(st);
    }
    let key = ac::action_key(key0);
    let cas_blobs: BTreeSet<Blob> = recs.iter().flat_map(|r| r.blobs.iter().copied()).collect();
    let mut all: Vec<Blob> = cas_blobs.iter().copied().collect();
    all.extend(rec_blobs.iter().map(|(d, b)| (*d, b.len() as u64)));
    all.push((key.command.0, key.command.1.len() as u64));
    all.push((key.action.0, key.action.1.len() as u64));
    let missing = remote.find_missing(&all).await?;

    let up: Vec<Blob> = cas_blobs.into_iter().filter(|(d, _)| missing.contains(d)).collect();
    st.blobs_uploaded += up.len() as u64;
    st.bytes_uploaded += remote.upload_from_cas(&store.cas, &up).await?;
    let mut mem: Vec<(Digest, Vec<u8>)> = rec_blobs.into_iter().filter(|(d, _)| missing.contains(d)).collect();
    for (d, b) in [key.command, key.action] {
        if missing.contains(&d) {
            mem.push((d, b));
        }
    }
    st.blobs_uploaded += mem.len() as u64;
    st.bytes_uploaded += remote.upload_bytes(mem).await?;

    // Only now, with every blob in the CAS, publish the entry.
    let existing = remote
        .get_ac(&key.digest)
        .await?
        .map(|r| ac::decode(&r))
        .unwrap_or_default();
    let ours: Vec<String> = recs.iter().map(|r| r.id.clone()).collect();
    let merged = ac::fit(ac::merge(recs, existing.clone()), ac::AC_MAX_BYTES);
    if !merged.iter().any(|r| ours.contains(&r.id)) {
        // Too big even alone (or only older ones fit): nothing new to publish.
        eprintln!(
            "rfs-remote: {}: entry over {} bytes, not published",
            key0.to_hex(),
            ac::AC_MAX_BYTES
        );
        st.too_big += 1;
        return Ok(st);
    }
    st.records += merged
        .iter()
        .filter(|r| ours.contains(&r.id) && !existing.iter().any(|e| e.id == r.id))
        .count() as u64;
    remote.update_ac(&key.digest, ac::encode(&merged)).await?;
    Ok(st)
}

const INFLIGHT: &str = ".inflight.";

/// Put spool entries a crashed pusher left in flight back in the queue.
pub fn recover_spool(store: &Store) {
    let dir = store.spool_dir();
    for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if let Some(k) = n.strip_prefix(INFLIGHT) {
            let _ = fs::rename(e.path(), dir.join(k));
        }
    }
}

/// Spooled key0s, oldest entries first.
pub fn spooled(store: &Store) -> Vec<Digest> {
    let mut v: Vec<(std::time::SystemTime, Digest)> = fs::read_dir(store.spool_dir())
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let d = Digest::from_hex(e.file_name().to_str()?)?;
            Some((e.metadata().ok()?.modified().ok()?, d))
        })
        .collect();
    v.sort();
    v.into_iter().map(|(_, d)| d).collect()
}

/// Push one spooled key0. The entry is renamed away before the records are
/// read, so a record added meanwhile re-creates it and goes next round. On
/// failure the entry goes back (unless a new one already exists).
pub async fn push_spooled(remote: &Remote, store: &Store, key0: Digest, opts: &PushOpts) -> PushStats {
    let dir = store.spool_dir();
    let name = key0.to_hex();
    let inflight = dir.join(format!("{INFLIGHT}{name}"));
    if fs::rename(dir.join(&name), &inflight).is_err() {
        return PushStats::default();
    }
    match push_key(remote, store, &key0, opts).await {
        Ok(st) => {
            let _ = fs::remove_file(&inflight);
            st
        }
        Err(e) => {
            eprintln!("rfs-remote: push {name}: {e:#}");
            if dir.join(&name).exists() {
                let _ = fs::remove_file(&inflight);
            } else {
                let _ = fs::rename(&inflight, dir.join(&name));
            }
            PushStats {
                errors: 1,
                ..PushStats::default()
            }
        }
    }
}

/// Run `f` over `items` with at most `jobs` in flight.
pub async fn for_each_concurrent<T, F, Fut>(items: Vec<T>, jobs: usize, f: F) -> PushStats
where
    T: Send + 'static,
    F: Fn(T) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = PushStats> + Send + 'static,
{
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(jobs.max(1)));
    let f = std::sync::Arc::new(f);
    let mut set = tokio::task::JoinSet::new();
    for it in items {
        let permit = sem.clone().acquire_owned().await.expect("semaphore");
        let f = f.clone();
        set.spawn(async move {
            let r = f(it).await;
            drop(permit);
            r
        });
    }
    let mut st = PushStats::default();
    while let Some(r) = set.join_next().await {
        match r {
            Ok(s) => st.add(&s),
            Err(_) => st.errors += 1,
        }
    }
    st
}

/// Push everything in the spool now.
pub async fn drain_spool(remote: &Remote, store: &Store, opts: &PushOpts, jobs: usize) -> PushStats {
    let keys = spooled(store);
    let (r, s, o) = (remote.clone(), store.clone(), opts.clone());
    for_each_concurrent(keys, jobs, move |k| {
        let (r, s, o) = (r.clone(), s.clone(), o.clone());
        async move { push_spooled(&r, &s, k, &o).await }
    })
    .await
}

/// Which remote records a reader takes (D17: `ci` only).
#[derive(Clone, Debug)]
pub struct FetchOpts {
    pub accept: Vec<String>,
}

impl Default for FetchOpts {
    fn default() -> Self {
        FetchOpts {
            accept: vec!["ci".into()],
        }
    }
}

#[derive(Debug, Default)]
pub struct Lookup {
    /// Records written into the local store.
    pub fetched: usize,
    /// Records already local.
    pub present: usize,
    /// Remote records refused (origin, schema, key0 or id mismatch).
    pub rejected: usize,
    /// Sizes of every blob the accepted records reference (hex -> size),
    /// for a following [`fetch_blobs`].
    pub sizes: HashMap<String, u64>,
}

/// S4: look `key0` up in the AC and write the accepted records into the
/// local store. The caller then verifies their reads locally, as for any
/// local record, and fetches the blobs of the one it picks.
pub async fn lookup(remote: &Remote, store: &Store, key0: &Digest, opts: &FetchOpts) -> Result<Lookup> {
    let mut out = Lookup::default();
    let key = ac::action_key(key0);
    let Some(res) = remote.get_ac(&key.digest).await? else {
        return Ok(out);
    };
    let mut recs = ac::decode(&res);
    let mut want = Vec::new();
    for r in &recs {
        if store.has_record(key0, &r.id) {
            out.present += 1;
            for (d, n) in &r.blobs {
                out.sizes.insert(d.to_hex(), *n);
            }
        } else {
            want.push(r.blob);
        }
    }
    let got: HashMap<Digest, Vec<u8>> = remote.read_small(&want).await?.into_iter().collect();
    // Oldest first, so the local newest-first order (by mtime) matches.
    recs.reverse();
    for r in &recs {
        let Some(z) = got.get(&r.blob.0) else { continue };
        let ok = (|| -> Result<Vec<u8>> {
            let json = zstd_decode(z)?;
            if Digest::of(&json).to_hex() != r.id {
                bail!("record id mismatch");
            }
            let rec: ActionRecord = serde_json::from_slice(&json).context("bad record")?;
            if rec.key0 != *key0 || rec.schema != SCHEMA_VERSION {
                bail!("record for another key0 or schema");
            }
            if !opts.accept.contains(&rec.provenance.origin) {
                bail!("origin {:?} not accepted", rec.provenance.origin);
            }
            Ok(json)
        })();
        match ok {
            Ok(json) => {
                store.put_record_json(key0, &json)?;
                out.fetched += 1;
                for (d, n) in &r.blobs {
                    out.sizes.insert(d.to_hex(), *n);
                }
            }
            Err(_) => out.rejected += 1,
        }
    }
    Ok(out)
}

fn zstd_decode(z: &[u8]) -> Result<Vec<u8>> {
    record_json(Path::new("x.json.zst"), z.to_vec()).context("bad record blob")
}

/// S4: fetch blobs into the local CAS (each BLAKE3-checked).
pub async fn fetch_blobs(remote: &Remote, store: &Store, blobs: &[Blob]) -> Result<u64> {
    remote.fetch_into(&store.cas, blobs).await
}
