//! `rfs-store-convert STORE [THREADS]` (M1+): rewrite a store's plain
//! `<h>.json` records as `<h>.json.zst`.
//!
//! For each record: parse it (unparseable files are left alone and counted),
//! compress, decompress again and require the exact original bytes, write
//! the `.zst` next to it with the original's mtime (lookups order records
//! by mtime), then delete the `.json`. At every point at least one copy
//! exists, and a record present in both forms is read once, so this is
//! safe to interrupt and to run again.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use anyhow::{bail, Context, Result};
use rfs_store::store_files::{compress_record, record_json};
use rfs_store::{ActionRecord, Store};

#[derive(Default)]
struct Stats {
    converted: AtomicU64,
    skipped: AtomicU64,
    failed: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

fn convert(p: &Path, st: &Stats) -> Result<()> {
    let json = fs::read(p)?;
    if serde_json::from_slice::<ActionRecord>(&json).is_err() {
        st.skipped.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    let z = compress_record(&json)?;
    let mut zp = p.as_os_str().to_owned();
    zp.push(".zst");
    let zp = PathBuf::from(zp);
    if record_json(&zp, z.clone())? != json {
        bail!("round trip differs for {}", p.display());
    }
    let mtime = fs::metadata(p)?.modified()?;
    let tmp = p.with_file_name(format!(".conv.{}", std::process::id()) + &p.file_name().unwrap().to_string_lossy());
    fs::write(&tmp, &z)?;
    fs::File::options()
        .write(true)
        .open(&tmp)?
        .set_times(fs::FileTimes::new().set_modified(mtime).set_accessed(mtime))?;
    // Re-read what landed on disk before deleting the original.
    if record_json(&zp, fs::read(&tmp)?)? != json {
        let _ = fs::remove_file(&tmp);
        bail!("written copy differs for {}", p.display());
    }
    fs::rename(&tmp, &zp)?;
    fs::remove_file(p)?;
    st.converted.fetch_add(1, Ordering::Relaxed);
    st.bytes_in.fetch_add(json.len() as u64, Ordering::Relaxed);
    st.bytes_out.fetch_add(z.len() as u64, Ordering::Relaxed);
    Ok(())
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = args.first().context("usage: rfs-store-convert STORE [THREADS]")?;
    let threads: usize = args.get(1).map(|t| t.parse()).transpose()?.unwrap_or(4);
    let store = Store::open(Path::new(root))?;
    let files = Mutex::new(
        store
            .all_record_files()
            .filter(|p| p.extension().is_some_and(|e| e == "json")),
    );
    let st = Stats::default();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let Some(p) = files.lock().unwrap().next() else { break };
                if let Err(e) = convert(&p, &st) {
                    eprintln!("rfs-store-convert: {e:#}");
                    st.failed.fetch_add(1, Ordering::Relaxed);
                }
                let n = st.converted.load(Ordering::Relaxed);
                if n % 10_000 == 0 && n > 0 {
                    eprintln!("  {n} converted");
                }
            });
        }
    });
    let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
    println!(
        "converted {} records ({:.1} GB -> {:.1} GB), skipped {} unparseable, {} failed",
        g(&st.converted),
        g(&st.bytes_in) as f64 / 1e9,
        g(&st.bytes_out) as f64 / 1e9,
        g(&st.skipped),
        g(&st.failed)
    );
    if g(&st.failed) > 0 {
        std::process::exit(1);
    }
    Ok(())
}
