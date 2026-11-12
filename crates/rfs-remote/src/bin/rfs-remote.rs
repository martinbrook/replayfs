//! `rfs-remote`: replayfs M6 shared-cache tool (docs/m6-design.md).
//!
//! ```text
//! rfs-remote serve --socket S --endpoint E [--push-store DIR] [--accept ci,...] [--instance I] [--jobs N]
//!                  [--store-map INSIDE=HOST]...   (store paths rfs-exec sends from inside `rfsd shell --rootfs`)
//! rfs-remote flush --socket S                  # wait until the daemon's push spool is empty
//! rfs-remote push-all --endpoint E --store DIR [--origin-override ci] [--jobs N]
//! rfs-remote drain --endpoint E --store DIR    # push the spool once, without a daemon
//! rfs-remote check --endpoint E                # GetCapabilities (BLAKE3 needed)
//! rfs-remote bench --endpoint E [--store DIR]  # Y0: upload + read back 256 MiB and 4,000 small blobs
//! rfs-remote origins --store DIR               # count local records by provenance origin
//! rfs-remote fake-serve --listen ADDR          # in-memory test cache
//! ```

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rfs_remote::client::Remote;
use rfs_remote::daemon::{self, Config};
use rfs_remote::sync::{self, FetchOpts, PushOpts, PushStats};
use rfs_store::remote::RemoteClient;
use rfs_store::Store;
use serde_json::json;

struct Opts {
    socket: Option<PathBuf>,
    endpoint: Option<String>,
    instance: String,
    store: Option<PathBuf>,
    push_store: Option<PathBuf>,
    accept: Vec<String>,
    store_map: Vec<(PathBuf, PathBuf)>,
    origin_override: Option<String>,
    jobs: usize,
    listen: Option<String>,
}

fn parse(args: &[String]) -> Result<Opts> {
    let mut o = Opts {
        socket: None,
        endpoint: std::env::var("RFS_REMOTE_ENDPOINT").ok(),
        instance: String::new(),
        store: None,
        push_store: None,
        accept: vec!["ci".into()],
        store_map: Vec::new(),
        origin_override: None,
        jobs: 32,
        listen: None,
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut v = || it.next().cloned().with_context(|| format!("{a} needs a value"));
        match a.as_str() {
            "--socket" => o.socket = Some(v()?.into()),
            "--endpoint" => o.endpoint = Some(v()?),
            "--instance" => o.instance = v()?,
            "--store" => o.store = Some(v()?.into()),
            "--push-store" => o.push_store = Some(v()?.into()),
            "--store-map" => {
                let m = v()?;
                let (i, h) = m
                    .split_once('=')
                    .with_context(|| format!("--store-map {m}: want INSIDE=HOST"))?;
                o.store_map.push((i.into(), h.into()));
            }
            "--accept" => o.accept = v()?.split(',').map(str::to_owned).collect(),
            "--origin-override" => o.origin_override = Some(v()?),
            "--jobs" => o.jobs = v()?.parse()?,
            "--listen" => o.listen = Some(v()?),
            x => bail!("unknown argument {x}"),
        }
    }
    Ok(o)
}

impl Opts {
    fn remote(&self) -> Result<Remote> {
        Remote::new(
            self.endpoint
                .as_deref()
                .context("--endpoint (or RFS_REMOTE_ENDPOINT) needed")?,
            &self.instance,
        )
    }
    fn store(&self) -> Result<Store> {
        Store::open(self.store.as_ref().context("--store needed")?)
    }
}

async fn checked(o: &Opts) -> Result<Remote> {
    let mut r = o.remote()?;
    let caps = r.check().await?;
    eprintln!("rfs-remote: cache ok ({caps})");
    Ok(r)
}

async fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        bail!("usage: rfs-remote serve|flush|push-all|drain|check|fake-serve ...");
    };
    let o = parse(&args[1..])?;
    match cmd.as_str() {
        "serve" => {
            daemon::serve(Config {
                socket: o.socket.clone().context("--socket needed")?,
                remote: o.remote()?,
                push_store: o.push_store.clone(),
                push: PushOpts::default(),
                fetch: FetchOpts {
                    accept: o.accept.clone(),
                },
                jobs: o.jobs,
                store_map: o.store_map.clone(),
            })
            .await
        }
        "flush" => {
            let c = RemoteClient {
                socket: o.socket.clone().context("--socket needed")?,
            };
            let v = c.call(&json!({"op": "flush"}), Duration::from_secs(24 * 3600))?;
            println!("{v}");
            if v["left"].as_u64() != Some(0) || v["errors"].as_u64() != Some(0) {
                bail!("spool not empty after flush");
            }
            Ok(())
        }
        "check" => {
            checked(&o).await?;
            Ok(())
        }
        "drain" => {
            let r = checked(&o).await?;
            let s = o.store()?;
            sync::recover_spool(&s);
            let st = sync::drain_spool(&r, &s, &PushOpts::default(), o.jobs).await;
            println!("{}", st.json());
            if st.errors > 0 {
                bail!("{} pushes failed", st.errors);
            }
            Ok(())
        }
        "push-all" => {
            let r = checked(&o).await?;
            let s = o.store()?;
            let opts = PushOpts {
                origin_override: o.origin_override.clone(),
                ..PushOpts::default()
            };
            let t = Instant::now();
            let keys: Vec<_> = s.all_keys().collect();
            eprintln!("rfs-remote: {} keys", keys.len());
            let mut total = PushStats::default();
            for chunk in keys.chunks(10_000) {
                let (r2, s2, o2) = (r.clone(), s.clone(), opts.clone());
                let st = sync::for_each_concurrent(chunk.to_vec(), o.jobs, move |k| {
                    let (r, s, o) = (r2.clone(), s2.clone(), o2.clone());
                    async move {
                        sync::push_key(&r, &s, &k, &o).await.unwrap_or_else(|e| {
                            eprintln!("rfs-remote: push {}: {e:#}", k.to_hex());
                            PushStats {
                                keys: 1,
                                errors: 1,
                                ..PushStats::default()
                            }
                        })
                    }
                })
                .await;
                total.add(&st);
                eprintln!("rfs-remote: {:.0} s {}", t.elapsed().as_secs_f64(), total.json());
            }
            let mut v = total.json();
            v["seconds"] = json!(t.elapsed().as_secs_f64());
            println!("{v}");
            if total.errors > 0 {
                bail!("{} pushes failed", total.errors);
            }
            Ok(())
        }
        "bench" => {
            let r = checked(&o).await?;
            let t = tempfile_dir(&o)?;
            let s = Store::open(&t)?;
            let seed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos() as u64;
            let mut x = seed | 1;
            let mut rnd = |n: usize| -> Vec<u8> {
                (0..n)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        x as u8
                    })
                    .collect()
            };
            let big = s.cas.put_bytes(&rnd(256 << 20))?;
            let small: Vec<_> = (0..4000)
                .map(|_| s.cas.put_bytes(&rnd(16 << 10)))
                .collect::<Result<_, _>>()?;
            let mut blobs = vec![(big, 256u64 << 20)];
            blobs.extend(small.iter().map(|d| (*d, 16u64 << 10)));
            let t0 = Instant::now();
            r.upload_from_cas(&s.cas, &blobs[..1]).await?;
            let up_big = t0.elapsed().as_secs_f64();
            let t0 = Instant::now();
            r.upload_from_cas(&s.cas, &blobs[1..]).await?;
            let up_small = t0.elapsed().as_secs_f64();
            let missing = r.find_missing(&blobs).await?.len();
            let s2 = Store::open(&t.join("read"))?;
            let t0 = Instant::now();
            r.fetch_into(&s2.cas, &blobs[..1]).await?;
            let down_big = t0.elapsed().as_secs_f64();
            let t0 = Instant::now();
            r.fetch_into(&s2.cas, &blobs[1..]).await?;
            let down_small = t0.elapsed().as_secs_f64();
            let mb = |b: f64, t: f64| b / t / 1e6;
            println!(
                "{}",
                json!({"missing_after_upload": missing,
                    "big_up_MBps": mb(268435456.0, up_big), "big_down_MBps": mb(268435456.0, down_big),
                    "small_up_blobs_per_s": 4000.0 / up_small, "small_down_blobs_per_s": 4000.0 / down_small})
            );
            let _ = std::fs::remove_dir_all(&t);
            Ok(())
        }
        "origins" => {
            let s = o.store()?;
            let mut m = std::collections::BTreeMap::<String, u64>::new();
            for p in s.all_record_files() {
                let Ok(b) = std::fs::read(&p) else { continue };
                let Ok(j) = rfs_store::store_files::record_json(&p, b) else {
                    continue;
                };
                let Ok(r) = serde_json::from_slice::<rfs_store::ActionRecord>(&j) else {
                    continue;
                };
                *m.entry(r.provenance.origin).or_default() += 1;
            }
            println!("{}", serde_json::to_string(&m)?);
            Ok(())
        }
        "fake-serve" => {
            let addr = o.listen.as_deref().unwrap_or("127.0.0.1:0").parse()?;
            let bound = rfs_remote::fake::Fake::default().serve(addr).await?;
            println!("{bound}");
            std::future::pending::<()>().await;
            Ok(())
        }
        c => bail!("unknown command {c}"),
    }
}

fn tempfile_dir(o: &Opts) -> Result<PathBuf> {
    let base = o.store.clone().unwrap_or_else(std::env::temp_dir);
    let d = base.join(format!("rfs-remote-bench.{}", std::process::id()));
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("rfs-remote: {e:#}");
        std::process::exit(1);
    }
}
