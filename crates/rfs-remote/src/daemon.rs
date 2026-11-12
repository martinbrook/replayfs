//! The `rfs-remote` daemon (docs/m6-design.md S3): one gRPC channel to the
//! shared cache, a Unix socket for `rfs-exec`, and a background pusher that
//! drains the push spool.
//!
//! Requests (one JSON line per connection, see `rfs_store::remote`):
//!
//! ```text
//! {"op":"ping"}                                   -> {"ok":true}
//! {"op":"lookup","store":S,"key0":K}              -> {"fetched":n,"present":n,"rejected":n,"sizes":{hex:size}}
//! {"op":"fetch","store":S,"blobs":[[hex,size]..]} -> {"bytes":n}
//! {"op":"flush"}                                  -> push stats once the spool is empty
//! ```

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use rfs_store::{Digest, Store};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Mutex;

use crate::client::Remote;
use crate::sync::{self, FetchOpts, PushOpts, PushStats};

pub struct Config {
    pub socket: PathBuf,
    pub remote: Remote,
    /// Writer host: drain this store's push spool.
    pub push_store: Option<PathBuf>,
    pub push: PushOpts,
    pub fetch: FetchOpts,
    pub jobs: usize,
    /// `(inside, host)` prefixes: a client in `rfsd shell --rootfs` names
    /// its store by the path it sees (D18), the daemon opens the host path.
    pub store_map: Vec<(PathBuf, PathBuf)>,
}

struct State {
    remote: Remote,
    stores: std::sync::Mutex<HashMap<PathBuf, Store>>,
    push_store: Option<Store>,
    push: PushOpts,
    fetch: FetchOpts,
    jobs: usize,
    store_map: Vec<(PathBuf, PathBuf)>,
    /// One drain at a time; totals since start.
    drain: Mutex<PushStats>,
    /// Circuit breaker: after the cache was unreachable, lookups fail fast
    /// until this time, so a build with the cache host down doesn't wait a
    /// connect timeout per action.
    down_until: std::sync::Mutex<Option<Instant>>,
    probing: Mutex<()>,
}

/// How long lookups fail fast after the cache was unreachable.
const DOWN_FOR: Duration = Duration::from_secs(15);
/// How long the breaker's probe may take before the cache counts as down.
const PROBE_WITHIN: Duration = Duration::from_secs(5);

fn unreachable(e: &anyhow::Error) -> bool {
    let m = format!("{e:#}").to_lowercase();
    m.contains("unavailable") || m.contains("timed out") || m.contains("deadline") || m.contains("transport")
}

/// The host path for a store path a client sent; longest prefix wins.
fn map_store(map: &[(PathBuf, PathBuf)], p: PathBuf) -> PathBuf {
    map.iter()
        .filter(|(i, _)| p.starts_with(i))
        .max_by_key(|(i, _)| i.components().count())
        .map(|(i, h)| h.join(p.strip_prefix(i).unwrap()))
        .unwrap_or(p)
}

impl State {
    fn store(&self, p: &str) -> Result<Store> {
        let p = PathBuf::from(p);
        if !p.is_absolute() {
            bail!("store path must be absolute");
        }
        let p = map_store(&self.store_map, p);
        let mut m = self.stores.lock().unwrap();
        if let Some(s) = m.get(&p) {
            return Ok(s.clone());
        }
        let s = Store::open(&p)?;
        m.insert(p, s.clone());
        Ok(s)
    }

    async fn drain_once(&self) -> PushStats {
        let Some(store) = &self.push_store else {
            return PushStats::default();
        };
        let mut total = self.drain.lock().await;
        let mut round = PushStats::default();
        // Entries that fail stay in the spool; stop after a round that made
        // no progress so a dead cache doesn't spin.
        loop {
            let st = sync::drain_spool(&self.remote, store, &self.push, self.jobs).await;
            round.add(&st);
            if st.keys == 0 || st.errors == st.keys {
                break;
            }
        }
        total.add(&round);
        round
    }
}

pub async fn serve(cfg: Config) -> Result<()> {
    let mut remote = cfg.remote;
    match remote.check().await {
        Ok(caps) => eprintln!("rfs-remote: cache ok ({caps})"),
        // Keep serving: lookups fail (= misses) until the cache is back.
        Err(e) => eprintln!("rfs-remote: cache check failed: {e:#}; continuing"),
    }
    let push_store = match &cfg.push_store {
        Some(p) => {
            let s = Store::open(p)?;
            sync::recover_spool(&s);
            Some(s)
        }
        None => None,
    };
    let st = Arc::new(State {
        remote,
        stores: Default::default(),
        push_store,
        push: cfg.push,
        fetch: cfg.fetch,
        jobs: cfg.jobs,
        store_map: cfg.store_map,
        drain: Mutex::new(PushStats::default()),
        down_until: std::sync::Mutex::new(None),
        probing: Mutex::new(()),
    });
    if st.push_store.is_some() {
        let st2 = st.clone();
        tokio::spawn(async move {
            loop {
                let r = st2.drain_once().await;
                if r.keys > 0 {
                    eprintln!("rfs-remote: pushed {}", r.json());
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }
    let _ = std::fs::remove_file(&cfg.socket);
    let l = UnixListener::bind(&cfg.socket).with_context(|| format!("binding {}", cfg.socket.display()))?;
    eprintln!("rfs-remote: listening on {}", cfg.socket.display());
    loop {
        let (conn, _) = l.accept().await?;
        let st = st.clone();
        tokio::spawn(async move {
            let _ = handle(st, conn).await;
        });
    }
}

async fn handle(st: Arc<State>, conn: UnixStream) -> Result<()> {
    let (r, mut w) = conn.into_split();
    let mut line = String::new();
    BufReader::new(r).read_line(&mut line).await?;
    let resp = match serde_json::from_str::<Value>(&line) {
        Ok(req) => match op(&st, &req).await {
            Ok(v) => v,
            Err(e) => json!({"error": format!("{e:#}")}),
        },
        Err(e) => json!({"error": format!("bad request: {e}")}),
    };
    let mut out = serde_json::to_vec(&resp)?;
    out.push(b'\n');
    w.write_all(&out).await?;
    Ok(())
}

fn field<'a>(req: &'a Value, k: &str) -> Result<&'a str> {
    req.get(k)
        .and_then(Value::as_str)
        .with_context(|| format!("missing {k}"))
}

async fn op(st: &State, req: &Value) -> Result<Value> {
    let o = field(req, "op")?;
    let remote_op = matches!(o, "lookup" | "fetch");
    if remote_op && st.down_until.lock().unwrap().is_some_and(|t| Instant::now() < t) {
        bail!("cache unreachable (failing fast)");
    }
    let t = Instant::now();
    let r = op_inner(st, o, req).await;
    if let Err(e) = &r {
        eprintln!("rfs-remote: {o} failed after {:.1} s: {e:#}", t.elapsed().as_secs_f64());
    } else if t.elapsed() > Duration::from_secs(10) {
        eprintln!("rfs-remote: {o} took {:.1} s", t.elapsed().as_secs_f64());
    }
    if let Err(e) = &r {
        // Trip only when the cache doesn't answer a probe either: a lookup
        // that timed out behind big transfers on a live cache is one miss,
        // not a reason to turn the next 15 s of lookups into misses (Y4 cold
        // had 1,063 such breaker misses). One probe at a time.
        if remote_op && unreachable(e) {
            if let Ok(_g) = st.probing.try_lock() {
                if !st.remote.probe(PROBE_WITHIN).await {
                    eprintln!(
                        "rfs-remote: cache probe failed; failing fast for {} s",
                        DOWN_FOR.as_secs()
                    );
                    *st.down_until.lock().unwrap() = Some(Instant::now() + DOWN_FOR);
                }
            }
        }
    }
    r
}

async fn op_inner(st: &State, o: &str, req: &Value) -> Result<Value> {
    match o {
        "ping" => Ok(json!({"ok": true})),
        "lookup" => {
            let store = st.store(field(req, "store")?)?;
            let key0 = Digest::from_hex(field(req, "key0")?).context("bad key0")?;
            let l = sync::lookup(&st.remote, &store, &key0, &st.fetch).await?;
            Ok(json!({"fetched": l.fetched, "present": l.present, "rejected": l.rejected, "sizes": l.sizes}))
        }
        "fetch" => {
            let store = st.store(field(req, "store")?)?;
            let blobs = req
                .get("blobs")
                .and_then(Value::as_array)
                .context("missing blobs")?
                .iter()
                .map(|b| {
                    let d = b.get(0).and_then(Value::as_str).and_then(Digest::from_hex)?;
                    Some((d, b.get(1)?.as_u64()?))
                })
                .collect::<Option<Vec<_>>>()
                .context("bad blobs")?;
            let bytes = sync::fetch_blobs(&st.remote, &store, &blobs).await?;
            Ok(json!({"bytes": bytes}))
        }
        "flush" => {
            if st.push_store.is_none() {
                bail!("this daemon does not push (no --push-store)");
            }
            let r = st.drain_once().await;
            let left = sync::spooled(st.push_store.as_ref().unwrap()).len();
            let mut v = r.json();
            v["left"] = json!(left);
            Ok(v)
        }
        o => bail!("unknown op {o:?}"),
    }
}

/// For tests and the CLI: the socket path is usable.
pub fn socket_ready(p: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(p).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn store_map_longest_prefix() {
        let m = vec![
            (PathBuf::from("/rfs/work"), PathBuf::from("/srv/a")),
            (PathBuf::from("/rfs/work/store"), PathBuf::from("/srv/b/store")),
        ];
        assert_eq!(map_store(&m, "/rfs/work/store".into()), PathBuf::from("/srv/b/store"));
        assert_eq!(
            map_store(&m, "/rfs/work/x/store".into()),
            PathBuf::from("/srv/a/x/store")
        );
        assert_eq!(map_store(&m, "/rfs/workx".into()), PathBuf::from("/rfs/workx"));
        assert_eq!(map_store(&m, "/other".into()), PathBuf::from("/other"));
    }
}
