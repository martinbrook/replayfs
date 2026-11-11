//! `rfs-exec`: the action runner Ninja calls through `NINJA_ACTION_WRAPPER`
//! (plan section 3.4).
//!
//! ```text
//! rfs-exec [--rule R] [--out P]... [--depfile D] [--depfile-handoff H] [--console] -- argv...
//! ```
//!
//! 1. Compute `key0` from argv, cwd, the allowlisted environment and the
//!    hash of argv[0].
//! 2. Lookup: for each record under key0 (newest first), re-check every read.
//! 3. Hit: materialize the writes, replay stdout/stderr, return the exit code.
//! 4. Miss: run under the ptrace tracer, classify what it touched, and store a
//!    record if the action is cacheable and succeeded.
//!
//! Environment:
//!
//! | variable            | default |
//! |---------------------|---------|
//! | `RFS_DISABLE=1`     | run the command directly, full environment |
//! | `RFS_STORE`         | `$XDG_CACHE_HOME/replayfs` or `~/.cache/replayfs` |
//! | `RFS_ROOT`          | `:`-separated in-tree roots; default: cwd |
//! | `RFS_ENV_ALLOW`     | `,`-separated env vars passed to actions (see [`DEFAULT_ENV_ALLOW`]) |
//! | `RFS_HOST_PREFIXES` | `:`-separated host allowlist (see [`DEFAULT_HOST_PREFIXES`]) |
//! | `RFS_VERBOSE=1`     | print one line per action to stderr |
//! | `RFS_TRACER`        | `ptrace` (default), `ebpf` or `dual` (M2; see docs/m2-design.md) |
//! | `RFS_TRACED`        | `rfs-traced` socket (default `/run/rfs-traced.sock` if present) |
//! | `RFS_LAZY=1`        | M4: on an rfsd mount, replay outputs as lazy files (no data written; docs/m4-design.md) |
//! | `RFS_SEED_HASHCACHE=0` | don't seed the hash cache with replayed outputs (on by default, decisions D7) |
//! | `RFS_REMOTE`        | M6: `rfs-remote serve` socket; on a local miss, look the action up in the shared cache (docs/m6-design.md S4) |
//! | `RFS_REMOTE_PUSH=1` | M6 writer host (D17): records get origin `ci` and are queued in `<store>/push/` for upload (S5, S7) |
//!
//! Each log line carries a `prof` object (M1+ replay profile): time and
//! counts per phase, see [`Prof`].
//!
//! Every decision is appended to `<store>/log/exec.jsonl`.

mod policy;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CString, OsStr, OsString};
use std::fs;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use policy::{normalize, Class, Policy};
use rfs_store::hashcache::{counters, wait_past, Counters};
use rfs_store::observe::verify;
use rfs_store::record::SCHEMA_VERSION;
use rfs_store::remote::RemoteClient;
use rfs_store::{ActionRecord, Digest, Output, Provenance, Read, Store, Write};
use rfs_trace::{Exit, TaintKind, Trace};
use serde_json::json;

/// Environment passed to actions. Everything else is removed, which is how M0
/// enforces plan 3.5's "env vars outside the allowlist" rule: ptrace cannot
/// see getenv(), so the action simply never gets them.
/// The AOSP part is what soong_ui passes to Ninja (build/soong/ui/build/ninja.go)
/// minus per-user, per-machine and metrics variables (HOME, USER, PWD,
/// CCACHE_*, ASAN_*, TOOLCHAIN_RUSAGE_OUTPUT, SOONG_METRICS_*, CIPD_PROXY_URL).
pub const DEFAULT_ENV_ALLOW: &str = "PATH,OUT_DIR,JAVA_HOME,LANG,LC_ALL,LC_CTYPE,LC_MESSAGES,LC_COLLATE,TZ,TMPDIR,\
     SOURCE_DATE_EPOCH,TARGET_PRODUCT,TARGET_BUILD_VARIANT,TARGET_BUILD_APPS,PYTHONDONTWRITEBYTECODE,\
     EMMA_INSTRUMENT_FRAMEWORK,BUILD_BROKEN_INCORRECT_PARTITION_IMAGES,SOONG_USE_PARTIAL_COMPILE,\
     RUST_BACKTRACE,RUST_LOG";
pub const DEFAULT_HOST_PREFIXES: &str = "/usr:/lib:/lib32:/lib64:/libx32:/bin:/sbin:/etc:/opt";

#[derive(Debug, Default)]
struct Args {
    rule: Option<String>,
    outs: Vec<PathBuf>,
    depfile: Option<PathBuf>,
    /// Patched Ninja (NINJA_DEPFILE_DIR): on a replay hit, write the depfile
    /// here (a real FS) instead of into out/; Ninja reads it from here.
    depfile_handoff: Option<PathBuf>,
    console: bool,
    argv: Vec<OsString>,
}

fn parse_args() -> Result<Args> {
    let mut a = Args::default();
    let mut it = std::env::args_os().skip(1);
    while let Some(arg) = it.next() {
        let mut val = || {
            it.next()
                .with_context(|| format!("{} needs a value", arg.to_string_lossy()))
        };
        match arg.to_str() {
            Some("--rule") => a.rule = Some(val()?.to_string_lossy().into_owned()),
            Some("--out") => a.outs.push(val()?.into()),
            Some("--depfile") => a.depfile = Some(val()?.into()),
            Some("--depfile-handoff") => a.depfile_handoff = Some(val()?.into()),
            Some("--console") => a.console = true,
            Some("--") => {
                a.argv = it.collect();
                break;
            }
            _ => bail!("unexpected argument {:?}", arg),
        }
    }
    if a.argv.is_empty() {
        bail!("usage: rfs-exec [--rule R] [--out P]... [--depfile D] [--depfile-handoff H] [--console] -- argv...");
    }
    Ok(a)
}

fn env_flag(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty() && v != "0")
}

fn split(var: &str, default: &str, sep: char) -> Vec<String> {
    std::env::var(var)
        .unwrap_or_else(|_| default.to_string())
        .split(sep)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Replace this process with `argv` (used for RFS_DISABLE, console actions and
/// errors before anything ran).
/// Whether `dir` (or its nearest existing ancestor) is on a FUSE mount.
fn is_fuse(dir: &Path) -> bool {
    let mut d = dir;
    loop {
        if let Ok(c) = CString::new(d.as_os_str().as_bytes()) {
            let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
            if unsafe { libc::statfs(c.as_ptr(), &mut sf) } == 0 {
                return sf.f_type as i64 == 0x6573_5546;
            }
        }
        match d.parent() {
            Some(p) => d = p,
            None => return false,
        }
    }
}

fn exec_plain(argv: &[OsString]) -> ! {
    let c: Vec<CString> = argv.iter().map(|a| CString::new(a.as_bytes()).unwrap()).collect();
    let mut p: Vec<*const libc::c_char> = c.iter().map(|s| s.as_ptr()).collect();
    p.push(std::ptr::null());
    unsafe { libc::execvp(p[0], p.as_ptr()) };
    eprintln!("rfs-exec: exec {:?}: {}", argv[0], std::io::Error::last_os_error());
    std::process::exit(127);
}

fn which(prog: &OsStr, path: &OsStr, cwd: &Path) -> Option<PathBuf> {
    let p = Path::new(prog);
    if p.components().count() > 1 {
        return Some(cwd.join(p));
    }
    std::env::split_paths(path)
        .map(|d| d.join(p))
        .find(|c| fs::metadata(c).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
}

/// Per-action profile (M1+ P1), logged as `prof` in exec.jsonl. Times in
/// microseconds.
#[derive(Default)]
struct Prof {
    /// key0: hashing argv[0].
    key0_us: u64,
    /// From the start of main() to key0 hashing: argument and environment
    /// set-up, PATH lookup, opening the store.
    pre_us: u64,
    key0_hc: Counters,
    /// Records under key0: count, JSON bytes read, read+parse time.
    records: u64,
    record_bytes: u64,
    records_us: u64,
    /// Read checks by "<where>.<observation>", where = out | src | host.
    verify: BTreeMap<String, (u64, u64)>,
    /// Hash-cache activity during read checks, by where.
    verify_hc: BTreeMap<&'static str, Counters>,
    /// Writing outputs (reflink/copy + rename, dirs, symlinks, deletes),
    /// stdout/stderr included.
    replay_us: u64,
    files: u64,
    copied: u64,
    /// M4: outputs linked lazily on rfsd (no data written, not seeded).
    lazy: u64,
    handoff: u64,
    seed_us: u64,
    seeded: u64,
    /// M6: shared-cache lookup + fetch time, bytes fetched, outcome.
    remote_us: u64,
    remote_bytes: u64,
    remote: &'static str,
    remote_err: String,
}

fn us(t: Instant) -> u64 {
    t.elapsed().as_micros() as u64
}

fn hc_json(c: &Counters) -> serde_json::Value {
    json!({"hit": c.hits, "miss": c.misses, "oid": c.oid, "bytes": c.hashed_bytes,
           "hash_us": c.hash_ns / 1000, "lookup_us": c.lookup_ns / 1000})
}

impl Prof {
    fn to_json(&self) -> serde_json::Value {
        json!({
            "key0_us": self.key0_us,
            "pre_us": self.pre_us,
            "key0_hc": hc_json(&self.key0_hc),
            "records": self.records,
            "record_bytes": self.record_bytes,
            "records_us": self.records_us,
            "verify": self.verify.iter().map(|(k, (n, t))| (k.clone(), json!([n, t]))).collect::<serde_json::Map<_, _>>(),
            "verify_hc": self.verify_hc.iter().map(|(k, c)| (k.to_string(), hc_json(c))).collect::<serde_json::Map<_, _>>(),
            "replay_us": self.replay_us,
            "files": self.files,
            "copied": self.copied,
            "lazy": self.lazy,
            "handoff": self.handoff,
            "seed_us": self.seed_us,
            "seeded": self.seeded,
            "remote_us": self.remote_us,
            "remote_bytes": self.remote_bytes,
            "remote": self.remote,
            "remote_err": self.remote_err,
        })
    }
}

fn obs_name(o: &rfs_store::Observation) -> &'static str {
    use rfs_store::Observation as O;
    match o {
        O::Absent => "absent",
        O::Kind { .. } => "kind",
        O::Stat { .. } => "stat",
        O::File { .. } => "file",
        O::Dir { .. } => "dir",
        O::Link { .. } => "link",
    }
}

struct Ctx {
    args: Args,
    cwd: PathBuf,
    env: Vec<(OsString, OsString)>,
    store: Store,
    policy: Policy,
    key0: Digest,
    verbose: bool,
    started: Instant,
    t_main_unix: f64,
    out_dir: PathBuf,
    prof: RefCell<Prof>,
    /// M6 shared cache (`RFS_REMOTE`).
    remote: Option<RemoteClient>,
    /// M6 writer host (`RFS_REMOTE_PUSH=1`).
    push: bool,
}

/// A record whose reads all hold but some of whose blobs are not in the
/// local CAS (M6: fetchable from the shared cache).
type Candidate = (ActionRecord, Vec<Digest>);

impl Ctx {
    fn new(args: Args, t_main: Instant) -> Result<Ctx> {
        let cwd = std::env::current_dir()?;
        let allow: BTreeSet<String> = split("RFS_ENV_ALLOW", DEFAULT_ENV_ALLOW, ',').into_iter().collect();
        let mut env: Vec<(OsString, OsString)> = std::env::vars_os()
            .filter(|(k, _)| k.to_str().is_some_and(|k| allow.contains(k)))
            .collect();
        env.sort();

        let mut args = args;
        let path_var = env
            .iter()
            .find(|(k, _)| k == "PATH")
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        let prog = which(&args.argv[0], &path_var, &cwd).with_context(|| format!("{:?} not found", args.argv[0]))?;
        args.argv[0] = prog.clone().into_os_string();

        let mut roots = Vec::new();
        for r in split("RFS_ROOT", &cwd.to_string_lossy(), ':') {
            let r = normalize(&cwd.join(r));
            if let Ok(c) = r.canonicalize() {
                roots.push(c);
            }
            roots.push(r);
        }
        let mut tmp_dirs = vec![PathBuf::from("/tmp"), PathBuf::from("/var/tmp")];
        if let Some((_, t)) = env.iter().find(|(k, _)| k == "TMPDIR") {
            tmp_dirs.push(normalize(Path::new(t)));
        }
        let declared_outputs = args
            .outs
            .iter()
            .chain(args.depfile.iter())
            .map(|o| normalize(&cwd.join(o)))
            .collect();
        let policy = Policy {
            roots,
            host_prefixes: split("RFS_HOST_PREFIXES", DEFAULT_HOST_PREFIXES, ':')
                .into_iter()
                .map(PathBuf::from)
                .collect(),
            tmp_dirs,
            declared_outputs,
        };

        let store = Store::open(&Store::default_root())?;
        let mut prof = Prof {
            pre_us: us(t_main),
            ..Prof::default()
        };
        let (t, c0) = (Instant::now(), counters());
        let tool = store
            .hashes
            .hash_file(&prog)
            .with_context(|| format!("hashing {}", prog.display()))?;
        prof.key0_us = us(t);
        prof.key0_hc = counters() - c0;
        let out_dir = normalize(
            &cwd.join(
                env.iter()
                    .find(|(k, _)| k == "OUT_DIR")
                    .map(|(_, v)| PathBuf::from(v))
                    .unwrap_or_else(|| "out".into()),
            ),
        );
        let key = json!({
            "schema": SCHEMA_VERSION,
            "argv": args.argv.iter().map(|a| a.to_string_lossy()).collect::<Vec<_>>(),
            "cwd": cwd,
            "env": env.iter().map(|(k, v)| format!("{}={}", k.to_string_lossy(), v.to_string_lossy())).collect::<Vec<_>>(),
            "tool": tool,
        });
        let key0 = Digest::of(&serde_json::to_vec(&key)?);
        Ok(Ctx {
            args,
            cwd,
            env,
            store,
            policy,
            key0,
            verbose: env_flag("RFS_VERBOSE"),
            started: Instant::now(),
            t_main_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0)
                - t_main.elapsed().as_secs_f64(),
            out_dir,
            prof: RefCell::new(prof),
            remote: RemoteClient::from_env(),
            push: env_flag("RFS_REMOTE_PUSH"),
        })
    }

    fn log(&self, result: &str, extra: serde_json::Value) {
        let mut v = json!({
            "ts": SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0),
            "result": result,
            "key0": self.key0,
            "rule": self.args.rule,
            "outs": self.args.outs,
            "cwd": self.cwd,
            "ms": self.started.elapsed().as_millis() as u64,
            // Wall-clock main() entry: with `ts` and Ninja's own edge times,
            // the dispatch profile splits an edge into spawn + exec before
            // main(), our timers, and logging + exit (ninja-log.py).
            "t_main": self.t_main_unix,
            "prof": self.prof.borrow().to_json(),
        });
        if let (Some(m), serde_json::Value::Object(e)) = (v.as_object_mut(), extra) {
            m.extend(e);
        }
        if self.verbose {
            eprintln!("rfs-exec: {result} {}", v);
        }
        if let Err(e) = self.store.log("exec", &v) {
            eprintln!("rfs-exec: writing log: {e:#}");
        }
    }

    /// `<store>/log/dual.jsonl`: one line per action, `diffs` empty when the
    /// two tracers agreed.
    /// `t` without the reads and writes the policy drops (the JVM's
    /// hsperfdata, the action's own /proc, ...): they never reach a record,
    /// so differences in them don't matter to dual mode.
    fn recorded_part(&self, t: &rfs_trace::Trace) -> rfs_trace::Trace {
        let mut t = t.clone();
        t.reads
            .retain(|r| self.policy.classify_read(&r.path, &r.obs, &t.pids) != Class::Drop);
        let pids = t.pids.clone();
        t.written
            .retain(|w| self.policy.classify_write(w, &pids) != Class::Drop);
        t
    }

    fn log_dual(&self, diffs: &[(String, String)]) {
        let v = json!({
            "key0": self.key0,
            "rule": self.args.rule,
            "outs": self.args.outs,
            "agree": diffs.is_empty(),
            "diffs": diffs.iter().map(|(k, d)| json!({"kind": k, "detail": d})).collect::<Vec<_>>(),
        });
        if let Err(e) = self.store.log("dual", &v) {
            eprintln!("rfs-exec: writing dual log: {e:#}");
        }
    }

    /// First record under key0 whose reads all still hold, or the first
    /// mismatching path of the newest record (for the log).
    fn place(&self, p: &Path) -> &'static str {
        if p.starts_with(&self.out_dir) {
            "out"
        } else if self.policy.roots.iter().any(|r| p.starts_with(r)) {
            "src"
        } else {
            "host"
        }
    }

    /// `verify` with time and hash-cache activity added to the profile.
    fn verify_prof(&self, r: &Read, written: &BTreeSet<PathBuf>) -> bool {
        let place = self.place(&r.path);
        let (t, c0) = (Instant::now(), counters());
        let ok = verify(r, &self.store.hashes, written);
        let dt = us(t);
        let dc = counters() - c0;
        let mut p = self.prof.borrow_mut();
        let e = p.verify.entry(format!("{place}.{}", obs_name(&r.obs))).or_default();
        e.0 += 1;
        e.1 += dt;
        if dc != Counters::default() {
            let h = p.verify_hc.entry(place).or_default();
            h.hits += dc.hits;
            h.misses += dc.misses;
            h.hashed_bytes += dc.hashed_bytes;
            h.hash_ns += dc.hash_ns;
            h.lookup_ns += dc.lookup_ns;
            h.oid += dc.oid;
        }
        ok
    }

    fn lookup(&self) -> (Option<ActionRecord>, Option<PathBuf>) {
        let (hit, mismatch, _) = self.lookup_full();
        (hit, mismatch)
    }

    fn lookup_full(&self) -> (Option<ActionRecord>, Option<PathBuf>, Option<Candidate>) {
        let mut first_mismatch = None;
        let mut candidate = None;
        let t = Instant::now();
        let (recs, bytes) = self.store.records_sized(&self.key0);
        {
            let mut p = self.prof.borrow_mut();
            p.records = recs.len() as u64;
            p.record_bytes = bytes;
            p.records_us = us(t);
        }
        for rec in recs {
            let written: BTreeSet<PathBuf> = rec.writes.iter().map(|w| w.path.clone()).collect();
            let bad = rec.reads.iter().find(|r| !self.verify_prof(r, &written));
            let mut missing: Vec<Digest> = rec
                .writes
                .iter()
                .filter_map(|w| match &w.out {
                    Output::File { blob, .. } => Some(*blob),
                    _ => None,
                })
                .chain([rec.stdout, rec.stderr])
                .filter(|d| !self.store.cas.contains(d))
                .collect();
            missing.sort();
            missing.dedup();
            match bad {
                None if missing.is_empty() => return (Some(rec), None, None),
                None => {
                    first_mismatch = first_mismatch.or(Some(PathBuf::from("<missing blob>")));
                    if candidate.is_none() {
                        candidate = Some((rec, missing));
                    }
                }
                Some(r) => first_mismatch = first_mismatch.or(Some(r.path.clone())),
            }
        }
        (None, first_mismatch, candidate)
    }

    /// M6 (docs/m6-design.md S4): after a local miss, fetch this key0's
    /// records from the shared cache into the local store, verify their
    /// reads here exactly like local records, and fetch the chosen record's
    /// blobs (each BLAKE3-checked by the daemon) before anything is written.
    /// Any failure is a miss.
    fn lookup_remote(&self) -> Option<ActionRecord> {
        let c = self.remote.as_ref()?;
        let t = Instant::now();
        let r = self.lookup_remote_inner(c);
        let mut p = self.prof.borrow_mut();
        p.remote_us = us(t);
        match r {
            Ok(Some((rec, bytes))) => {
                p.remote = "hit";
                p.remote_bytes = bytes;
                Some(rec)
            }
            Ok(None) => {
                p.remote = "miss";
                None
            }
            Err(e) => {
                p.remote = "error";
                p.remote_err = format!("{e:#}");
                if self.verbose {
                    eprintln!("rfs-exec: shared cache: {e:#}");
                }
                None
            }
        }
    }

    fn lookup_remote_inner(&self, c: &RemoteClient) -> Result<Option<(ActionRecord, u64)>> {
        let root = std::path::absolute(self.store.root())?;
        let v = c.call(
            &json!({"op": "lookup", "store": root, "key0": self.key0.to_hex()}),
            std::time::Duration::from_secs(60),
        )?;
        if v["fetched"].as_u64().unwrap_or(0) + v["present"].as_u64().unwrap_or(0) == 0 {
            return Ok(None);
        }
        let (hit, _, cand) = self.lookup_full();
        if let Some(rec) = hit {
            return Ok(Some((rec, 0)));
        }
        let Some((rec, missing)) = cand else { return Ok(None) };
        let mut blobs = Vec::new();
        let mut total = 0;
        for d in &missing {
            let Some(n) = v["sizes"][d.to_hex()].as_u64() else {
                return Ok(None);
            };
            total += n;
            blobs.push(json!([d.to_hex(), n]));
        }
        // Generous: large images over a slow link.
        let timeout = std::time::Duration::from_secs(120 + total / (5 << 20));
        let f = c.call(&json!({"op": "fetch", "store": root, "blobs": blobs}), timeout)?;
        if missing.iter().any(|d| !self.store.cas.contains(d)) {
            bail!("fetch left blobs missing");
        }
        Ok(Some((rec, f["bytes"].as_u64().unwrap_or(0))))
    }

    fn replay(&self, rec: &ActionRecord) -> Result<i32> {
        let t = Instant::now();
        let seed = std::env::var_os("RFS_SEED_HASHCACHE").is_none_or(|v| v != "0");
        let mut seeds: Vec<(&Path, &Digest)> = Vec::new();
        let (mut files, mut copied, mut lazy, mut handoff) = (0, 0, 0, 0);
        let lazy_ok = std::env::var_os("RFS_LAZY").is_some_and(|v| v == "1");
        let mut on_fuse: BTreeMap<PathBuf, bool> = BTreeMap::new();
        let umask = unsafe {
            let m = libc::umask(0o022);
            libc::umask(m);
            m
        } as u32;
        let mut writes: Vec<&Write> = rec.writes.iter().collect();
        writes.sort_by(|a, b| a.path.cmp(&b.path));
        let depfile = self.args.depfile.as_ref().map(|d| normalize(&self.cwd.join(d)));
        for w in writes {
            let p = &w.path;
            match &w.out {
                Output::Deleted => match fs::symlink_metadata(p) {
                    Ok(m) if m.is_dir() => fs::remove_dir_all(p)?,
                    Ok(_) => fs::remove_file(p)?,
                    Err(_) => {}
                },
                Output::Dir => fs::create_dir_all(p)?,
                Output::File { blob, exec } => {
                    let is_dep = depfile.as_deref() == Some(p.as_path());
                    if is_dep {
                        if let Some(h) = &self.args.depfile_handoff {
                            // Ninja reads the handoff copy, then deletes the
                            // out/ path as usual; nothing is written to out/.
                            fs::write(h, self.store.cas.read(blob)?)
                                .with_context(|| format!("handing over {}", h.display()))?;
                            files += 1;
                            handoff += 1;
                            continue;
                        }
                    }
                    // Depfiles stay byte-copied (L6): Ninja reads each one
                    // on its single thread, so it must be in page cache.
                    let dir = p.parent().unwrap_or(Path::new("/")).to_path_buf();
                    let try_lazy = lazy_ok && !is_dep && *on_fuse.entry(dir.clone()).or_insert_with(|| is_fuse(&dir));
                    if try_lazy
                        && self
                            .store
                            .cas
                            .link_lazy(blob, p, *exec, umask)
                            .with_context(|| format!("linking {}", p.display()))?
                    {
                        files += 1;
                        lazy += 1;
                        continue;
                    }
                    let cloned = self
                        .store
                        .cas
                        .materialize(blob, p, *exec, umask, depfile.as_deref() == Some(p.as_path()))
                        .with_context(|| format!("replaying {}", p.display()))?;
                    files += 1;
                    copied += u64::from(!cloned);
                    if seed {
                        seeds.push((p, blob));
                    }
                }
                Output::Symlink { target } => {
                    if fs::symlink_metadata(p).is_ok() {
                        fs::remove_file(p)?;
                    }
                    std::os::unix::fs::symlink(target, p)?;
                }
            }
        }
        std::io::stdout().write_all(&self.store.cas.read(&rec.stdout)?)?;
        std::io::stderr().write_all(&self.store.cas.read(&rec.stderr)?)?;
        let mut p = self.prof.borrow_mut();
        p.replay_us = us(t);
        p.files = files;
        p.copied = copied;
        p.lazy = lazy;
        p.handoff = handoff;
        // Seed only after every write is in its final place: a later write
        // of the same record (a delete, a rename over it) would change the
        // file's stat anyway, but this keeps the rule simple.
        if !seeds.is_empty() {
            let t = Instant::now();
            let newest = seeds.iter().filter_map(|(p, d)| self.store.hashes.seed(p, d)).max();
            if let Some(ct) = newest {
                wait_past(ct);
            }
            p.seed_us = us(t);
            p.seeded = counters().seeded;
        }
        Ok(rec.exit_code)
    }

    /// Final state of every in-tree written path.
    fn capture_writes(&self, trace: &Trace, uncacheable: &mut Vec<String>) -> Result<Vec<Write>> {
        let mut paths: BTreeSet<PathBuf> = BTreeSet::new();
        for p in &trace.written {
            match self.policy.classify_write(p, &trace.pids) {
                Class::Tree => {
                    paths.insert(p.clone());
                }
                Class::Uncacheable(why) => uncacheable.push(why),
                Class::Drop | Class::Host => {}
            }
        }
        // A directory renamed into place brings its whole subtree.
        let mut stack: Vec<PathBuf> = trace
            .renamed_to
            .iter()
            // Not is_dir(): `ln -sf /sys/kernel/debug d` renames a symlink
            // into place, and its target is not part of the output.
            .filter(|p| paths.contains(*p) && p.symlink_metadata().is_ok_and(|m| m.is_dir()))
            .cloned()
            .collect();
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).with_context(|| format!("listing {}", d.display()))? {
                let p = e?.path();
                if p.symlink_metadata()
                    .with_context(|| format!("capturing {}", p.display()))?
                    .is_dir()
                {
                    stack.push(p.clone());
                }
                paths.insert(p);
            }
        }
        let mut writes = Vec::new();
        for path in paths {
            let out = match fs::symlink_metadata(&path) {
                Err(e) if rfs_store::observe::is_absent(&e) => Output::Deleted,
                Err(e) => return Err(e).with_context(|| format!("capturing {}", path.display())),
                Ok(m) if m.file_type().is_symlink() => Output::Symlink {
                    target: fs::read_link(&path).with_context(|| format!("capturing {}", path.display()))?,
                },
                Ok(m) if m.is_dir() => Output::Dir,
                Ok(m) if m.is_file() => Output::File {
                    blob: self
                        .store
                        .cas
                        .put_file(&path)
                        .with_context(|| format!("capturing {}", path.display()))?,
                    exec: m.permissions().mode() & 0o111 != 0,
                },
                Ok(_) => {
                    uncacheable.push(format!("special file output: {}", path.display()));
                    continue;
                }
            };
            writes.push(Write { path, out });
        }
        Ok(writes)
    }

    fn run_and_record(&self, mismatch: Option<PathBuf>) -> Result<i32> {
        let (out_r, out_w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)?;
        let (err_r, err_w) = nix::unistd::pipe2(nix::fcntl::OFlag::O_CLOEXEC)?;
        let tee = |r: OwnedFd, to_stderr: bool| {
            std::thread::spawn(move || {
                let mut f = fs::File::from(r);
                let mut all = Vec::new();
                let mut buf = [0u8; 65536];
                while let Ok(n) = f.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    all.extend_from_slice(&buf[..n]);
                    let _ = if to_stderr {
                        std::io::stderr().write_all(&buf[..n])
                    } else {
                        std::io::stdout().write_all(&buf[..n])
                    };
                }
                all
            })
        };
        // Declared outputs that don't exist yet. If the action leaves one of
        // them unwritten, a clean build lacks it too, so the record can say
        // "absent" (decisions C4).
        let pre_absent: BTreeSet<PathBuf> = self
            .policy
            .declared_outputs
            .iter()
            .filter(|o| fs::symlink_metadata(o).is_err_and(|e| rfs_store::observe::is_absent(&e)))
            .cloned()
            .collect();
        let t_out = tee(out_r, false);
        let t_err = tee(err_r, true);

        let cmd = rfs_trace::Command {
            argv: self.args.argv.clone(),
            env: self.env.clone(),
            cwd: self.cwd.clone(),
            stdout: Some(out_w.as_raw_fd()),
            stderr: Some(err_w.as_raw_fd()),
        };
        let traced = rfs_trace::Backend::from_env().and_then(|b| match b {
            // M2 validation: record with ptrace, log every difference the
            // eBPF backend saw on the same execution.
            rfs_trace::Backend::Dual => rfs_trace::trace_dual(&cmd, &self.store.hashes).map(|(p, e)| {
                self.log_dual(&rfs_trace::diff(&self.recorded_part(&p), &self.recorded_part(&e)));
                p
            }),
            b => rfs_trace::trace_with(b, &cmd, &self.store.hashes),
        });
        drop(out_w);
        drop(err_w);
        let stdout = t_out.join().unwrap_or_default();
        let stderr = t_err.join().unwrap_or_default();
        let trace = traced?;

        let code = match trace.exit {
            Exit::Code(c) => c,
            Exit::Signal(s) => 128 + s,
        };
        let mut uncacheable: Vec<String> = Vec::new();
        let mut notes: Vec<String> = Vec::new();
        for t in &trace.taints {
            match t.kind {
                // glibc and many runtimes call getrandom() routinely
                // (malloc, hash seeds); outputs that depend on it are already
                // non-reproducible in a clean build.
                TaintKind::Randomness => notes.push(format!("{:?}: {}", t.kind, t.detail)),
                _ => uncacheable.push(format!("{:?}: {}", t.kind, t.detail)),
            }
        }

        let mut reads: Vec<Read> = Vec::new();
        let mut host = Vec::new();
        for r in &trace.reads {
            match self.policy.classify_read(&r.path, &r.obs, &trace.pids) {
                Class::Tree => reads.push(r.clone()),
                Class::Host => {
                    host.push(r.clone());
                    reads.push(r.clone());
                }
                Class::Drop => {}
                Class::Uncacheable(why) => uncacheable.push(why),
            }
        }
        // The action has already run; failing to capture an output (e.g. a
        // file it left unreadable) must not fail the build, only the record.
        let mut writes = self.capture_writes(&trace, &mut uncacheable).unwrap_or_else(|e| {
            uncacheable.push(format!("could not capture outputs: {e:#}"));
            Vec::new()
        });
        for o in &self.policy.declared_outputs {
            let state = writes.iter().find(|w| &normalize(&w.path) == o).map(|w| &w.out);
            match state {
                Some(out) if *out != Output::Deleted => {}
                // Absent before and after: replay leaves it absent, exactly
                // like a clean run (javac's anno.srcjar without processors).
                _ if pre_absent.contains(o) && fs::symlink_metadata(o).is_err() => {
                    if state.is_none() {
                        writes.push(Write {
                            path: o.clone(),
                            out: Output::Deleted,
                        });
                    }
                }
                // Existed and was left alone after the action compared it
                // (`cmp -s new old || mv`, symbols_map -write_if_changed):
                // the content read is in the record, so a hit needs the same
                // old content, and the output is that content.
                None if !pre_absent.contains(o)
                    && fs::symlink_metadata(o).is_ok_and(|m| m.is_file())
                    && reads
                        .iter()
                        .any(|r| &normalize(&r.path) == o && matches!(r.obs, rfs_store::Observation::File { .. })) =>
                {
                    writes.push(Write {
                        path: o.clone(),
                        out: Output::File {
                            blob: self.store.cas.put_file(o)?,
                            exec: fs::metadata(o)?.permissions().mode() & 0o111 != 0,
                        },
                    });
                }
                // Existed and was left alone without being read: a replay in
                // a clean build would lack it.
                _ => uncacheable.push(format!("declared output not written: {}", o.display())),
            }
        }
        uncacheable.sort();
        uncacheable.dedup();
        uncacheable.truncate(50);

        let extra = json!({
            "mismatch": mismatch,
            "exit": code,
            "reads": reads.len(),
            "writes": writes.len(),
            "uncacheable": uncacheable,
            "notes": notes,
        });
        if code != 0 || !matches!(trace.exit, Exit::Code(_)) {
            self.log("failed", extra);
        } else if !uncacheable.is_empty() {
            self.log("uncacheable", extra);
        } else {
            host.sort();
            let rec = ActionRecord {
                schema: SCHEMA_VERSION,
                key0: self.key0,
                reads,
                writes,
                exit_code: code,
                stdout: self.store.cas.put_bytes(&stdout)?,
                stderr: self.store.cas.put_bytes(&stderr)?,
                host_fingerprint: Digest::of(&serde_json::to_vec(&host)?),
                provenance: Provenance {
                    // D17: only writer hosts push, and their records are "ci".
                    origin: if self.push { "ci" } else { "local" }.into(),
                    created_unix: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
                    host: nix::unistd::gethostname()
                        .map(|h| h.to_string_lossy().into_owned())
                        .unwrap_or_default(),
                    rule: self.args.rule.clone(),
                },
            };
            self.store.put_record(&rec)?;
            if self.push {
                // Queue for the shared cache; `rfs-remote` uploads it.
                if let Err(e) = self.store.spool(&self.key0) {
                    eprintln!("rfs-exec: queueing for the shared cache: {e:#}");
                }
            }
            self.log("miss", extra);
        }
        Ok(code)
    }
}

fn main() {
    let t_main = Instant::now();
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("rfs-exec: {e:#}");
            std::process::exit(2);
        }
    };
    if env_flag("RFS_DISABLE") || args.console {
        exec_plain(&args.argv);
    }
    let argv = args.argv.clone();
    let ctx = match Ctx::new(args, t_main) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("rfs-exec: {e:#}; running uncached");
            exec_plain(&argv);
        }
    };
    let (mut hit, mismatch) = ctx.lookup();
    if hit.is_none() {
        hit = ctx.lookup_remote();
    }
    let code = match hit {
        Some(rec) => match ctx.replay(&rec) {
            Ok(code) => {
                ctx.log("hit", json!({}));
                code
            }
            Err(e) => {
                eprintln!("rfs-exec: replay failed ({e:#}); running");
                ctx.run_and_record(Some("<replay failed>".into())).unwrap_or_else(|e| {
                    eprintln!("rfs-exec: {e:#}");
                    1
                })
            }
        },
        None => ctx.run_and_record(mismatch).unwrap_or_else(|e| {
            eprintln!("rfs-exec: {e:#}");
            1
        }),
    };
    let _ = std::io::stdout().flush();
    std::process::exit(code);
}
