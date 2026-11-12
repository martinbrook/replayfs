//! M6 shared cache against the in-memory fake (and, with
//! `RFS_TEST_ENDPOINT=grpc://host:port`, against a real bb-storage for the
//! tests that don't need to evict or corrupt blobs).

use std::path::Path;
use std::time::Duration;

use rfs_remote::ac;
use rfs_remote::client::Remote;
use rfs_remote::fake::Fake;
use rfs_remote::sync::{self, FetchOpts, PushOpts};
use rfs_store::remote::RemoteClient;
use rfs_store::{ActionRecord, Digest, Output, Provenance, Store, Write, SCHEMA_VERSION};
use serde_json::json;

async fn fake() -> (Fake, Remote) {
    let f = Fake::default();
    let addr = f.clone().serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut r = Remote::new(&format!("grpc://{addr}"), "").unwrap();
    r.check().await.unwrap();
    (f, r)
}

/// A record under a fresh key0 with a small output, a 5 MiB output
/// (ByteStream) and empty stdout.
fn make_record(s: &Store, tag: &str, origin: &str, created: u64) -> ActionRecord {
    let small = s.cas.put_bytes(format!("small {tag}").as_bytes()).unwrap();
    let big: Vec<u8> = (0..5 << 20).map(|i: u32| (i % 251) as u8 ^ tag.len() as u8).collect();
    let big = s.cas.put_bytes(&big).unwrap();
    let rec = ActionRecord {
        schema: SCHEMA_VERSION,
        key0: Digest::of(format!("key {tag}").as_bytes()),
        reads: vec![],
        writes: vec![
            Write {
                path: "/m/out/small".into(),
                out: Output::File {
                    blob: small,
                    exec: false,
                },
            },
            Write {
                path: "/m/out/big".into(),
                out: Output::File { blob: big, exec: true },
            },
        ],
        exit_code: 0,
        stdout: s.cas.put_bytes(b"").unwrap(),
        stderr: s.cas.put_bytes(format!("warn {tag}").as_bytes()).unwrap(),
        host_fingerprint: Digest::of(b""),
        provenance: Provenance {
            origin: origin.into(),
            created_unix: created,
            host: "a".into(),
            rule: None,
        },
    };
    s.put_record(&rec).unwrap();
    rec
}

fn blobs_of(rec: &ActionRecord, s: &Store) -> Vec<(Digest, u64)> {
    let mut v = vec![rec.stdout, rec.stderr];
    for w in &rec.writes {
        if let Output::File { blob, .. } = &w.out {
            v.push(*blob);
        }
    }
    v.into_iter()
        .map(|d| (d, std::fs::metadata(s.cas.path(&d)).unwrap().len()))
        .collect()
}

fn stores() -> (tempfile::TempDir, Store, Store) {
    let t = tempfile::tempdir().unwrap();
    let a = Store::open(&t.path().join("a")).unwrap();
    let b = Store::open(&t.path().join("b")).unwrap();
    (t, a, b)
}

#[tokio::test]
async fn push_then_replay_on_an_empty_store() {
    let (_t, a, b) = stores();
    let (_f, r) = fake().await;
    let rec = make_record(&a, "x", "ci", 10);
    let st = sync::push_key(&r, &a, &rec.key0, &PushOpts::default()).await.unwrap();
    assert_eq!(st.records, 1);
    assert!(st.blobs_uploaded >= 4, "{st:?}");
    // Second push: nothing new.
    let st = sync::push_key(&r, &a, &rec.key0, &PushOpts::default()).await.unwrap();
    assert_eq!((st.records, st.blobs_uploaded), (0, 0), "{st:?}");

    let l = sync::lookup(&r, &b, &rec.key0, &FetchOpts::default()).await.unwrap();
    assert_eq!((l.fetched, l.rejected), (1, 0));
    assert_eq!(b.records(&rec.key0), vec![rec.clone()]);
    let want = blobs_of(&rec, &a);
    for (d, n) in &want {
        assert_eq!(l.sizes.get(&d.to_hex()), Some(n));
        assert!(!b.cas.contains(d) || *n == 0 || d == &rec.stdout);
    }
    sync::fetch_blobs(&r, &b, &want).await.unwrap();
    for (d, _) in &want {
        assert_eq!(b.cas.read(d).unwrap(), a.cas.read(d).unwrap());
    }
    // Looking up again: already local.
    let l = sync::lookup(&r, &b, &rec.key0, &FetchOpts::default()).await.unwrap();
    assert_eq!((l.fetched, l.present), (0, 1));
}

#[tokio::test]
async fn local_records_are_not_pushed_or_accepted() {
    let (_t, a, b) = stores();
    let (f, r) = fake().await;
    let rec = make_record(&a, "l", "local", 10);
    let st = sync::push_key(&r, &a, &rec.key0, &PushOpts::default()).await.unwrap();
    assert_eq!((st.records, st.skipped), (0, 1));
    assert_eq!(f.ac_len(), 0);
    // Forced into the cache as "local" (a misconfigured writer): readers
    // that accept only ci refuse it.
    let force = PushOpts {
        origin_override: Some("local".into()),
        ..PushOpts::default()
    };
    sync::push_key(&r, &a, &rec.key0, &force).await.unwrap();
    let l = sync::lookup(&r, &b, &rec.key0, &FetchOpts::default()).await.unwrap();
    assert_eq!((l.fetched, l.rejected), (0, 1));
    assert!(b.records(&rec.key0).is_empty());
    // Backfill override to ci: accepted.
    let ci = PushOpts {
        origin_override: Some("ci".into()),
        ..PushOpts::default()
    };
    sync::push_key(&r, &a, &rec.key0, &ci).await.unwrap();
    let l = sync::lookup(&r, &b, &rec.key0, &FetchOpts::default()).await.unwrap();
    assert_eq!(l.fetched, 1);
    assert_eq!(b.records(&rec.key0)[0].provenance.origin, "ci");
}

#[tokio::test]
async fn evicted_blob_hides_the_entry() {
    let (_t, a, b) = stores();
    let (f, r) = fake().await;
    let rec = make_record(&a, "e", "ci", 10);
    sync::push_key(&r, &a, &rec.key0, &PushOpts::default()).await.unwrap();
    let Output::File { blob, .. } = &rec.writes[1].out else {
        panic!()
    };
    assert!(f.evict(&blob.to_hex()));
    let l = sync::lookup(&r, &b, &rec.key0, &FetchOpts::default()).await.unwrap();
    assert_eq!(l.fetched, 0);
    // The writer pushes again: the blob goes back, the entry reappears.
    sync::push_key(&r, &a, &rec.key0, &PushOpts::default()).await.unwrap();
    let l = sync::lookup(&r, &b, &rec.key0, &FetchOpts::default()).await.unwrap();
    assert_eq!(l.fetched, 1);
}

#[tokio::test]
async fn corrupt_blobs_never_enter_the_store() {
    let (_t, a, b) = stores();
    let (f, r) = fake().await;
    let rec = make_record(&a, "c", "ci", 10);
    sync::push_key(&r, &a, &rec.key0, &PushOpts::default()).await.unwrap();
    let want = blobs_of(&rec, &a);
    for (d, n) in &want {
        if *n > 0 {
            assert!(f.corrupt(&d.to_hex()));
        }
    }
    sync::lookup(&r, &b, &rec.key0, &FetchOpts::default()).await.unwrap();
    for (d, n) in &want {
        if *n == 0 {
            continue;
        }
        assert!(sync::fetch_blobs(&r, &b, &[(*d, *n)]).await.is_err(), "{n}");
        assert!(!b.cas.contains(d));
    }
    // A corrupt record blob is refused too.
    let (_t2, a2, b2) = stores();
    let rec2 = make_record(&a2, "c2", "ci", 10);
    sync::push_key(&r, &a2, &rec2.key0, &PushOpts::default()).await.unwrap();
    let res = r.get_ac(&ac::action_key(&rec2.key0).digest).await.unwrap().unwrap();
    let rb = ac::decode(&res)[0].blob;
    assert!(f.corrupt(&rb.0.to_hex()));
    assert!(sync::lookup(&r, &b2, &rec2.key0, &FetchOpts::default()).await.is_err());
    assert!(b2.records(&rec2.key0).is_empty());
}

#[tokio::test]
async fn records_from_two_writers_merge() {
    let (_t, a, b) = stores();
    let t2 = tempfile::tempdir().unwrap();
    let a2 = Store::open(t2.path()).unwrap();
    let (_f, r) = fake().await;
    let r1 = make_record(&a, "m", "ci", 10);
    let mut r2 = make_record(&a2, "m", "ci", 20);
    // Same key0, other output.
    r2.writes.truncate(1);
    a2.put_record(&r2).unwrap();
    sync::push_key(&r, &a, &r1.key0, &PushOpts::default()).await.unwrap();
    sync::push_key(&r, &a2, &r2.key0, &PushOpts::default()).await.unwrap();
    let l = sync::lookup(&r, &b, &r1.key0, &FetchOpts::default()).await.unwrap();
    // a2 holds two records under the key (the original and the truncated one).
    assert_eq!(l.fetched, 3);
}

#[tokio::test]
async fn spool_survives_a_failed_push() {
    let (_t, a, _b) = stores();
    let rec = make_record(&a, "s", "ci", 10);
    a.spool(&rec.key0).unwrap();
    // Cache down: nothing listens there.
    let down = Remote::new("grpc://127.0.0.1:1", "").unwrap();
    let st = sync::drain_spool(&down, &a, &PushOpts::default(), 4).await;
    assert_eq!(st.errors, 1);
    assert_eq!(sync::spooled(&a), vec![rec.key0]);
    // A crash mid-push leaves an in-flight entry; recovery requeues it.
    std::fs::rename(
        a.spool_dir().join(rec.key0.to_hex()),
        a.spool_dir().join(format!(".inflight.{}", rec.key0.to_hex())),
    )
    .unwrap();
    assert!(sync::spooled(&a).is_empty());
    sync::recover_spool(&a);
    assert_eq!(sync::spooled(&a), vec![rec.key0]);
    let (f, r) = fake().await;
    let st = sync::drain_spool(&r, &a, &PushOpts::default(), 4).await;
    assert_eq!((st.errors, st.records), (0, 1));
    assert!(sync::spooled(&a).is_empty());
    assert_eq!(f.ac_len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn daemon_over_the_socket() {
    let (t, a, b) = stores();
    let f = Fake::default();
    let addr = f.clone().serve("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let sock = t.path().join("remote.sock");
    let cfg = rfs_remote::daemon::Config {
        socket: sock.clone(),
        remote: Remote::new(&format!("grpc://{addr}"), "").unwrap(),
        push_store: Some(a.root().to_path_buf()),
        push: PushOpts::default(),
        fetch: FetchOpts::default(),
        jobs: 4,
        store_map: Vec::new(),
    };
    tokio::spawn(rfs_remote::daemon::serve(cfg));
    for _ in 0..100 {
        if rfs_remote::daemon::socket_ready(&sock) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let rec = make_record(&a, "d", "ci", 10);
    a.spool(&rec.key0).unwrap();
    let blobs = blobs_of(&rec, &a);
    let bpath = b.root().to_string_lossy().into_owned();
    let v = tokio::task::spawn_blocking(move || {
        let c = RemoteClient { socket: sock };
        let to = Duration::from_secs(30);
        let flush = c.call(&json!({"op": "flush"}), to).unwrap();
        let look = c
            .call(&json!({"op": "lookup", "store": bpath, "key0": rec.key0.to_hex()}), to)
            .unwrap();
        let req: Vec<_> = blobs.iter().map(|(d, n)| json!([d.to_hex(), n])).collect();
        let fetch = c
            .call(&json!({"op": "fetch", "store": bpath, "blobs": req}), to)
            .unwrap();
        let bad = c.call(&json!({"op": "nope"}), to);
        (flush, look, fetch, bad.is_err(), rec, blobs)
    })
    .await
    .unwrap();
    let (flush, look, fetch, bad, rec, blobs) = v;
    assert_eq!(flush["left"], 0, "{flush}");
    assert_eq!(look["fetched"], 1, "{look}");
    assert!(fetch["bytes"].as_u64().unwrap() > 5 << 20, "{fetch}");
    assert!(bad);
    assert_eq!(b.records(&rec.key0), vec![rec]);
    for (d, _) in blobs {
        assert!(b.cas.contains(&d));
    }
    assert!(Path::new(&b.cas.path(&Digest::of(b""))).exists());
}
