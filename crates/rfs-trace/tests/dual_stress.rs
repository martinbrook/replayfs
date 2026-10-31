//! M2: a sync barrier must cover every record committed before it, even
//! while other CPUs hold reserved-but-uncommitted records in the shared
//! ring (seen once on AOSP: a write's stop was processed before its
//! thread's previous exit record, and the write was lost). Many actions
//! interleaving reads and writes, all in dual mode: no differences.

use rfs_store::hashcache::HashCache;
use rfs_trace::{diff, trace_dual, Backend, Command};

#[test]
fn concurrent_actions_agree() {
    if Backend::from_env().unwrap() != Backend::Dual {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("in"), "i").unwrap();
    let script = "for i in $(seq 300); do cat in >/dev/null; echo x > out$i; cat out$i >/dev/null; done";
    let handles: Vec<_> = (0..16)
        .map(|n| {
            let dir = tmp.path().join(n.to_string());
            std::fs::create_dir(&dir).unwrap();
            std::fs::copy(tmp.path().join("in"), dir.join("in")).unwrap();
            std::thread::spawn(move || {
                let cmd = Command {
                    argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
                    env: vec![("PATH".into(), "/usr/bin:/bin".into())],
                    cwd: dir,
                    stdout: None,
                    stderr: None,
                };
                let (p, e) = trace_dual(&cmd, &HashCache::disabled()).unwrap();
                diff(&p, &e)
            })
        })
        .collect();
    for h in handles {
        let d = h.join().unwrap();
        assert!(d.is_empty(), "{d:#?}");
    }
}
