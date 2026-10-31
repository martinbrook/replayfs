//! M2 risk E1: records the kernel side could not deliver must make the
//! action uncacheable, never silently shrink its inputs. Runs only with
//! RFS_TRACER=ebpf, in-process (as root), with a 4 KB ring buffer.

use rfs_store::hashcache::HashCache;
use rfs_trace::{trace_with, Backend, Command, TaintKind};

#[test]
fn lost_events_taint_the_action() {
    // The 4 KB ring is this process's own collector, so it needs root;
    // through rfs-traced the daemon's ring is used.
    if Backend::from_env().unwrap() != Backend::Ebpf || unsafe { libc::geteuid() } != 0 {
        return;
    }
    std::env::set_var("RFS_EBPF_RING_BYTES", "4096");
    std::env::set_var("RFS_TRACED", "");
    let tmp = tempfile::tempdir().unwrap();
    let cmd = Command {
        argv: vec![
            "/bin/sh".into(),
            "-c".into(),
            "for i in 1 2 3 4 5 6 7 8; do ls -R /usr/lib >/dev/null; done".into(),
        ],
        env: vec![("PATH".into(), "/usr/bin:/bin".into())],
        cwd: tmp.path().to_path_buf(),
        stdout: None,
        stderr: None,
    };
    let t = trace_with(Backend::Ebpf, &cmd, &HashCache::disabled()).unwrap();
    assert!(
        t.taints
            .iter()
            .any(|t| t.kind == TaintKind::Unobservable && t.detail.contains("events lost")),
        "{:?}",
        t.taints
    );
}
