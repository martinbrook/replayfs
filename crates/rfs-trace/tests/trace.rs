use std::fs;
use std::path::{Path, PathBuf};

use rfs_store::hashcache::HashCache;
use rfs_store::{Digest, Observation};
use rfs_trace::{trace_with, Backend, Command, Exit, Trace};

fn run(dir: &Path, script: &str) -> Trace {
    let cmd = Command {
        argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
        env: vec![("PATH".into(), "/usr/bin:/bin".into())],
        cwd: dir.to_path_buf(),
        stdout: None,
        stderr: None,
    };
    trace_with(Backend::from_env().unwrap(), &cmd, &HashCache::disabled()).unwrap()
}

fn obs(t: &Trace, p: &Path) -> Vec<Observation> {
    t.reads.iter().filter(|r| r.path == p).map(|r| r.obs.clone()).collect()
}

#[test]
fn records_reads_negative_lookups_listings_and_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().canonicalize().unwrap();
    fs::write(d.join("in.h"), "int x;\n").unwrap();
    fs::create_dir(d.join("inc")).unwrap();
    fs::write(d.join("inc/a.h"), "").unwrap();
    fs::write(d.join("old"), "stale").unwrap();

    let t = run(
        &d,
        "cat in.h > /dev/null; test -e shadow/in.h; ls inc > /dev/null; \
         echo out > tmp.o; cat tmp.o > /dev/null; mv tmp.o out.o; rm old; exit 3",
    );
    assert_eq!(t.exit, Exit::Code(3));
    assert!(
        t.taints.iter().all(|t| t.kind == rfs_trace::TaintKind::Randomness),
        "{:?}",
        t.taints
    );

    assert!(obs(&t, &d.join("in.h")).contains(&Observation::File {
        hash: Digest::of(b"int x;\n")
    }));
    assert!(obs(&t, &d.join("shadow/in.h")).contains(&Observation::Absent));
    assert!(obs(&t, &d.join("inc"))
        .iter()
        .any(|o| matches!(o, Observation::Dir { .. })));
    // Pre-state of a deleted input.
    assert!(obs(&t, &d.join("old")).contains(&Observation::Kind {
        kind: rfs_store::FileKind::File
    }));
    // The action's own temp output is not an input.
    assert!(obs(&t, &d.join("tmp.o")).is_empty(), "{:?}", obs(&t, &d.join("tmp.o")));

    let w: Vec<PathBuf> = t.written.clone();
    for p in ["tmp.o", "out.o", "old"] {
        assert!(w.contains(&d.join(p)), "{p} not in {w:?}");
    }
    // Executables, and the ELF loader the kernel maps without a syscall.
    assert!(t
        .reads
        .iter()
        .any(|r| r.path.ends_with("cat") && matches!(r.obs, Observation::File { .. })));
    assert!(t.reads.iter().any(|r| r.path.to_string_lossy().contains("ld-linux")));
}

#[test]
fn path_search_misses_are_negative_lookups() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().canonicalize().unwrap();
    fs::create_dir(d.join("bin")).unwrap();
    let cmd = Command {
        argv: vec!["/bin/sh".into(), "-c".into(), "true".into()],
        env: vec![(
            "PATH".into(),
            format!("{}:/usr/bin:/bin", d.join("bin").display()).into(),
        )],
        cwd: d.clone(),
        stdout: None,
        stderr: None,
    };
    // `true` is a builtin in dash; use an external program instead.
    let mut cmd = cmd;
    cmd.argv[2] = "env > /dev/null".into();
    let t = trace_with(Backend::from_env().unwrap(), &cmd, &HashCache::disabled()).unwrap();
    assert_eq!(t.exit, Exit::Code(0));
    // A tool dropped into bin/ later would shadow /usr/bin/env.
    assert!(
        obs(&t, &d.join("bin/env")).contains(&Observation::Absent),
        "{:#?}",
        t.reads
    );
}

/// exit_group while sibling threads sit in syscall stops (ld.lld's worker
/// threads on AOSP 16): ptrace calls on a thread killed in its stop fail with
/// ESRCH. That must not end tracing, or the tracees are never reaped.
#[test]
fn exit_group_with_threads_in_syscalls() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path().canonicalize().unwrap();
    let script = "python3 -I -c '
import os, threading, time
def spin():
    while True:
        os.stat(\"/\"); os.getpid()
for _ in range(16):
    threading.Thread(target=spin, daemon=True).start()
time.sleep(0.05)
os._exit(0)'";
    for _ in 0..200 {
        assert_eq!(run(&d, script).exit, Exit::Code(0));
    }
}
