//! Golden traces of small scripted actions, one per tracer behaviour.
//!
//! Each scenario runs in a fresh temp dir; the trace is reduced to what
//! happened inside it (paths as `$T/...`) plus taint kinds, and compared
//! with `tests/golden/<name>.json`. Regenerate with `RFS_UPDATE_GOLDEN=1`.
//!
//! M2: the same goldens are the agreement test for the eBPF backend, so a
//! diff here is either a tracer bug or a deliberate, reviewed policy change.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use rfs_store::hashcache::HashCache;
use rfs_trace::{trace, Command, Trace};
use serde_json::{json, Value};

fn run(dir: &Path, argv: &[&str]) -> Trace {
    let cmd = Command {
        argv: argv.iter().map(Into::into).collect(),
        env: vec![("PATH".into(), "/usr/bin:/bin".into())],
        cwd: dir.to_path_buf(),
        stdout: None,
        stderr: None,
    };
    trace(&cmd, &HashCache::disabled()).unwrap()
}

fn sh(dir: &Path, script: &str) -> Trace {
    run(dir, &["/bin/sh", "-c", script])
}

fn py(dir: &Path, script: &str) -> Trace {
    run(dir, &["/usr/bin/python3", "-I", "-S", "-c", script])
}

fn rel(d: &Path, p: &Path) -> Option<String> {
    p.strip_prefix(d)
        .ok()
        .map(|r| format!("$T/{}", r.display()).trim_end_matches('/').to_string())
}

fn reduce(d: &Path, t: &Trace) -> Value {
    let mut reads: Vec<Value> = t
        .reads
        .iter()
        .filter_map(|r| {
            Some(json!({
                "path": rel(d, &r.path)?,
                "follow": r.follow,
                "obs": serde_json::to_value(&r.obs).unwrap(),
            }))
        })
        .collect();
    reads.sort_by_key(|v| v.to_string());
    let written: Vec<String> = t.written.iter().filter_map(|p| rel(d, p)).collect();
    let renamed_to: Vec<String> = t.renamed_to.iter().filter_map(|p| rel(d, p)).collect();
    let mut taints: Vec<String> = t
        .taints
        .iter()
        .map(|t| serde_json::to_value(&t.kind).unwrap().as_str().unwrap().to_string())
        .filter(|k| k != "randomness")
        .collect();
    taints.sort();
    taints.dedup();
    json!({
        "exit": serde_json::to_value(t.exit).unwrap(),
        "reads": reads,
        "written": written,
        "renamed_to": renamed_to,
        "taints": taints,
    })
}

fn check(name: &str, setup: impl FnOnce(&Path), act: impl FnOnce(&Path) -> Trace) {
    let tmp = tempfile::tempdir().unwrap();
    let d: PathBuf = tmp.path().canonicalize().unwrap();
    setup(&d);
    let got = reduce(&d, &act(&d));
    let golden = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(format!("{name}.json"));
    let pretty = serde_json::to_string_pretty(&got).unwrap() + "\n";
    if std::env::var_os("RFS_UPDATE_GOLDEN").is_some() {
        fs::create_dir_all(golden.parent().unwrap()).unwrap();
        fs::write(&golden, &pretty).unwrap();
        return;
    }
    let want = fs::read_to_string(&golden).unwrap_or_else(|_| panic!("missing {}", golden.display()));
    assert_eq!(pretty, want, "scenario {name} differs from {}", golden.display());
}

fn files(d: &Path, list: &[(&str, &str)]) {
    for (p, c) in list {
        let p = d.join(p);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, c).unwrap();
    }
}

#[test]
fn open_modes() {
    check(
        "open_modes",
        |d| files(d, &[("r", "read"), ("rw", "keep"), ("t", "gone"), ("x", "exists")]),
        |d| {
            py(
                d,
                "import os
os.close(os.open('r', os.O_RDONLY))
os.close(os.open('rw', os.O_RDWR))
os.close(os.open('t', os.O_WRONLY | os.O_TRUNC))
os.close(os.open('new', os.O_WRONLY | os.O_CREAT | os.O_EXCL))
try: os.open('x', os.O_WRONLY | os.O_CREAT | os.O_EXCL)
except FileExistsError: pass
try: os.open('missing', os.O_RDONLY)
except FileNotFoundError: pass
try: os.open('r/sub', os.O_RDONLY)
except NotADirectoryError: pass
os.close(os.open('.', os.O_RDONLY | os.O_DIRECTORY))
",
            )
        },
    );
}

#[test]
fn stat_access_readlink() {
    check(
        "stat_access_readlink",
        |d| {
            files(d, &[("f", "12345")]);
            symlink("f", d.join("l")).unwrap();
            symlink("nowhere", d.join("dangling")).unwrap();
        },
        |d| {
            py(
                d,
                "import os
os.stat('f'); os.lstat('l'); os.stat('l')
os.access('f', os.X_OK)
try: os.stat('nope')
except FileNotFoundError: pass
os.readlink('l')
try: os.readlink('f')
except OSError: pass
try: os.stat('dangling')
except FileNotFoundError: pass
",
            )
        },
    );
}

#[test]
fn directories_and_listings() {
    check(
        "directories_and_listings",
        |d| {
            files(d, &[("in/a", ""), ("in/b", ""), ("big/.keep", "")]);
            for i in 0..2000 {
                fs::write(d.join(format!("big/entry-with-a-long-name-{i:05}")), "").unwrap();
            }
        },
        |d| {
            py(
                d,
                "import os
os.listdir('in')
os.mkdir('out'); open('out/x', 'w').close(); os.listdir('out')
try: os.mkdir('in')
except FileExistsError: pass
try: os.mkdir('no/such')
except FileNotFoundError: pass
os.chdir('in'); open('a').close(); os.chdir('..')
it = os.scandir('big'); next(it)
os._exit(0)
",
            )
        },
    );
}

#[test]
fn removes_renames_links() {
    check(
        "removes_renames_links",
        |d| {
            files(
                d,
                &[
                    ("del", "d"),
                    ("src", "s"),
                    ("a", "A"),
                    ("b", "B"),
                    ("lnk_src", "L"),
                    ("m", "M"),
                    ("indir/f", ""),
                ],
            )
        },
        |d| {
            py(
                d,
                "import os, ctypes
os.unlink('del')
try: os.unlink('absent')
except FileNotFoundError: pass
os.rename('src', 'dst')
libc = ctypes.CDLL(None, use_errno=True)
assert libc.renameat2(-100, b'a', -100, b'b', 2) == 0  # RENAME_EXCHANGE
os.link('lnk_src', 'hard')
os.chmod('m', 0o755)
os.mkdir('tmpd'); open('tmpd/x', 'w').close(); os.rename('tmpd', 'outd'); open('outd/x').close()
os.rename('indir', 'moved')
",
            )
        },
    );
}

#[test]
fn self_written_and_dotdot() {
    check(
        "self_written_and_dotdot",
        |d| files(d, &[("lib64/libx.so", "x"), ("in.txt", "i")]),
        |d| {
            py(
                d,
                "import os
os.makedirs('scratch/bin')
open('scratch/bin/tool', 'w').write('t')
open('scratch/bin/../bin/tool').read()
open('in.txt').read()
open('lib64/../in.txt').read()
open('tmp.o', 'w').write('o'); open('tmp.o').read()
try: open('gen.d')
except FileNotFoundError: pass
open('gen.d', 'w').close()
",
            )
        },
    );
}

#[test]
fn exec_and_interpreters() {
    check(
        "exec_and_interpreters",
        |d| {
            files(d, &[("script.sh", "#!/bin/sh\nexit 0\n")]);
            fs::set_permissions(d.join("script.sh"), std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        },
        |d| sh(d, "./script.sh; ./missing-tool 2>/dev/null; exit 0"),
    );
}

#[test]
fn network_and_namespace_taints() {
    check(
        "network_and_namespace_taints",
        |_| {},
        |d| {
            py(
                d,
                "import socket, os
try: socket.socket(socket.AF_INET6, socket.SOCK_STREAM).close()
except OSError: pass
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try: s.sendto(b'x', ('127.0.0.1', 9))
except OSError: pass
srv = socket.socket(socket.AF_UNIX); srv.bind('sock'); srv.listen()
u = socket.socket(socket.AF_UNIX); u.connect('sock')
try: os.unshare(0)
except Exception: pass
",
            )
        },
    );
}

#[test]
fn threads_and_children() {
    check(
        "threads_and_children",
        |d| files(d, &[("t0", "0"), ("t1", "1"), ("t2", "2"), ("c", "c")]),
        |d| {
            py(
                d,
                "import os, threading
ts = [threading.Thread(target=lambda i=i: open(f't{i}').read()) for i in range(3)]
[t.start() for t in ts]; [t.join() for t in ts]
pid = os.fork()
if pid == 0:
    open('c').read(); open('child.out', 'w').write('x'); os._exit(0)
os.waitpid(pid, 0)
",
            )
        },
    );
}
