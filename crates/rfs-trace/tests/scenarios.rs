//! Golden traces of small scripted actions, one per tracer behaviour.
//!
//! Each scenario runs in a fresh temp dir; the trace is reduced to what
//! happened inside it (paths as `$T/...`) plus taint kinds, and compared
//! with `tests/golden/<name>.json`. Regenerate with `RFS_UPDATE_GOLDEN=1`.
//!
//! M2: the same goldens are the agreement test for the eBPF backend
//! (`RFS_TRACER=ebpf`, as root), so a diff here is either a tracer bug or a
//! deliberate, reviewed policy change.

use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use rfs_store::hashcache::HashCache;
use rfs_trace::{trace_with, Backend, Command, Trace};
use serde_json::{json, Value};

thread_local! {
    static BACKEND: std::cell::Cell<Backend> = const { std::cell::Cell::new(Backend::Ptrace) };
}

fn run(dir: &Path, argv: &[&str]) -> Trace {
    let backend = BACKEND.get();
    if backend == Backend::Dual {
        let cmd = command(dir, argv);
        let (p, e) = rfs_trace::trace_dual(&cmd, &HashCache::disabled()).unwrap();
        let d = rfs_trace::diff(&p, &e);
        assert!(d.is_empty(), "dual mode: ptrace and eBPF disagree on {argv:?}: {d:#?}");
        return p;
    }
    run_with(backend, dir, argv)
}

/// The whole trace, not just the scenario dir: the loader, libc, locale and
/// /proc reads must agree between backends too.
fn full(d: &Path, t: &Trace) -> Value {
    let norm = |s: String| proc_pids(&s.replace(d.to_str().unwrap(), "$T"));
    let mut reads: Vec<String> = t
        .reads
        .iter()
        .map(|r| norm(serde_json::to_string(r).unwrap()))
        .collect();
    reads.sort();
    let mut taints: Vec<String> = t.taints.iter().map(|t| format!("{:?}", t.kind)).collect();
    taints.sort();
    taints.dedup();
    let mut written: Vec<String> = t.written.iter().map(|p| norm(p.display().to_string())).collect();
    written.sort();
    json!({ "exit": serde_json::to_value(t.exit).unwrap(), "reads": reads, "written": written, "taints": taints })
}

/// `/proc/1234/...` -> `/proc/PID/...`: pids differ between two runs.
fn proc_pids(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("/proc/") {
        out.push_str(&rest[..i + 6]);
        rest = &rest[i + 6..];
        let n = rest.bytes().take_while(u8::is_ascii_digit).count();
        if n > 0 {
            out.push_str("PID");
            rest = &rest[n..];
        }
    }
    out + rest
}

fn command(dir: &Path, argv: &[&str]) -> Command {
    Command {
        argv: argv.iter().map(Into::into).collect(),
        env: vec![("PATH".into(), "/usr/bin:/bin".into())],
        cwd: dir.to_path_buf(),
        stdout: None,
        stderr: None,
    }
}

fn run_with(backend: Backend, dir: &Path, argv: &[&str]) -> Trace {
    trace_with(backend, &command(dir, argv), &HashCache::disabled()).unwrap()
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

fn check(name: &str, setup: impl Fn(&Path), act: impl Fn(&Path) -> Trace) {
    let backend = Backend::from_env().unwrap();
    let once = |b: Backend| {
        BACKEND.set(b);
        let tmp = tempfile::tempdir().unwrap();
        let d: PathBuf = tmp.path().canonicalize().unwrap();
        setup(&d);
        let t = act(&d);
        (reduce(&d, &t), full(&d, &t))
    };
    let (got, whole) = once(backend);
    if backend == Backend::Ebpf {
        let (_, reference) = once(Backend::Ptrace);
        if whole != reference {
            let diff = |k: &str| {
                let l: Vec<&Value> = whole[k]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|v| !reference[k].as_array().unwrap().contains(v))
                    .collect();
                let r: Vec<&Value> = reference[k]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|v| !whole[k].as_array().unwrap().contains(v))
                    .collect();
                format!("{k}: eBPF only {l:#?}\n{k}: ptrace only {r:#?}\n")
            };
            panic!(
                "scenario {name}: backends disagree (exit {} vs {})\n{}{}{}",
                whole["exit"],
                reference["exit"],
                diff("reads"),
                diff("written"),
                diff("taints")
            );
        }
    }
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
            files(
                d,
                &[
                    ("f", "12345"),
                    ("pathfile", "f\0"),
                    ("emptyfile", &format!("{}\0", "x".repeat(4096))),
                ],
            );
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
# statx(fd, NULL, AT_EMPTY_PATH) (Linux 6.11+; EFAULT before): fd-only, as
# Rust's std does it. Seen from clippy on AOSP: no path, not unreadable.
import ctypes
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall(332, 0, None, 0x1000, 0x7ff, ctypes.create_string_buffer(256))
# A relative path in a page not yet mapped at the syscall (BPF can't fault
# it in): read again at exit, against the base dir walked at entry.
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
addr = libc.mmap(None, 4096, 1, 2, os.open('pathfile', os.O_RDONLY), 0)
libc.access(ctypes.c_void_p(addr), 0)
# fd-only statx whose empty path sits in a page not yet mapped (rustc's .rodata on
# AOSP): names no file, not unreadable.
fd = os.open('emptyfile', os.O_RDONLY)
addr = libc.mmap(None, 8192, 1, 2, fd, 0)
libc.syscall(332, fd, ctypes.c_void_p(addr + 4096), 0x1000, 0xfff, ctypes.create_string_buffer(256))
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
# aidl: its own temp file opened again read-only, then grown with write(),
# which doesn't stop: eBPF must not hash it as an input.
w = os.open('.x.d.tmp', os.O_RDWR | os.O_CREAT, 0o644)
r = os.open('.x.d.tmp', os.O_RDONLY)
os.write(w, b'd' * 4096); os.close(w); os.close(r)
os.rename('.x.d.tmp', 'x.d')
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
