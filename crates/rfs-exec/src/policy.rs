//! Which traced paths become part of a record (plan section 3.5).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use rfs_store::Observation;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Class {
    /// In the source/output tree: recorded and verified.
    Tree,
    /// On the host allowlist (toolchain, libc, /etc): recorded, verified, and
    /// folded into host_fingerprint.
    Host,
    /// Not an input/output at all (/dev/null, the action's own /proc, ...).
    Drop,
    /// Makes the action uncacheable, with the reason.
    Uncacheable(String),
}

pub struct Policy {
    /// In-tree roots, both as given and canonicalized.
    pub roots: Vec<PathBuf>,
    pub host_prefixes: Vec<PathBuf>,
    pub tmp_dirs: Vec<PathBuf>,
    /// Declared outputs (Ninja `--out`, `--depfile`), absolute.
    pub declared_outputs: BTreeSet<PathBuf>,
}

/// Host facts that are read constantly (glibc, JVMs, `nproc`) but whose
/// value changes between reads or doesn't affect outputs in practice.
/// Dropped, not verified. Replay-divergence risk: a tool whose output depends
/// on the CPU count (e.g. non-deterministic parallel output ordering) would
/// already be non-reproducible in a clean build.
const VOLATILE_HOST_FACTS: &[&str] = &[
    "/proc/cpuinfo",
    "/proc/meminfo",
    "/proc/stat",
    "/proc/sys/vm/overcommit_memory",
    "/proc/sys/kernel/osrelease",
    // coreutils/libselinux probe these on every mv/cp.
    "/proc/filesystems",
    "/proc/mounts",
    "/sys/devices/system/cpu/online",
    "/sys/devices/system/cpu/possible",
    "/sys/devices/system/cpu/present",
];

/// Pseudo-files outside the host allowlist prefixes that are constant per host
/// and read by nearly every process (glibc malloc reads the THP size).
/// Recorded and verified like host reads, so a host where they differ misses.
const HOST_PSEUDO_FILES: &[&str] = &[
    "/sys/kernel/mm/transparent_hugepage/hpage_pmd_size",
    // The JVM sizes its heap pages from these.
    "/sys/kernel/mm/transparent_hugepage/enabled",
    "/sys/kernel/mm/transparent_hugepage/shmem_enabled",
    "/sys/kernel/mm/hugepages",
    // mke2fs (apexer) picks its lazy_itable_init default from this, which
    // can change the image it writes, so it is verified, not dropped.
    "/sys/fs/ext4/features/lazy_itable_init",
];

/// Prefixes of the same kind: CPU topology, cache sizes and microcode
/// version (the JVM reads `cpu0/microcode/version`). Volatile entries under
/// here (cpufreq) would make lookups miss, not replay wrongly.
const HOST_PSEUDO_PREFIXES: &[&str] = &["/sys/devices/system/cpu"];

/// Container resource limits (cgroup v1 and v2). The JVM, Go and others read
/// them to size heaps and thread pools, and some (`memory.usage_in_bytes`)
/// change on every read, so they are dropped, not verified.
/// Replay-divergence risk: an action whose *output* depends on the memory or
/// CPU limit. No AOSP tool is known to do that; one that does is already
/// non-reproducible across machines in a clean build.
const RESOURCE_LIMITS: &[&str] = &["/sys/fs/cgroup", "/proc/cgroups"];

/// The JVM's IPv6 probe at start-up reads the interface list (with the
/// socket(AF_INET6) of decisions C7). Dropped, not verified: temporary IPv6
/// addresses rotate, which would make every Java action miss.
/// Replay-divergence risk: a tool whose output embeds host IPv6 addresses
/// replays stale ones; such an output is not reproducible in a clean build
/// either.
const NET_PROBES: &[&str] = &["/proc/net/if_inet6", "/proc/self/net/if_inet6"];

/// mke2fs checks its target isn't an active swap device. The "Used" column
/// changes constantly, so it can't be verified. Replay-divergence risk: none
/// for image files, which are never swap devices; writing to an active swap
/// device would fail the action, not change its output.
const SWAP_PROBES: &[&str] = &["/proc/swaps"];

/// HotSpot's perf-data directory (`/tmp/hsperfdata_<user>`, always /tmp, not
/// $TMPDIR). Every JVM lists it to clean up files of dead JVMs and maps its own
/// `<pid>` file there for jstat. Concurrent JVMs change the listing, so it is
/// dropped. Replay-divergence risk: none known; the files hold monitoring
/// counters that nothing in a build reads.
fn is_hsperfdata(p: &Path) -> bool {
    p.strip_prefix("/tmp")
        .ok()
        .and_then(|r| r.components().next())
        .and_then(|c| c.as_os_str().to_str())
        .is_some_and(|n| n.starts_with("hsperfdata_"))
}

/// Lock files of JVM libraries that extract a native library to the temp dir
/// under a random name (`jansi-<ver>-<uuid>-libjansi.so.lck`, used by
/// kotlinc; `sqlite-<ver>-<uuid>-libsqlitejdbc.so.lck`). At startup each JVM
/// scans the temp dir and deletes extracted libraries whose `.lck` is gone,
/// so it probes other processes' lock files. Replay-divergence risk: none
/// known; every JVM extracts its own copy from its jar (a read that stays
/// in the record) and never loads another process's.
fn is_jvm_native_lock(p: &Path) -> bool {
    p.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| (n.starts_with("jansi-") || n.starts_with("sqlite-")) && n.ends_with(".lck"))
}

const HARMLESS_DEVICES: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/tty",
    "/dev/stdin",
    "/dev/stdout",
    "/dev/stderr",
    "/dev/urandom",
    "/dev/random",
];

/// Collapse `..` lexically. Only used for classification; records keep the
/// path as the action spelled it.
pub fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::from("/");
    for c in p.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(n) => out.push(n),
            _ => {}
        }
    }
    out
}

fn proc_pid(p: &Path) -> Option<i32> {
    let rest = p.strip_prefix("/proc").ok()?;
    rest.components().next()?.as_os_str().to_str()?.parse().ok()
}

impl Policy {
    fn in_tree(&self, p: &Path) -> bool {
        self.roots.iter().any(|r| p.starts_with(r))
    }

    fn is_root_ancestor(&self, p: &Path) -> bool {
        self.roots.iter().any(|r| r.starts_with(p))
    }

    fn special(&self, p: &Path, pids: &BTreeSet<i32>) -> Option<Class> {
        let s = p.to_string_lossy();
        if HARMLESS_DEVICES.contains(&s.as_ref())
            || p.starts_with("/dev/fd")
            || p.starts_with("/dev/pts")
            || p == Path::new("/dev")
            || p == Path::new("/proc")
            // Lookups below /dev/null always fail with ENOTDIR (rustc probes them).
            || p.starts_with("/dev/null")
        {
            return Some(Class::Drop);
        }
        if let Some(pid) = proc_pid(p) {
            return Some(if pids.contains(&pid) {
                Class::Drop
            } else {
                Class::Uncacheable(format!("reads another process's /proc entry: {s}"))
            });
        }
        if VOLATILE_HOST_FACTS.contains(&s.as_ref())
            || RESOURCE_LIMITS.iter().any(|r| p.starts_with(r))
            || NET_PROBES.iter().chain(SWAP_PROBES).any(|r| p == Path::new(r))
            || is_hsperfdata(p)
            || (is_jvm_native_lock(p) && p.parent().is_some_and(|d| self.tmp_dirs.iter().any(|t| t == d)))
        {
            return Some(Class::Drop);
        }
        None
    }

    pub fn classify_read(&self, path: &Path, obs: &Observation, pids: &BTreeSet<i32>) -> Class {
        let p = normalize(path);
        // Probing or stat'ing a declared output before (re)writing it is
        // ignored, so incremental and clean builds share records. Content
        // reads of a declared output (e.g. `ar r` on an existing archive) are
        // kept: they make the output depend on its previous state.
        if self.declared_outputs.contains(&p) && !matches!(obs, Observation::File { .. } | Observation::Dir { .. }) {
            return Class::Drop;
        }
        if self.in_tree(&p) || self.is_root_ancestor(&p) {
            return Class::Tree;
        }
        if let Some(c) = self.special(&p, pids) {
            return c;
        }
        let in_tmp = self.tmp_dirs.iter().any(|t| p.starts_with(t));
        if in_tmp && (self.tmp_dirs.contains(&p) || *obs == Observation::Absent) {
            // The temp dir itself, or probing a fresh random temp name
            // (gcc's /tmp/ccXXXXXX.s): not an input.
            return Class::Drop;
        }
        if in_tmp {
            return Class::Uncacheable(format!("reads temp file it did not create: {}", p.display()));
        }
        if HOST_PSEUDO_FILES.contains(&p.to_string_lossy().as_ref())
            || HOST_PSEUDO_PREFIXES.iter().any(|h| p.starts_with(h))
        {
            return Class::Host;
        }
        // mke2fs (apexer) stats every block device listed in /proc/mounts
        // to see whether its target is mounted: existence and stat of
        // devices are dropped. Replay-divergence risk: a tool whose output
        // depends on which devices exist; content reads of devices still
        // make the action uncacheable.
        if p.starts_with("/dev") && !matches!(obs, Observation::File { .. } | Observation::Dir { .. }) {
            return Class::Drop;
        }
        if p.starts_with("/proc") || p.starts_with("/sys") || p.starts_with("/dev") {
            return Class::Uncacheable(format!("reads {}", p.display()));
        }
        // Negative lookups anywhere (PATH search through ~/.local/bin, ...)
        // are verified like host reads rather than making the action
        // uncacheable: they are cheap to re-check and carry no content. This
        // deviates from plan 3.5, which only allows allowlisted host paths.
        if self.host_prefixes.iter().any(|h| p.starts_with(h)) || *obs == Observation::Absent {
            return Class::Host;
        }
        Class::Uncacheable(format!("out-of-tree read not on host allowlist: {}", p.display()))
    }

    pub fn classify_write(&self, path: &Path, pids: &BTreeSet<i32>) -> Class {
        let p = normalize(path);
        if self.in_tree(&p) {
            return Class::Tree;
        }
        if let Some(c) = self.special(&p, pids) {
            return c;
        }
        if self.tmp_dirs.iter().any(|t| p.starts_with(t)) {
            return Class::Drop;
        }
        Class::Uncacheable(format!("out-of-tree write: {}", p.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy {
            roots: vec!["/src/proj".into()],
            host_prefixes: vec!["/usr".into(), "/etc".into()],
            tmp_dirs: vec!["/tmp".into()],
            declared_outputs: ["/src/proj/out/a.o".into()].into(),
        }
    }

    #[test]
    fn classification() {
        let p = policy();
        let pids: BTreeSet<i32> = [42].into();
        let file = Observation::File {
            hash: rfs_store::Digest::of(b""),
        };
        let r = |s: &str, o: &Observation| p.classify_read(Path::new(s), o, &pids);
        assert_eq!(r("/src/proj/inc/a.h", &file), Class::Tree);
        assert_eq!(r("/src", &Observation::Absent), Class::Tree);
        assert_eq!(r("/src/proj/out/../../../etc/passwd", &file), Class::Host);
        assert_eq!(r("/usr/include/stdio.h", &file), Class::Host);
        assert_eq!(r("/dev/null", &file), Class::Drop);
        assert_eq!(r("/dev/null/x", &Observation::Absent), Class::Drop);
        assert_eq!(
            r("/sys/kernel/mm/transparent_hugepage/hpage_pmd_size", &file),
            Class::Host
        );
        assert_eq!(r("/sys/fs/cgroup/user.slice/memory.max", &file), Class::Drop);
        assert_eq!(r("/proc/cgroups", &file), Class::Drop);
        assert_eq!(r("/proc/net/if_inet6", &file), Class::Drop);
        assert_eq!(r("/proc/swaps", &file), Class::Drop);
        assert_eq!(r("/sys/fs/ext4/features/lazy_itable_init", &file), Class::Host);
        let dev_stat = Observation::Stat {
            kind: rfs_store::FileKind::Other,
            size: None,
            exec: false,
        };
        assert_eq!(r("/dev/loop3", &dev_stat), Class::Drop);
        assert!(matches!(r("/dev/loop3", &file), Class::Uncacheable(_)));
        assert!(matches!(r("/proc/net/tcp", &file), Class::Uncacheable(_)));
        assert_eq!(
            r("/sys/devices/system/cpu/cpu0/microcode/version", &Observation::Absent),
            Class::Host
        );
        assert!(matches!(r("/sys/devices/pci0000:00/x", &file), Class::Uncacheable(_)));
        assert_eq!(r("/tmp/hsperfdata_u", &file), Class::Drop);
        assert_eq!(r("/tmp/hsperfdata_u/123", &Observation::Absent), Class::Drop);
        assert_eq!(p.classify_write(Path::new("/tmp/hsperfdata_u/123"), &pids), Class::Drop);
        assert_eq!(r("/tmp/jansi-2.4.0-0a1b-libjansi.so.lck", &file), Class::Drop);
        assert_eq!(
            r("/tmp/sqlite-3.28.0-0a1b-libsqlitejdbc.so.lck", &dev_stat),
            Class::Drop
        );
        assert!(matches!(
            r("/tmp/jansi-2.4.0-0a1b-libjansi.so", &file),
            Class::Uncacheable(_)
        ));
        assert!(matches!(r("/tmp/d/jansi-x.lck", &file), Class::Uncacheable(_)));
        assert_eq!(r("/proc/42/maps", &file), Class::Drop);
        assert!(matches!(r("/proc/7/maps", &file), Class::Uncacheable(_)));
        assert!(matches!(r("/tmp/x", &file), Class::Uncacheable(_)));
        assert_eq!(r("/tmp/ccXYZ.s", &Observation::Absent), Class::Drop);
        assert_eq!(r("/home/u/.local/bin/as", &Observation::Absent), Class::Host);
        assert!(matches!(r("/home/u/.gitconfig", &file), Class::Uncacheable(_)));
        assert_eq!(r("/src/proj/out/a.o", &Observation::Absent), Class::Drop);
        assert_eq!(r("/src/proj/out/a.o", &file), Class::Tree);
        assert_eq!(p.classify_write(Path::new("/tmp/cc1.s"), &pids), Class::Drop);
        assert!(matches!(
            p.classify_write(Path::new("/home/u/x"), &pids),
            Class::Uncacheable(_)
        ));
    }
}
