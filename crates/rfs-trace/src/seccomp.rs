//! Seccomp-BPF filter that returns SECCOMP_RET_TRACE for the file-related
//! syscalls we care about and SECCOMP_RET_ALLOW for everything else, so only
//! those syscalls cost a ptrace stop.
//!
//! Syscalls from a foreign ABI (i386 via int 0x80, x32) are always trapped; the
//! tracer cannot decode them and marks the action uncacheable.

use libc::{c_long, sock_filter, sock_fprog};

pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

const BPF_LD_W_ABS: u16 = 0x20;
const BPF_JEQ_K: u16 = 0x15;
const BPF_JGE_K: u16 = 0x35;
const BPF_RET_K: u16 = 0x06;

const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

/// Every syscall the tracer decodes. Keep in sync with `syscalls::decode`.
pub const TRACED: &[c_long] = &[
    // open / exec / lookup
    libc::SYS_open,
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_creat,
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_stat,
    libc::SYS_lstat,
    libc::SYS_newfstatat,
    libc::SYS_statx,
    libc::SYS_access,
    libc::SYS_faccessat,
    libc::SYS_faccessat2,
    libc::SYS_readlink,
    libc::SYS_readlinkat,
    libc::SYS_chdir,
    libc::SYS_getdents,
    libc::SYS_getdents64,
    // namespace-changing writes
    libc::SYS_mkdir,
    libc::SYS_mkdirat,
    libc::SYS_rmdir,
    libc::SYS_unlink,
    libc::SYS_unlinkat,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_link,
    libc::SYS_linkat,
    libc::SYS_symlink,
    libc::SYS_symlinkat,
    libc::SYS_mknod,
    libc::SYS_mknodat,
    // metadata / in-place modification by path
    libc::SYS_chmod,
    libc::SYS_fchmodat,
    libc::SYS_fchmodat2,
    libc::SYS_chown,
    libc::SYS_lchown,
    libc::SYS_fchownat,
    libc::SYS_truncate,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_futimesat,
    libc::SYS_utimensat,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
    // things that make an action uncacheable or need a note
    libc::SYS_socket,
    libc::SYS_connect,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_sendto,
    libc::SYS_sendmsg,
    libc::SYS_sendmmsg,
    libc::SYS_ioctl,
    libc::SYS_getrandom,
    libc::SYS_io_uring_setup,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_chroot,
    libc::SYS_pivot_root,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsmount,
    libc::SYS_name_to_handle_at,
    libc::SYS_open_by_handle_at,
];

fn stmt(code: u16, k: u32) -> sock_filter {
    sock_filter { code, jt: 0, jf: 0, k }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter { code, jt, jf, k }
}

/// Build the filter program. Layout:
///
/// ```text
///   ld  arch
///   jeq X86_64 ? +1 : +0
///   ret TRACE                ; foreign ABI
///   ld  nr
///   jge X32_BIT ? ->TRACE
///   jeq nr_0    ? ->TRACE
///   ...
///   ret ALLOW
///   ret TRACE
/// ```
pub fn filter() -> Vec<sock_filter> {
    let n = TRACED.len();
    assert!(n < 250, "jump offsets must fit in u8");
    let mut p = vec![
        stmt(BPF_LD_W_ABS, 4), // offsetof(seccomp_data, arch)
        jump(BPF_JEQ_K, AUDIT_ARCH_X86_64, 1, 0),
        stmt(BPF_RET_K, SECCOMP_RET_TRACE),
        stmt(BPF_LD_W_ABS, 0), // offsetof(seccomp_data, nr)
        // Distance to the final TRACE: n jeqs + ALLOW.
        jump(BPF_JGE_K, X32_SYSCALL_BIT, (n + 1) as u8, 0),
    ];
    for (i, nr) in TRACED.iter().enumerate() {
        let remaining = n - 1 - i;
        p.push(jump(BPF_JEQ_K, *nr as u32, (remaining + 1) as u8, 0));
    }
    p.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    p.push(stmt(BPF_RET_K, SECCOMP_RET_TRACE));
    p
}

/// Install `prog` on the calling thread. Only async-signal-safe calls: this
/// runs in the forked child before execve.
///
/// # Safety
/// `prog` must outlive the call.
pub unsafe fn install(prog: &[sock_filter]) -> bool {
    let fprog = sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr() as *mut sock_filter,
    };
    libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
        && libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &fprog as *const sock_fprog,
        ) == 0
}

// ---------------------------------------------------------------------------
// M2: user-notification filter for the eBPF backend (docs/decisions.md D4).

const BPF_JSET_K: u16 = 0x45;
const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;

/// Syscalls that create, remove, rename or modify a path: the supervisor
/// takes their entry-time observations while the task is blocked.
/// `open`/`openat` are added conditionally (write access, O_CREAT or
/// O_TRUNC); `openat2` keeps its flags in memory, so it always notifies.
pub const NOTIFY: &[c_long] = &[
    libc::SYS_creat,
    libc::SYS_openat2,
    libc::SYS_mkdir,
    libc::SYS_mkdirat,
    libc::SYS_rmdir,
    libc::SYS_unlink,
    libc::SYS_unlinkat,
    libc::SYS_rename,
    libc::SYS_renameat,
    libc::SYS_renameat2,
    libc::SYS_link,
    libc::SYS_linkat,
    libc::SYS_symlink,
    libc::SYS_symlinkat,
    libc::SYS_mknod,
    libc::SYS_mknodat,
    libc::SYS_chmod,
    libc::SYS_fchmodat,
    libc::SYS_fchmodat2,
    libc::SYS_chown,
    libc::SYS_lchown,
    libc::SYS_fchownat,
    libc::SYS_truncate,
    libc::SYS_utime,
    libc::SYS_utimes,
    libc::SYS_futimesat,
    libc::SYS_utimensat,
    libc::SYS_setxattr,
    libc::SYS_lsetxattr,
    libc::SYS_removexattr,
    libc::SYS_lremovexattr,
];

/// O_ACCMODE | O_CREAT | O_TRUNC: an open that may write.
pub const OPEN_WRITES: u32 = (libc::O_ACCMODE | libc::O_CREAT | libc::O_TRUNC) as u32;

/// ```text
///   ld arch;  jeq X86_64 ? +1 : +0;  ret NOTIF        ; foreign ABI
///   ld nr;    jge X32_BIT -> NOTIF
///   jeq open -> OPEN;  jeq openat -> OPENAT
///   jeq notify_0 -> NOTIF ... ;  ret ALLOW
///   OPEN:   ld args[1];  jset OPEN_WRITES -> NOTIF : ALLOW
///   OPENAT: ld args[2];  jset OPEN_WRITES -> NOTIF : ALLOW
///   NOTIF:  ret USER_NOTIF
///   ALLOW2: ret ALLOW
/// ```
pub fn notify_filter() -> Vec<sock_filter> {
    let n = NOTIFY.len();
    assert!(n + 10 < 250, "jump offsets must fit in u8");
    let mut p = vec![
        stmt(BPF_LD_W_ABS, 4),
        jump(BPF_JEQ_K, AUDIT_ARCH_X86_64, 1, 0),
        stmt(BPF_RET_K, SECCOMP_RET_USER_NOTIF),
        stmt(BPF_LD_W_ABS, 0),
    ];
    // Layout after this point (relative index r from here):
    //   0: jge X32            -> NOTIF
    //   1: jeq open           -> OPEN
    //   2: jeq openat         -> OPENAT
    //   3..3+n: jeq notify_i  -> NOTIF
    //   3+n: ret ALLOW
    //   4+n: OPEN:   ld args[1] lo
    //   5+n:         jset -> NOTIF : ALLOW2
    //   6+n: OPENAT: ld args[2] lo
    //   7+n:         jset -> NOTIF : ALLOW2
    //   8+n: NOTIF:  ret USER_NOTIF
    //   9+n: ALLOW2: ret ALLOW
    let open_blk = 4 + n;
    let openat_blk = 6 + n;
    let notif = 8 + n;
    let allow2 = 9 + n;
    let rel = |from: usize, to: usize| (to - from - 1) as u8;
    p.push(jump(BPF_JGE_K, X32_SYSCALL_BIT, rel(0, notif), 0));
    p.push(jump(BPF_JEQ_K, libc::SYS_open as u32, rel(1, open_blk), 0));
    p.push(jump(BPF_JEQ_K, libc::SYS_openat as u32, rel(2, openat_blk), 0));
    for (i, nr) in NOTIFY.iter().enumerate() {
        p.push(jump(BPF_JEQ_K, *nr as u32, rel(3 + i, notif), 0));
    }
    p.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    // seccomp_data.args[i] at 16 + 8 * i; the low word comes first (LE).
    p.push(stmt(BPF_LD_W_ABS, 16 + 8));
    p.push(jump(BPF_JSET_K, OPEN_WRITES, rel(5 + n, notif), rel(5 + n, allow2)));
    p.push(stmt(BPF_LD_W_ABS, 16 + 16));
    p.push(jump(BPF_JSET_K, OPEN_WRITES, rel(7 + n, notif), rel(7 + n, allow2)));
    p.push(stmt(BPF_RET_K, SECCOMP_RET_USER_NOTIF));
    p.push(stmt(BPF_RET_K, SECCOMP_RET_ALLOW));
    p
}

/// Install `prog` with a user-notification listener; returns the listener
/// fd, or -1. Async-signal-safe (runs in the forked child).
///
/// # Safety
/// `prog` must outlive the call.
pub unsafe fn install_notify(prog: &[sock_filter]) -> i32 {
    const SECCOMP_SET_MODE_FILTER: libc::c_uint = 1;
    const SECCOMP_FILTER_FLAG_NEW_LISTENER: libc::c_ulong = 1 << 3;
    let fprog = sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr() as *mut sock_filter,
    };
    if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
        return -1;
    }
    libc::syscall(
        libc::SYS_seccomp,
        SECCOMP_SET_MODE_FILTER,
        SECCOMP_FILTER_FLAG_NEW_LISTENER,
        &fprog as *const sock_fprog,
    ) as i32
}
