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
