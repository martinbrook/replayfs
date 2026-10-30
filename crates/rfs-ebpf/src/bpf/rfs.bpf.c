// SPDX-License-Identifier: GPL-2.0
/*
 * replayfs M2 tracer, kernel side.
 *
 * Captures what an action *reads*, at the moment of the syscall: the path
 * argument as given plus the directory it is relative to (walked from the
 * kernel's dentries, so no /proc lookup later), and on return the result
 * (errno, stat buffer, readlink target, getdents entries, identity of the
 * opened inode). Writes are not decoded here: the supervisor sees them
 * synchronously through seccomp user notification (docs/decisions.md D4);
 * this program only reports their return values.
 *
 * Scope is the process tree of each action: a tgid is tracked if userspace
 * registered it, or if its parent was tracked when it forked. Every event
 * that cannot be delivered whole is counted in `lost` for its action, which
 * makes that action uncacheable.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "events.h"

char LICENSE[] SEC("license") = "GPL";

#define AT_FDCWD -100
#define O_ACCMODE 3
#define O_CREAT 0100
#define O_TRUNC 01000
#define AT_EMPTY_PATH 0x1000
#define TS_COMPAT 0x0002
#define X32_SYSCALL_BIT 0x40000000

/* x86_64 syscall numbers. */
#define NR_read_open 2
#define NR_stat 4
#define NR_lstat 6
#define NR_access 21
#define NR_sendto 44
#define NR_sendmsg 46
#define NR_socket 41
#define NR_connect 42
#define NR_bind 49
#define NR_listen 50
#define NR_ioctl 16
#define NR_execve 59
#define NR_getdents 78
#define NR_chdir 80
#define NR_readlink 89
#define NR_getdents64 217
#define NR_openat 257
#define NR_newfstatat 262
#define NR_readlinkat 267
#define NR_faccessat 269
#define NR_sendmmsg 307
#define NR_getrandom 318
#define NR_execveat 322
#define NR_statx 332
#define NR_io_uring_setup 425
#define NR_openat2 437
#define NR_faccessat2 439

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 64 << 20);
} events SEC(".maps");

/* tgid -> action id. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1 << 16);
	__type(key, u32);
	__type(value, u64);
} tracked SEC(".maps");

/* action id -> events that could not be delivered. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1 << 14);
	__type(key, u64);
	__type(value, u64);
} lost SEC(".maps");

/* Syscall numbers to report: 1 = read op (enter + exit with result),
 * 2 = write op (exit rval only; decoded by the seccomp supervisor),
 * 3 = taint check (enter only). Filled by userspace. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 512);
	__type(key, u32);
	__type(value, u8);
} sysclass SEC(".maps");

struct inflight {
	u64 action;
	s64 nr;
	u64 args[6];
	struct facts lookup; /* filled by fexit/filename_lookup */
	/* The path argument was not readable at entry (page not resident:
	 * non-sleepable BPF can't fault it in). Re-read at exit, after the
	 * kernel's own copy faulted it in. */
	u32 fault;
	u32 _pad;
};

/* tid -> syscall in progress. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1 << 16);
	__type(key, u32);
	__type(value, struct inflight);
} inflight SEC(".maps");

#define SCRATCH (1 << 16)
#define SMASK (SCRATCH - 1)
struct scratch {
	u8 b[SCRATCH];
};
/* One scratch buffer per CPU, indexed by CPU id: per-CPU array values are
 * capped at 32 KB. Programs here don't nest and don't migrate while running.
 * max_entries is set to the number of possible CPUs at load time. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct scratch);
} scratch SEC(".maps");

static __always_inline u64 *action_of_current(void)
{
	u32 tgid = bpf_get_current_pid_tgid() >> 32;
	return bpf_map_lookup_elem(&tracked, &tgid);
}

static __always_inline void count_lost(u64 action)
{
	u64 one = 1, *n = bpf_map_lookup_elem(&lost, &action);
	if (n)
		__sync_fetch_and_add(n, 1);
	else
		bpf_map_update_elem(&lost, &action, &one, BPF_NOEXIST);
}

static __always_inline void emit(u64 action, void *data, u32 len)
{
	if (len > SCRATCH || bpf_ringbuf_output(&events, data, len & SMASK, 0))
		count_lost(action);
}

static __always_inline void fill_hdr(struct hdr *h, u32 type, u64 action)
{
	u64 pt = bpf_get_current_pid_tgid();
	h->type = type;
	h->tid = (u32)pt;
	h->tgid = pt >> 32;
	h->action = action;
}

static __always_inline void inode_facts(struct inode *ino, struct facts *f)
{
	if (!ino)
		return;
	f->valid = 1;
	f->mode = BPF_CORE_READ(ino, i_mode);
	f->dev = BPF_CORE_READ(ino, i_sb, s_dev);
	f->ino = BPF_CORE_READ(ino, i_ino);
	f->size = BPF_CORE_READ(ino, i_size);
	if (bpf_core_field_exists(ino->i_version))
		f->version = BPF_CORE_READ(ino, i_version.counter);
	if (bpf_core_field_exists(ino->i_ctime_sec)) {
		f->ctime_sec = BPF_CORE_READ(ino, i_ctime_sec);
		f->ctime_nsec = BPF_CORE_READ(ino, i_ctime_nsec);
		f->mtime_sec = BPF_CORE_READ(ino, i_mtime_sec);
		f->mtime_nsec = BPF_CORE_READ(ino, i_mtime_nsec);
	} else {
		struct inode___old *o = (void *)ino;
		f->ctime_sec = BPF_CORE_READ(o, __i_ctime.tv_sec);
		f->ctime_nsec = BPF_CORE_READ(o, __i_ctime.tv_nsec);
		f->mtime_sec = BPF_CORE_READ(o, i_mtime.tv_sec);
		f->mtime_nsec = BPF_CORE_READ(o, i_mtime.tv_nsec);
	}
}

static __always_inline struct file *fd_file(int fd)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct fdtable *fdt = BPF_CORE_READ(t, files, fdt);
	if (fd < 0 || !fdt || (unsigned)fd >= BPF_CORE_READ(fdt, max_fds))
		return 0;
	struct file **fds = BPF_CORE_READ(fdt, fd);
	struct file *f = 0;
	bpf_probe_read_kernel(&f, sizeof(f), &fds[fd]);
	return f;
}

struct walk {
	struct dentry *d;
	struct vfsmount *vm;
	struct mount *mnt;
	u32 off;
	u16 complete;
	u16 stop;
};

/* A global function: the verifier checks it once, on its own, instead of
 * once per call site and loop state. */
__noinline int walk_step(struct walk *w)
{
	if (!w)
		return 1;
	u32 cpu = bpf_get_smp_processor_id();
	struct scratch *s = bpf_map_lookup_elem(&scratch, &cpu);
	if (!s)
		return 1;
	/* Locals, not w->x inside BPF_CORE_READ: struct walk is ours, and an
	 * access chain rooted in it would be relocated against the kernel. */
	struct dentry *d = w->d;
	struct vfsmount *vm = w->vm;
	struct mount *mnt = w->mnt;
	struct dentry *root = BPF_CORE_READ(vm, mnt_root);
	if (d == root) {
		struct mount *parent = BPF_CORE_READ(mnt, mnt_parent);
		if (parent == mnt) {
			w->complete = 1;
			return 1;
		}
		w->d = BPF_CORE_READ(mnt, mnt_mountpoint);
		w->mnt = parent;
		w->vm = (void *)parent + bpf_core_field_offset(struct mount, mnt);
		return 0;
	}
	struct dentry *up = BPF_CORE_READ(d, d_parent);
	if (d == up) {
		w->complete = 1;
		return 1;
	}
	u32 o = w->off & SMASK;
	if (o > SCRATCH - NAME_MAX)
		return 1;
	const unsigned char *name = BPF_CORE_READ(d, d_name.name);
	long n = bpf_probe_read_kernel_str(&s->b[o], NAME_MAX, name);
	if (n <= 0)
		return 1;
	w->off = o + n;
	w->d = up;
	return 0;
}

/*
 * Write the components of a path leaf-first, each NUL-terminated, into this
 * CPU's scratch buffer at `off`. Crosses mount points like d_path. Returns
 * the new offset; sets *complete when the walk reached the root.
 */
static __always_inline u32 walk_path(u8 *b, u32 off, struct dentry *d, struct vfsmount *vm, u16 *complete)
{
	struct walk w = {
		.d = d,
		.vm = vm,
		.mnt = (void *)vm - bpf_core_field_offset(struct mount, mnt),
		.off = off,
	};
	for (int i = 0; i < MAX_DEPTH; i++)
		if (walk_step(&w))
			break;
	*complete = w.complete;
	return w.off;
}

static __always_inline bool relative(const char *upath)
{
	char c = 0;
	bpf_probe_read_user(&c, 1, upath);
	return c != '/';
}

/* Base directory of a path argument: cwd or the dirfd's file. */
static __always_inline u32 walk_base(u8 *b, u32 off, int dirfd, u16 *complete)
{
	struct path p;
	if (dirfd == AT_FDCWD) {
		struct task_struct *t = bpf_get_current_task_btf();
		p.dentry = BPF_CORE_READ(t, fs, pwd.dentry);
		p.mnt = BPF_CORE_READ(t, fs, pwd.mnt);
	} else {
		struct file *f = fd_file(dirfd);
		if (!f)
			return off;
		p.dentry = BPF_CORE_READ(f, f_path.dentry);
		p.mnt = BPF_CORE_READ(f, f_path.mnt);
	}
	return walk_path(b, off, p.dentry, p.mnt, complete);
}

/* Which argument is the path, and which the dirfd (-1: AT_FDCWD). */
static __always_inline int path_arg(s64 nr, u64 *a, const char **path, int *dirfd)
{
	switch (nr) {
	case NR_read_open:
	case NR_stat:
	case NR_lstat:
	case NR_access:
	case NR_readlink:
	case NR_chdir:
	case NR_execve:
		*path = (const char *)a[0];
		*dirfd = AT_FDCWD;
		return 1;
	case NR_openat:
	case NR_openat2:
	case NR_newfstatat:
	case NR_statx:
	case NR_faccessat:
	case NR_faccessat2:
	case NR_readlinkat:
	case NR_execveat:
		*path = (const char *)a[1];
		*dirfd = (int)a[0];
		return 1;
	}
	return 0;
}

SEC("tp_btf/sys_enter")
int BPF_PROG(sys_enter, struct pt_regs *regs, long id)
{
	u64 *act = action_of_current();
	if (!act)
		return 0;
	u64 action = *act;
	u32 zero = bpf_get_smp_processor_id(), nr32 = id;
	struct task_struct *t = bpf_get_current_task_btf();
	bool compat = (BPF_CORE_READ(t, thread_info.status) & TS_COMPAT) || (id & X32_SYSCALL_BIT);
	u8 *cls = compat ? 0 : bpf_map_lookup_elem(&sysclass, &nr32);
	if (!compat && (!cls || !*cls))
		return 0;
	/* Only socket ioctls (SIOC*) matter; skip the tty/fs ioctl flood. */
	if (!compat && id == NR_ioctl) {
		u64 cmd = BPF_CORE_READ(regs, si);
		if (cmd < 0x8900 || cmd > 0x89ff)
			return 0;
	}

	struct inflight in = {};
	in.action = action;
	in.nr = id;
	in.args[0] = BPF_CORE_READ(regs, di);
	in.args[1] = BPF_CORE_READ(regs, si);
	in.args[2] = BPF_CORE_READ(regs, dx);
	in.args[3] = BPF_CORE_READ(regs, r10);
	in.args[4] = BPF_CORE_READ(regs, r8);
	in.args[5] = BPF_CORE_READ(regs, r9);
	u32 tid = (u32)bpf_get_current_pid_tgid();
	if (!compat && *cls == CLS_WRITE) {
		bpf_map_update_elem(&inflight, &tid, &in, BPF_ANY);
		return 0;
	}

	struct scratch *s = bpf_map_lookup_elem(&scratch, &zero);
	if (!s)
		return 0;
	struct enter_ev *e = (void *)s->b;
	__builtin_memset(e, 0, sizeof(*e));
	fill_hdr(&e->h, EV_ENTER, action);
	e->nr = id;
	e->compat = compat;
	for (int i = 0; i < 6; i++)
		e->args[i] = in.args[i];
	u32 off = sizeof(*e);

	const char *upath = 0;
	int dirfd = AT_FDCWD;
	if (compat) {
		/* nothing more: the supervisor taints the action */
	} else if (path_arg(id, in.args, &upath, &dirfd)) {
		long n = bpf_probe_read_user_str(&s->b[sizeof(*e)], PATH_MAX, upath);
		if (n < 0)
			n = 0, e->path_fault = 1, in.fault = 1;
		e->path_len = n;
		off += n;
		/* A string that faulted is read again at exit; its base dir
		 * can't wait (cwd may change), so walk it now in case the
		 * path turns out relative. */
		if (n > 0 ? relative(upath) : upath != 0) {
			e->base_off = off;
			off = walk_base(s->b, off, dirfd, &e->base_complete);
			e->base_len = off - e->base_off;
			e->has_base = 1;
		}
	} else if (id == NR_getdents || id == NR_getdents64) {
		e->base_off = off;
		off = walk_base(s->b, off, (int)in.args[0], &e->base_complete);
		e->base_len = off - e->base_off;
		e->has_base = 1;
	} else if (id == NR_connect || id == NR_bind) {
		bpf_probe_read_user(&e->family, 2, (void *)in.args[1]);
	} else if (id == NR_sendto && in.args[4]) {
		bpf_probe_read_user(&e->family, 2, (void *)in.args[4]);
	} else if (id == NR_sendmsg || id == NR_sendmmsg) {
		/* msghdr.msg_name is first; mmsghdr is 64 bytes. Check up to 8. */
		u32 n = id == NR_sendmsg ? 1 : (u32)in.args[2];
		for (u32 i = 0; i < 8 && i < n; i++) {
			u64 name = 0;
			u16 fam = 0;
			bpf_probe_read_user(&name, 8, (void *)(in.args[1] + 64 * i));
			if (name && !bpf_probe_read_user(&fam, 2, (void *)name) && (fam == 2 || fam == 10)) {
				e->family = fam;
				break;
			}
		}
		if (n > 8)
			e->family_truncated = 1;
	}
	if (!compat && *cls == CLS_READ)
		bpf_map_update_elem(&inflight, &tid, &in, BPF_ANY);
	e->h.len = off;
	emit(action, s->b, off);
	return 0;
}

/* Inode a path lookup resolved to (access/faccessat: no result buffer). */
SEC("fexit/filename_lookup")
int BPF_PROG(lookup_exit, int dfd, struct filename *name, unsigned flags, struct path *path, struct path *root, int ret)
{
	if (ret)
		return 0;
	u32 tid = (u32)bpf_get_current_pid_tgid();
	struct inflight *in = bpf_map_lookup_elem(&inflight, &tid);
	if (!in)
		return 0;
	struct inode *ino = BPF_CORE_READ(path, dentry, d_inode);
	__builtin_memset(&in->lookup, 0, sizeof(in->lookup));
	inode_facts(ino, &in->lookup);
	return 0;
}

/* Every file the kernel opens for an execve: the binary, a #! interpreter,
 * the ELF PT_INTERP loader. Only the first is a syscall argument. */
SEC("fexit/do_open_execat")
int BPF_PROG(open_exec_exit, int fd, struct filename *name, int flags, struct file *ret)
{
	u64 *act = action_of_current();
	if (!act || !ret || ((long)ret < 0 && (long)ret > -4096))
		return 0;
	u32 zero = bpf_get_smp_processor_id();
	struct scratch *s = bpf_map_lookup_elem(&scratch, &zero);
	if (!s)
		return 0;
	struct exec_ev *e = (void *)s->b;
	__builtin_memset(e, 0, sizeof(*e));
	fill_hdr(&e->h, EV_EXEC_OPEN, *act);
	inode_facts(BPF_CORE_READ(ret, f_inode), &e->facts);
	u32 off = sizeof(*e);
	const char *n = BPF_CORE_READ(name, name);
	long len = bpf_probe_read_kernel_str(&s->b[sizeof(*e)], PATH_MAX, n);
	if (len < 0)
		len = 0;
	e->name_len = len;
	off += len;
	e->real_off = off;
	off = walk_path(s->b, off, BPF_CORE_READ(ret, f_path.dentry), BPF_CORE_READ(ret, f_path.mnt), &e->real_complete);
	e->real_len = off - e->real_off;
	e->h.len = off;
	emit(*act, s->b, off);
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(sys_exit, struct pt_regs *regs, long ret)
{
	u32 tid = (u32)bpf_get_current_pid_tgid();
	struct inflight *in = bpf_map_lookup_elem(&inflight, &tid);
	if (!in)
		return 0;
	u32 zero = bpf_get_smp_processor_id();
	struct scratch *s = bpf_map_lookup_elem(&scratch, &zero);
	if (!s) {
		bpf_map_delete_elem(&inflight, &tid);
		return 0;
	}
	u64 action = in->action;
	s64 nr = in->nr;
	struct exit_ev *e = (void *)s->b;
	__builtin_memset(e, 0, sizeof(*e));
	fill_hdr(&e->h, EV_EXIT, action);
	e->nr = nr;
	e->ret = ret;
	e->lookup = in->lookup;
	u32 off = sizeof(*e);
	u64 a1 = in->args[1], a2 = in->args[2];

	if (ret >= 0) {
		switch (nr) {
		case NR_read_open:
		case NR_openat:
		case NR_openat2: {
			struct file *f = fd_file((int)ret);
			if (f) {
				inode_facts(BPF_CORE_READ(f, f_inode), &e->facts);
				e->real_off = off;
				off = walk_path(s->b, off, BPF_CORE_READ(f, f_path.dentry), BPF_CORE_READ(f, f_path.mnt),
						&e->real_complete);
				e->real_len = off - e->real_off;
			}
			break;
		}
		case NR_stat:
		case NR_lstat:
		case NR_newfstatat: {
			/* struct stat: st_mode at 24, st_size at 48 */
			u64 buf = nr == NR_newfstatat ? a2 : a1;
			u32 mode = 0;
			bpf_probe_read_user(&mode, 4, (void *)(buf + 24));
			bpf_probe_read_user(&e->facts.size, 8, (void *)(buf + 48));
			e->facts.mode = mode;
			e->facts.valid = 1;
			break;
		}
		case NR_statx: {
			/* struct statx: stx_mask at 0, stx_mode at 0x1c, stx_size at 0x28 */
			u64 buf = in->args[4];
			u32 mask = 0;
			bpf_probe_read_user(&mask, 4, (void *)buf);
			bpf_probe_read_user(&e->facts.mode, 2, (void *)(buf + 0x1c));
			bpf_probe_read_user(&e->facts.size, 8, (void *)(buf + 0x28));
			e->facts.statx_mask = mask;
			e->facts.valid = 1;
			break;
		}
		case NR_readlink:
		case NR_readlinkat: {
			u64 buf = nr == NR_readlink ? a1 : a2;
			u32 n = ret > PATH_MAX ? PATH_MAX : ret;
			barrier_var(n);
			if (n > PATH_MAX)
				n = PATH_MAX;
			e->data_off = off;
			if (bpf_probe_read_user(&s->b[sizeof(*e)], n, (void *)buf) == 0) {
				e->data_len = n;
				off += n;
			}
			break;
		}
		case NR_getdents:
		case NR_getdents64: {
			/* The entries go out as their own records (see emit_dents). */
			u32 n = ret;
			e->data_off = off;
			if (n > DENTS_MAX) {
				e->data_truncated = 1;
				n = DENTS_MAX;
			}
			barrier_var(n);
			if (n > DENTS_MAX)
				n = DENTS_MAX;
			if (bpf_probe_read_user(&s->b[sizeof(*e)], n, (void *)a1) == 0) {
				e->data_len = n;
				off += n;
			} else {
				e->data_truncated = 1;
			}
			break;
		}
		}
	}
	/* A successful execve returns in the new image: the old string is gone
	 * (the exec event carries the kernel's copy instead). */
	bool execd = (nr == NR_execve || nr == NR_execveat) && ret == 0;
	const char *upath = 0;
	int dirfd;
	if (in->fault && !execd && path_arg(nr, in->args, &upath, &dirfd)) {
		long n = bpf_probe_read_user_str(&s->b[EXIT_PATH_OFF], PATH_MAX, upath);
		if (n > 0) {
			e->path_len = n;
			off = EXIT_PATH_OFF + n;
		}
	}
	bpf_map_delete_elem(&inflight, &tid);
	e->h.len = off;
	emit(action, s->b, off);
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
	u32 ptgid = BPF_CORE_READ(parent, tgid);
	u64 *act = bpf_map_lookup_elem(&tracked, &ptgid);
	if (!act)
		return 0;
	u64 action = *act;
	u32 ctgid = BPF_CORE_READ(child, tgid);
	if (ctgid != ptgid)
		bpf_map_update_elem(&tracked, &ctgid, &action, BPF_ANY);
	struct fork_ev e = {};
	e.h.type = EV_FORK;
	e.h.tid = BPF_CORE_READ(parent, pid);
	e.h.tgid = ptgid;
	e.h.action = action;
	e.h.len = sizeof(e);
	e.child_tid = BPF_CORE_READ(child, pid);
	e.child_tgid = ctgid;
	emit(action, &e, sizeof(e));
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *p)
{
	u32 tgid = BPF_CORE_READ(p, tgid);
	u64 *act = bpf_map_lookup_elem(&tracked, &tgid);
	if (!act)
		return 0;
	u32 tid = BPF_CORE_READ(p, pid);
	bpf_map_delete_elem(&inflight, &tid);
	struct hdr e = {};
	e.type = EV_TASK_EXIT;
	e.tid = tid;
	e.tgid = tgid;
	e.action = *act;
	e.len = sizeof(e);
	emit(*act, &e, sizeof(e));
	return 0;
}

/* Every successful execve: the kernel's copy of the filename (the user
 * string is gone by now), and the tid change when a non-leader thread execs
 * (it takes over the leader's pid). */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
	u32 tgid = BPF_CORE_READ(p, tgid);
	u64 *act = bpf_map_lookup_elem(&tracked, &tgid);
	if (!act)
		return 0;
	u32 cpu = bpf_get_smp_processor_id();
	struct scratch *s = bpf_map_lookup_elem(&scratch, &cpu);
	if (!s)
		return 0;
	struct exec_done_ev *e = (void *)s->b;
	__builtin_memset(e, 0, sizeof(*e));
	e->h.type = EV_EXEC_DONE;
	e->h.tid = old_pid;
	e->h.tgid = tgid;
	e->h.action = *act;
	e->new_tid = BPF_CORE_READ(p, pid);
	const char *fn = BPF_CORE_READ(bprm, filename);
	long n = bpf_probe_read_kernel_str(&s->b[sizeof(*e)], PATH_MAX, fn);
	if (n < 0)
		n = 0;
	e->name_len = n;
	e->h.len = sizeof(*e) + n;
	emit(*act, s->b, sizeof(*e) + n);
	return 0;
}
