/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Ring-buffer record layouts shared with userspace (src/events.rs mirrors
 * them; keep the two in sync). Every record starts with struct hdr; h.len is
 * the record's total length including its variable-length tail.
 */
#ifndef __RFS_EVENTS_H__
#define __RFS_EVENTS_H__

#define PATH_MAX 4096
#define NAME_MAX 256
#define MAX_DEPTH 64
#define DENTS_MAX 32768

#define CLS_READ 1
#define CLS_WRITE 2
#define CLS_TAINT 3

enum ev_type {
	EV_ENTER = 1,
	EV_EXIT = 2,
	EV_FORK = 3,
	EV_TASK_EXIT = 4,
	EV_EXEC_OPEN = 5,
	EV_EXEC_DONE = 6,
};

struct hdr {
	u32 type;
	u32 tid;
	u32 tgid;
	u32 len;
	u64 action;
};

/* Inode identity and the stat-like facts the tracer records. */
struct facts {
	u64 dev;
	u64 ino;
	s64 size;
	u64 version;
	s64 ctime_sec;
	s64 mtime_sec;
	u32 ctime_nsec;
	u32 mtime_nsec;
	u32 mode;
	u32 statx_mask;
	u32 valid;
	u32 _pad;
};

/* Tail: path (path_len bytes incl. NUL), then base components (leaf first,
 * each NUL-terminated) at base_off. */
struct enter_ev {
	struct hdr h;
	s64 nr;
	u64 args[6];
	u32 path_len;
	u32 base_off;
	u32 base_len;
	u16 has_base;
	u16 base_complete;
	u16 family;
	u16 family_truncated;
	u16 compat;
	u16 path_fault;
};

/* Tail: real path of an opened file (components, leaf first) at real_off;
 * readlink target or getdents buffer at data_off. */
struct exit_ev {
	struct hdr h;
	s64 nr;
	s64 ret;
	struct facts facts;
	struct facts lookup;
	u32 real_off;
	u32 real_len;
	u32 data_off;
	u32 data_len;
	u16 real_complete;
	u16 data_truncated;
	/* Path re-read at exit (see inflight.fault), at EXIT_PATH_OFF. */
	u32 path_len;
};

/* Past the largest real-path walk (MAX_DEPTH * NAME_MAX) and readlink data. */
#define EXIT_PATH_OFF 32768

struct fork_ev {
	struct hdr h;
	u32 child_tid;
	u32 child_tgid;
};

/* Tail: name as the kernel opened it (name_len incl. NUL), then the real
 * path components at real_off. */
struct exec_ev {
	struct hdr h;
	struct facts facts;
	u32 name_len;
	u32 real_off;
	u32 real_len;
	u16 real_complete;
	u16 _pad;
};

/* Tail: the filename as the kernel copied it (name_len incl. NUL).
 * h.tid is the tid that called execve; new_tid differs when a non-leader
 * thread exec'd. */
struct exec_done_ev {
	struct hdr h;
	u32 new_tid;
	u32 name_len;
};

#define OFF(t, f) __builtin_offsetof(struct t, f)
_Static_assert(sizeof(struct hdr) == 24, "hdr");
_Static_assert(sizeof(struct facts) == 72 && OFF(facts, valid) == 64 && OFF(facts, ctime_nsec) == 48, "facts");
_Static_assert(sizeof(struct enter_ev) == 104 && OFF(enter_ev, path_len) == 80 && OFF(enter_ev, path_fault) == 102, "enter");
_Static_assert(sizeof(struct exit_ev) == 208 && OFF(exit_ev, lookup) == 112 && OFF(exit_ev, real_off) == 184 &&
		       OFF(exit_ev, data_truncated) == 202, "exit");
_Static_assert(sizeof(struct fork_ev) == 32 && sizeof(struct exec_done_ev) == 32, "fork");
_Static_assert(OFF(exit_ev, path_len) == 204, "exit path");
_Static_assert(sizeof(struct exec_ev) == 112 && OFF(exec_ev, name_len) == 96 && OFF(exec_ev, real_complete) == 108, "exec");

#endif
