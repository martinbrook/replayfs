# M2: eBPF tracer, design and validation plan

Status: proposal (2026-10-29), waiting for martin's go-ahead. Milestone tag: **M2**.

Exit criteria (plan section 4): event sets agree with the ptrace tracer on a full
build; tracing overhead < 10% on a miss-only build.

## 1. What the ptrace tracer gives us that eBPF can't

`rfs-trace` observes the filesystem **while the tracee is stopped**: content is
hashed at `open` return, and the pre-state of anything a syscall is about to
destroy (in-place write, `unlink`, `rename`, `truncate`, `chmod`) is hashed at
syscall entry (`lib.rs` "Entry-time pre-state observations"). eBPF cannot stop
a task and wait for userspace. Everything below follows from that.

| Observation | ptrace today | eBPF capture | Exact? |
|---|---|---|---|
| Absent (ENOENT/ENOTDIR) | errno at exit | errno at `sys_exit` | yes |
| Kind (O_PATH/O_DIRECTORY, chdir) | lstat at exit | `i_mode` of the opened file at exit | yes |
| Stat {kind, size, exec} | lstat at exit | copy the user `stat`/`statx` buffer at exit | yes |
| Link (readlink) | read tracee buffer | copy user buffer at exit | yes |
| Dir listing (getdents) | read tracee buffer | copy user buffer at exit (chunked, bounded) | yes |
| File content | hash at open | **deferred hash** + identity guard (2.3) | guarded |
| Pre-state of destroyed input | hash at entry | **seccomp user-notif** (2.4) | yes |

## 2. Design

### 2.1 One state machine, two event sources
Refactor `rfs-trace` so the current `on_entry`/`on_exit` logic consumes a
backend-neutral ordered `Op` stream with already-resolved paths. ptrace and eBPF
are just two producers. Policy (`was_written`, `replace`, self-written listings,
taints, `rfs-exec/policy.rs`) is shared code, so agreement on policy is by
construction and any diff comes from capture alone. Output stays `Trace`. **Done** (`crates/rfs-trace/src/state.rs`): `State` takes
every filesystem fact as an argument; golden traces in
`crates/rfs-trace/tests/golden/` pin the ptrace behaviour and become the eBPF
agreement test.

### 2.2 Kernel side (new crate `rfs-ebpf`, libbpf-rs + CO-RE C program)
- Hooks: `tp_btf/sys_enter` + `tp_btf/sys_exit` filtered to the same syscall set
  as `seccomp.rs`, plus `sched_process_fork`/`exec`/`exit`.
- Scoping: an **action-id map keyed by tgid/tid, inherited on fork** from the
  action's root pid. Not cgroups (see C1).
- Paths: raw user string + dirfd at entry. For relative or dirfd-based paths,
  the base dir is resolved in BPF by walking dentry + `struct mount` (so the
  bind mount `/home/vgrade/aosp` comes out as that, not `/srv/rfs/aosp`), cached
  per (action, dentry ptr, ino) so the walk is not paid on every syscall.
- Transport: one ringbuf, a root daemon `rfs-traced` demuxes by action id to
  each `rfs-exec` over a unix socket. Per-action drop counter: a failed
  `bpf_ringbuf_reserve` or a truncated buffer copy makes the action uncacheable.

### 2.3 Deferred content hashing
At `open` exit BPF records (dev, ino, size, ctime, **i_version**). Userspace
hashes in a worker pool as soon as the event arrives and re-checks the identity
after hashing; a mismatch that is not explained by the action's own later write
marks the action uncacheable. `i_version` (XFS keeps it always) is used because
ctime on 6.12 is coarse-grained: a write inside the same tick doesn't change it.

### 2.4 Pre-state via seccomp user notification
A small seccomp filter (no ptrace) returns `SECCOMP_RET_USER_NOTIF` only for
destructive ops: `unlink*`, `rmdir`, `rename*`, `truncate`, `chmod/chown/utimes/
xattr` by path, and every `open*` with a write access mode. `rfs-exec` drains
the ringbuf, does the same entry-time observation ptrace does today (for
`O_TRUNC` opens and rename destinations: waits for the deferred hash of an
earlier read of that path, if one is pending), and replies
`SECCOMP_USER_NOTIF_FLAG_CONTINUE`. Read-only opens never notify, so the cost is
one round trip per destructive op, not per syscall.

## 3. What could make a replayed output differ (replay-correctness risks)

| # | Risk | Effect | Mitigation |
|---|---|---|---|
| E1 | Lost event (ringbuf full, buffer copy truncated, syscall outside the set) | missing input, stale hit | per-action drop/truncation counter -> uncacheable; same syscall set as ptrace; dual-mode diff (4.2) |
| E2 | Process leaves the tracked tree | missing input | fork inheritance can't be escaped by cgroup moves; IPC to an outside daemon is already a taint (UnixConnect) |
| E3 | Deferred hash sees a later state | wrong input hash | i_version + ino guard -> uncacheable |
| E4 | BPF path walk disagrees with `/proc` readlink (bind mounts, deleted dirs, chroot) | input recorded under wrong path | dual-mode diff; chroot/namespace ops stay a taint |
| E5 | Pre-state notif not delivered (filter missing in a process) | in-place-modified input recorded wrong | filter installed before exec with NO_NEW_PRIVS, inherited by every descendant; startup self-test |
| E6 | Cross-thread ordering in the ringbuf | written-before-read decisions differ | same race exists in ptrace (stop order); within a thread order is exact |
| E7 | io_uring / handle-based opens | invisible I/O | taint, unchanged |
| E8 | Facts ptrace reads live during the stop besides observations: kernel-resolved paths for `..` reads and for every written path's parent, "is this a dir" after mkdir/rename, and the `#!`/`PT_INTERP` loader of an exec | self-written read taken as an input or vice versa; missed loader | captured in the kernel: dentry walk of the opened file / VFS-hook dentries (`vfs_unlink`, `vfs_rename`, `vfs_mkdir`), `i_mode`, and kernel-internal opens during execve (LSM `file_open`); covered by the golden scenarios |

## 4. Validation plan

1. **V1 unit (cloud container; BPF loads here, checked):** run `crates/rfs-trace/tests/trace.rs` against both backends, plus targeted tests for each row of the table in 1 and E1 to E5 (fault injection: 4 KB ringbuf must give uncacheable, never a silent hit).
2. **V2 dual mode (VM):** `RFS_TRACER=dual` attaches ptrace and eBPF to the **same execution** and diffs the normalized `Trace` per action, so there's no run-to-run noise. In dual mode, pre-state comes from ptrace (seccomp gives `USER_NOTIF` priority over `TRACE`, so both can't be active at once); 2.4 is covered by V1 and V3. Order: M0 CMake project, libbase closure (6k actions), full droid record. **Pass: 0 reads ptrace saw that eBPF missed**; any eBPF-only read is explained.
3. **V3 replay (VM):** eBPF-only full-droid record, then replay with coverage.sh: all outputs bit-identical, hits >= run 6 (99.64%), and the same miss classes.
4. **V4 overhead (VM):** plain vs ptrace vs eBPF record on the libbase closure and framework-minus-apex (9.3k), 3 runs each. Full droid: one eBPF record against run 6's ptrace record (25,907 s). A plain full-droid baseline on XFS is still missing; it costs about 7 h if you want the < 10% claim on the full build.

## 5. Contradictions with the plan (flagged)

- **C1:** the plan says filter by cgroup id. This proposal scopes by pid tree (fork inheritance), like ptrace. nsjail and other tools can move processes out of our cgroup, and the cgroup filter would then lose their reads silently.
- **C2:** the plan names LSM hooks (`file_open`, `inode_getattr`, ...). LSM doesn't see negative lookups and only gives resolved paths, not the path as called, which the record keys need. This proposal uses syscall tracepoints.
- **C3:** the production tracer is eBPF **plus** a seccomp user-notif filter for pre-state, not eBPF alone. The pure-eBPF alternative is "a destructive op on an earlier-read, not-yet-hashed path makes the action uncacheable". I can measure how often that happens from run 6's records first.
- **C4:** privileges (plan risk 7): `rfs-traced` runs as root on the VM. That needs your OK when it gets there.
