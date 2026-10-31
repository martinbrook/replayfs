# M2: eBPF tracer, design and validation

Status (2026-10-29): design approved by martin (pre-state via seccomp user
notification, [decisions.md D4](decisions.md)). Implemented and passing V1 in the
cloud container; V2 to V4 need the build VM. Milestone tag: **M2**.

Exit criteria (plan section 4): event sets agree with the ptrace tracer on a full
build; tracing overhead < 10% on a miss-only build.

## 1. What the ptrace tracer gives us that eBPF can't

`rfs-trace` observes the filesystem **while the tracee is stopped**: content is
hashed at `open` return, and the pre-state of anything a syscall is about to
destroy (in-place write, `unlink`, `rename`, `truncate`, `chmod`) is hashed at
syscall entry. eBPF cannot stop a task and wait for userspace. Everything below
follows from that.

| Observation | ptrace | eBPF backend | Exact? |
|---|---|---|---|
| Absent (ENOENT/ENOTDIR) | errno at exit | errno at `sys_exit` | yes |
| Kind (O_PATH/O_DIRECTORY, chdir) | lstat at exit | `i_mode` of the opened file at exit | yes |
| Stat {kind, size, exec} | lstat at exit | user `stat`/`statx` buffer at exit; `access()`: inode from `fexit/filename_lookup` | yes |
| Link (readlink) | read tracee buffer | user buffer at exit | yes |
| Dir listing (getdents) | read tracee buffer | user buffer at exit (up to 32 KB per call, else tainted) | yes |
| File content | hash at open | hash when the event is processed, checked against size/mtime/ctime the kernel saw at open (2.3) | guarded |
| Every write-type syscall (pre-state, written paths, `..` resolution, is-a-dir) | ptrace stop | **seccomp user notification**, same code while the task is blocked (2.4) | yes |

## 2. Design (as built)

### 2.1 One state machine, two event sources
`crates/rfs-trace/src/state.rs`: `State` takes every filesystem fact as an
argument and never looks at the filesystem while the action runs. The ptrace
backend (`lib.rs`) and the eBPF backend (`ebpf.rs`) both drive the same
`Tracer` (`on_entry`/`on_exit`/`on_exec`), so policy is shared code and a
difference between their traces can only come from capture.

### 2.2 Kernel side: `crates/rfs-ebpf`
- `src/bpf/rfs.bpf.c`, compiled with clang to BPF with BTF, loaded with **aya**
  (pure Rust; it applies the CO-RE relocations itself). No libbpf, libelf or
  bpftool is needed on the build or target machine; `src/bpf/vmlinux.h` declares
  only the fields we read. Deviation from this doc's first draft (libbpf-rs):
  libbpf-sys needs libelf-dev or autotools, and installing packages on the VM
  changes `/etc/ld.so.cache`, a host input of every action.
- Hooks: `tp_btf/sys_enter`, `tp_btf/sys_exit`, `sched_process_fork/exit/exec`;
  optional `fexit/filename_lookup` (inode for `access()`) and
  `fexit/do_open_execat` (files execve opens). The cloud sandbox refuses fexit
  (EPERM); userspace then observes those paths itself, like ptrace at syscall
  exit, only later.
- Scoping: `tracked` map tgid -> action id, set for the root by userspace and
  inherited in `sched_process_fork`. Not cgroups (C1).
- Paths: the user string at entry plus the base directory (cwd or dirfd) walked
  from dentries and `struct mount` in the kernel, so bind mounts come out as the
  process sees them. A string not resident at entry (non-sleepable BPF can't
  fault it in) is re-read at exit, or for a successful execve taken from the
  kernel's copy in `sched_process_exec`.
- Transport: one 256 MB ring buffer (64 MB overflowed in V3), read by a thread at nice -10. Every record that can't be delivered is
  counted per action (`lost`), which taints the action.
- `rfs-traced` (`src/bin/rfs-traced.rs`, `src/remote.rs`): one root daemon
  holds the programs; each `rfs-exec` connects over `/run/rfs-traced.sock`
  (or `RFS_TRACED`) and stays unprivileged. A session may only trace the
  caller's own child with the same uid. Without the daemon, `rfs-exec` loads
  the programs itself (root only; one copy per action, so tests only).

### 2.3 Content hashes
At `open` exit BPF records the inode's size, mtime and ctime (ns). Userspace
hashes the path when it processes the event and compares `stat` afterwards; a
difference taints the action. The action's own later writes can't cause a
false hash: every write-type syscall stops in seccomp (2.4), and the supervisor
processes all earlier events before letting it continue. The remaining window is
another process changing an input while the action runs, which ptrace has too
(between open and read), only shorter. `i_version` is captured but not compared:
userspace can't read it back.

### 2.4 Writes via seccomp user notification
`seccomp::notify_filter()` returns `SECCOMP_RET_USER_NOTIF` for every
syscall in `rfs_ebpf::NOTIFY` (create, remove, rename, link, chmod/chown,
truncate, utimes, xattr by path, `creat`, `openat2`), for `open`/`openat` with
`O_WRONLY|O_RDWR|O_CREAT|O_TRUNC`, and for foreign ABIs. The supervisor syncs the
event stream (a barrier through the collector), runs the ptrace backend's
`on_entry` while the task is blocked, and answers `CONTINUE`; the return value
arrives as an exit record and goes to `on_exit`. Read-only opens and stats never
stop.

## 3. What could make a replayed output differ

| # | Risk | Effect | Mitigation |
|---|---|---|---|
| E1 | Lost record (ring full, oversized getdents) | missing input, stale hit | per-action `lost` counter and truncation flags taint the action (`tests/lost.rs`, 4 KB ring) |
| E2 | Process leaves the tracked tree | missing input | fork inheritance, not cgroups; IPC to an outside daemon is already a taint |
| E3 | Hash taken after an external change | wrong input hash | size/mtime/ctime check, taint |
| E4 | Kernel path walk differs from `/proc` readlink (bind mounts, deleted dirs) | input under a wrong path | dual mode (V2) compares them on every action |
| E5 | A process without the notify filter | writes unobserved | installed before exec with NO_NEW_PRIVS, inherited by every descendant. A tool that installs its own seccomp **listener** gets EBUSY and fails loudly (none known in AOSP; nsjail doesn't) |
| E6 | Cross-thread ordering | written-before-read decisions differ | same race as ptrace; within a thread order is exact |
| E7 | io_uring / handle-based opens | invisible I/O | taint, unchanged |
| E9 | Sync barrier answered while another CPU holds a reserved, uncommitted ring record (the drain stops at it) | a write processed before its thread's earlier reads: an input taken for the action's own output, or the write lost (seen once in the full-droid dual run) | barrier waits until the consumer passes the producer position taken with the request; an exit that arrives after its thread's write stop taints the action |
| E8 | Failed lookups with errno other than ENOENT/ENOTDIR, `access()` without fexit | observed when processed, not at the syscall | rare; dual mode measures it |

## 4. Validation

1. **V1 (cloud container), done:**
   - `crates/rfs-trace/tests/scenarios.rs`: 8 golden scenarios (open modes,
     stat/access/readlink, listings incl. a 2000-entry partial one, removes/
     renames/links/exchange, self-written and `..` paths, exec + interpreters,
     network/namespace taints, threads + fork). With `RFS_TRACER=ebpf` each
     scenario also runs under ptrace and the **whole** traces (loader, libc,
     locale, /proc reads) must be identical: 0 differences over repeated runs.
     With `RFS_TRACER=dual`: 0 differences.
   - `tests/trace.rs` under eBPF, including 200 runs of 16 threads racing
     exit_group.
   - `tests/m0/exit-test.sh` passes with `RFS_TRACER=ebpf` (all 6 steps), and
     with `RFS_TRACER=dual`: 16 traced actions, 0 differences.
   - Unprivileged `rfs-exec` (user nobody) records and replays through
     `rfs-traced`.
2. **V2 dual mode (VM):** `RFS_TRACER=dual` records with ptrace and appends
   each action's differences to `<store>/log/dual.jsonl`. Order: libbase
   closure, then full droid record. **Pass: 0 reads ptrace saw that eBPF
   missed**; any eBPF-only read explained.

   **Results (build VM, kernel 6.12, AOSP 16 droid, binaries at da1ae7c):**
   - libbase closure: 5,523 actions, 0 differences after the statx NULL-path
     fix (da1ae7c); 5,593 outputs bit-identical.
   - Full droid, 2026-10-30: 223,525 actions, 100.00% cacheable, 0 failures.
     Record 26,520 s with both tracers (run 6, ptrace only: 25,907 s).
     7,436 actions differ. **No cacheable action has a read or write that
     eBPF missed without tainting the action.** The differences:
     - 5,659 only `/tmp/hsperfdata_*` (JVM mmap counters, dropped by the
       policy); ~1,790 the action's own `/proc` (dropped too). Dual mode
       now diffs after the policy filter (7172cec).
     - ~1,130 eBPF-only taints on aidl's own temp outputs, hashed as if
       inputs (fixed, 7172cec).
     - 180 reads missed, each in an action tainted "base directory not
       resolved": a path string not paged in at entry (fixed, 45faacf).
     - 2 writes missed (aapt2 `.flat`), tainted: the sync-barrier race,
       E9 (fixed, 8bf62b6).
     - One nsjail action (trusty_security_vm): ~65k path differences inside
       the sandbox's mount namespace; uncacheable on both sides.
     - 0 ptrace-only taints, 0 exit differences.
     The literal pass bar (0 reads missed) is not met by these binaries:
     every miss was tainted, so safe, but cost cacheability under eBPF. The
     three fixes are covered by tests; a dual rerun with them is still to do.
   - Replay of the ptrace record: 221,849 hits, 1,374 misses (run 6: 809),
     358,995 of 358,996 outputs bit-identical. Neither failure involves the
     tracers: 728 misses are run 6's ndk sysroot listing; ~577 are rustc/
     clippy `-L` listings of liblog's output dir, whose contents depend on
     the schedule; the one differing output is
     `release_config_map.timestamp`, a date its action writes when it reruns.
3. **V3 replay (VM):** eBPF-only full-droid record (with the V2 fixes), then replay with
   coverage.sh: all outputs bit-identical, hits >= run 6 (99.64%), same miss
   classes.
4. **V4 overhead (VM):** the V3 run adds a plain build (PLAIN=1) on the same
   disk: eBPF record vs plain is the full-droid overhead. Plus plain vs
   ptrace vs eBPF on the libbase closure, 3 runs each.

### Running it on the VM
```sh
cd ~/replayfs && git fetch && git checkout claude/project-thread-gyjmyo
# clang for -target bpf: the system one, or AOSP's prebuilt
CLANG=$(ls -d ~/aosp/prebuilts/clang/host/linux-x86/clang-r*/bin/clang | tail -1) \
  cargo build --release -p rfs-exec -p rfs-ebpf
sudo ./target/release/rfs-traced &          # root: loads the BPF programs
RFS_TRACER=dual  tests/m1/coverage.sh ...   # V2; then RFS_TRACER=ebpf for V3/V4
jq -c 'select(.agree|not)' $WORK/store/log/dual.jsonl | head
```

### V3 and V4 results (VM, 2026-10-31)
eBPF-only full droid, binaries at 8f259fb, 64 MB ring, same disk as V2.
- Record: 99.27% cacheable (219,039 of 220,658), 0 failures, 20,259 s
  (ptrace run 6: 25,907 s). 1,608 uncacheable actions are lost ring events
  in heavy C++ bursts (skia, frameworks/native and base, protobuf), all
  tainted; fixed after the run by a 256 MB ring, a reader at nice -10 and
  batched delivery (975eea0, 1643492). 0 "path argument unreadable" after
  8f259fb (Rust std's `statx(fd, "", AT_EMPTY_PATH)` with the "" in a page
  6.12 never maps).
- Replay: 215,558 hits, 4,911 misses, 8,029 s. No miss class where eBPF
  recorded differently from ptrace: harness leftovers from V2's out-m2
  (javac anno.srcjar/.pc_state, own validation timestamps; fixed in
  8a986f9), record-time lost events, and the liblog/rlib directory
  listings V2 also missed. 0 differing outputs from hits; 18 from
  re-executed nondeterministic actions (kotlinc .pc_state, openwrt and
  userdata images).
- V4: plain build 16,763 s, so eBPF record is +20.8% (ptrace about +55%).
  The plan's < 10% is not met; martin accepted it for M2 (decisions D5).
- Ring fixes checked on the burst that overflowed (libskia +
  libskia_renderengine, 8,208 actions, -j32, new daemon at eaf6662): 100.00%
  cacheable, 0 lost events, record 1,012 s. Headroom is thin: the reader
  thread peaked at 91% CPU in skia's heaviest phase. If a full build loses
  events again, the next step is less work per record on the reader
  (several readers, or per-CPU rings). Lost events only cost coverage: the
  action is tainted. The full droid was not rerun with the fixes.

## 5. Contradictions with the plan (flagged)

- **C1:** the plan says filter by cgroup id. We scope by pid tree (fork
  inheritance), like ptrace: nsjail and other tools can move processes out of a
  cgroup, and a cgroup filter would then lose their reads silently.
- **C2:** the plan names LSM hooks (`file_open`, `inode_getattr`, ...). LSM
  doesn't see negative lookups and gives resolved paths, not the path as called,
  which the record keys need. We use syscall tracepoints.
- **C3:** the production tracer is eBPF **plus** a seccomp user-notification
  filter for writes, not eBPF alone (D4, decided by martin).
- **C4:** privileges (plan risk 7): `rfs-traced` runs as root. Starting it on
  the VM needs martin's OK.
