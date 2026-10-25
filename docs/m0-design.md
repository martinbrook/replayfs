# M0 design: memoizing Ninja on a real filesystem

Milestone **M0** of [plan.md](plan.md). Decisions and deviations from the plan are in [decisions.md](decisions.md).

```
ninja (patched) ──NINJA_ACTION_WRAPPER──▶ rfs-exec ──lookup──▶ rfs-store (CAS + records)
                                            │  hit: materialize outputs, replay stdout/stderr
                                            └─ miss: rfs-trace (ptrace+seccomp) ─▶ record
```

## What gets recorded

The tracer (`crates/rfs-trace`) stops on ~60 file-related syscalls and records, for every path the action had not itself written:

| syscall result | observation | re-checked at lookup as |
|---|---|---|
| `open` for reading, `execve`, `#!` interpreter, ELF `PT_INTERP` | `File{hash}` | BLAKE3 of current content |
| any lookup failing with ENOENT/ENOTDIR (open, stat, access, execve during PATH search, ...) | `Absent` | path still does not resolve |
| `stat`/`lstat`/`statx`/`access` | `Stat{kind,size,exec}` | same kind, size (files), exec bit |
| `getdents` read to the end | `Dir{listing}` (names the action saw, minus its own outputs) | current listing minus the record's outputs |
| `readlink` | `Link{target}` | same target / still not a link |
| O_PATH/O_DIRECTORY open, `chdir`, `mkdir` EEXIST, pre-state of `unlink`/`rename` | `Kind{kind}` | same kind |

Observations are taken while the tracee is stopped at syscall exit, using `rfs_store::observe`, the same code `rfs-exec` runs at lookup. Directory listings are parsed from the tracee's own getdents buffer, not re-read, so a concurrent writer can't make the record disagree with what the action saw.

Writes (`open` for writing, `rename`, `unlink`, `mkdir`, `symlink`, `link`, `chmod`, `utimensat`, `truncate`, ...) are collected as paths. Their final state is captured after the action exits: file blob + exec bit, symlink target, directory, or deleted. In-place modifications (`O_RDWR` without `O_TRUNC`, `chmod`, `truncate`) also record the pre-state content as a read.

`rfs-exec` then classifies each path (`crates/rfs-exec/src/policy.rs`): in-tree (`RFS_ROOT`) and host-allowlisted paths are kept and verified; `/dev/null`, the action's own `/proc/<pid>` and a few volatile host facts are dropped; anything else makes the action uncacheable, with the reason in `<store>/log/exec.jsonl`.

## Store layout

```
$RFS_STORE/cas/ab/cdef...             blobs (BLAKE3, read-only)
$RFS_STORE/ac/ab/cdef.../<h>.json     ActionRecords for key0, newest 8 kept
$RFS_STORE/hashcache/ab/cdef...       (dev,ino,size,mtime,ctime) -> hash
$RFS_STORE/log/exec.jsonl             one line per action: hit/miss/uncacheable/failed
```

`key0 = BLAKE3(schema, argv, cwd, allowlisted env, hash(argv[0]))`.

## Replay-divergence risks

Ways a replayed output could differ from a clean build, and what M0 does about each.

| # | Risk | M0 status |
|---|---|---|
| R1 | A file-state syscall the tracer doesn't decode (`fstat` on an inherited fd, `getxattr`, `inotify`, `name_to_handle_at`) | Undecoded; handle-based opens and io_uring mark the action uncacheable. M2 cross-check against eBPF. |
| R2 | Inputs change while the action runs (missing edge in the build graph) | Content is hashed at the moment of the read, so the record matches what the action saw. A build-graph race is a build bug either way. |
| R3 | Hash cache serves a stale hash (file rewritten with the same size within one ctime tick) | Hashes are only cached for files whose ctime is ≥2 s old at hashing time (`hashcache.rs`). |
| R4 | Output depends on mtimes or other stat fields we don't record (tar/zip/ar without deterministic mode) | `Stat` excludes times on purpose, or nothing would ever hit. Such outputs are already non-reproducible in clean builds; the determinism audit (M7) is the backstop. |
| R5 | Output depends on randomness or time | `getrandom` is logged but allowed (glibc calls it routinely). Time via vDSO is invisible. Same backstop as R4. |
| R6 | Output depends on env vars | Not possible: actions only get allowlisted vars, which are part of key0 (decisions C1). |
| R7 | Out-of-tree content we don't fingerprint | Content reads outside `RFS_ROOT` and the host allowlist make the action uncacheable. Host reads are verified one by one in M0. |
| R8 | Action reads stale content of its own declared output | Content reads of declared outputs are recorded, so a record made against a stale output only matches the same stale output (decisions C4). |
| R9 | Action leaves a declared output unwritten | Uncacheable (decisions C4). |
| R10 | Processes outliving the action keep writing | The tracer waits for every traced process to exit, so nothing escapes; a daemonizing tool would hang the action instead. |
| R11 | Path aliasing (symlinks, `..`) hides that a read was of the action's own output | Conservative: the read is recorded as an input and makes the record miss more often, never replay wrongly. |
| R12 | Kernel-internal reads at exec | `#!` interpreters and the ELF loader are parsed and recorded; shared libraries are opened by ld.so via `openat` and traced normally. |

## M0 exit test

`tests/m0/exit-test.sh` runs the plan's exit criteria on `tests/m0/proj` (static lib, two executables, a generated header written via tmp + rename, an include-path shadowing hazard, and an action that globs a directory). Current result:

```
== 1. clean build with rfs-exec (record)        9 actions recorded, outputs identical to plain build
== 2. clean rebuild                              9/9 replayed, bit-identical
== 3. touch include/config.h (content same)      ninja reran 2 actions, all replayed
== 4. edit include/config.h                      2 predicted actions reran; result matches plain clean build
== 5. add shadow/config.h, clean rebuild         only main.c.o and demo reran; demo prints "hello from shadow/"
== 6. add plugins/gamma.txt, clean rebuild       only plugins.h, other.c.o and other reran
PASS
```

Negative control: with negative lookups dropped from records, step 5 fails (main.c.o is replayed with the stale header), so the test does catch the hazard it is meant to catch. Likewise, with directory listings not verified, step 6 fails: `gen/plugins.h` replays without gamma, because the glob happens inside the action and the new file is on no command line.

**AOSP module:** `tests/m0/aosp-exit-test.sh` on native libbase (AOSP 15, not 16): see [m0-aosp.md](m0-aosp.md) for results and timing overhead.
