# Decisions

Decisions from [plan.md section 7](plan.md#7-decisions-to-make-before-starting), plus choices made while building M0 that the plan doesn't fully specify. Each entry says what could make a replayed output differ from a clean build.

<a id="d1"></a>

## D1. M0 tracer: ptrace + seccomp, eBPF later

**Milestone:** M0. **Decided:** 2026-10-14 by martin.

M0 uses a ptrace tracer with a seccomp-BPF filter (`crates/rfs-trace`). Only the syscalls we decode stop the tracee (`SECCOMP_RET_TRACE`); everything else runs at full speed. eBPF stays M2, cross-checked against this tracer.

**Why:** it is the correctness oracle the plan asks for, it runs unprivileged, and it sees syscall results at exit, which is what negative lookups need.

**Replay-divergence risks:**
- Syscalls outside the traced set that reveal file state: `fstat` on an fd opened elsewhere, `getxattr`/`listxattr`, `inotify`. Mitigation: the eBPF cross-check in M2.
- File I/O through `io_uring` or `open_by_handle_at`: the tracer sees the setup syscall and marks the action uncacheable.
- i386/x32 syscalls are not decoded: they are trapped and the action is marked uncacheable.

<a id="d2"></a>

## D2. Action hook: patched Ninja (`NINJA_ACTION_WRAPPER`)

**Milestone:** M0. **Decided:** 2026-10-14 by martin.

`third_party/ninja/0001-*.patch` against Ninja v1.13.2 (built by `scripts/build-ninja.sh`). With `NINJA_ACTION_WRAPPER` set, Ninja spawns

```
$NINJA_ACTION_WRAPPER --rule R [--out P]... [--depfile D] [--console] -- /bin/sh -c '<cmd>'
```

Unset, behaviour is unchanged (all 410 upstream tests pass). Console-pool actions pass `--console`, and `rfs-exec` runs them directly, uncached.

**Why:** `rfs-exec` needs the declared outputs and depfile (plan 3.4); a `/bin/sh` shim only sees the command string.

**Replay-divergence risk:** none from the hook itself. Soong steps that don't go through Ninja (`soong_build`, Kati) aren't wrapped at all (plan risk 3).

<a id="d3"></a>

## D3. ART/Java in M1: in scope, scoped target first

**Milestone:** M1. **Decided:** 2026-10-25 by martin.

Java tools (javac, turbine, kotlinc, d8/r8, metalava) are made cacheable, not frozen. The ≥ 95% figure is measured on subsets that fit martin's PC (17 GB free disk, 15 GB RAM): the libbase closure, then Java-heavy targets such as framework-minus-apex. The full-droid run (131k actions) waits for a bigger machine. **This deviates from the plan's exit criterion**, which is over the full product.

**Replay-divergence risk:** none from the decision itself; the JVM policy changes carry their own (see [m1.md](m1.md)).

## D4. M2 pre-state capture: eBPF + seccomp user notification

**Milestone:** M2. **Decided by martin 2026-10-29** (see [m2-design.md](m2-design.md) section 2.4, contradiction C3).

eBPF can't stop a task, so it can't hash an input right before the action destroys it. The M2 tracer is eBPF for reads plus a seccomp filter that returns `SECCOMP_RET_USER_NOTIF` for write-type syscalls; the supervisor takes the same entry-time observations ptrace takes today while the task is blocked, then lets the syscall continue. Rejected: pure eBPF with "destructive op on an earlier-read input makes the action uncacheable" (hit-rate loss), and measuring first.

## D5. M2 overhead: about 21% accepted (contradicts the plan's < 10%)

**Milestone:** M2. **Decided by martin 2026-10-31.** V4 measured eBPF-only record of full droid at +20.8% over a plain build on the same disk and -j32 (20,259 s vs 16,763 s; ptrace was about +55%). That figure includes hashing and storing outputs, not only tracing. Every cache miss pays it, but after an edit that is the rebuilt modules only, and a full seed (CI, M6) has nobody waiting on it. Accepted for M2; revisit in M7 hardening. The tracer vs store split was not measured.

<a id="d6"></a>

## D6. Action identity: fixed mount path per checkout

**Milestone:** M3 (decided ahead of it). **Decided:** 2026-10-31 by martin.

Every checkout is mounted at one fixed path inside its own mount namespace; records keep absolute paths (C6) and no root rewriting is done. This lets several checkouts share one store, which SourceFS presents as a headline feature (switching between codebases instantly).

**Why:** rewriting has to find the checkout root wherever it is embedded, including inside outputs. A fixed path needs no rewriting at all.

**Replay-divergence risk:** none from the path itself. With root rewriting instead, an output embedding the root (debug info, depfiles, generated sources) that the placeholder misses would replay naming another checkout's path. Remaining risk: tools that resolve the namespace's real backing path (e.g. through `/proc/self/mountinfo`) would see per-checkout paths; the tracer already records such reads.

<a id="d18"></a>

## D18. Builds run in a fixed root filesystem image (contradicts plan 3.5's per-host allowlist)

**Milestone:** M6 (pulled forward from M7 hardening). **Decided:** 2026-11-11 by martin.

Found by X4': `zlib1g` was upgraded on the build VM on 2026-11-09, after V4 recorded. AOSP's prebuilt clang loads the host's `/lib/x86_64-linux-gnu/libz.so.1`, so every compile and link record made before that missed (17,214 of the first 17,797 misses). That was correct, a miss and never a wrong hit, but it means any host package update costs a full rebuild, and two hosts with different package versions never share records.

Builds now run under `rfsd shell --rootfs <image>`: a Debian 13 root filesystem built once by `tests/m6/rootfs/build-rootfs.sh` (base pinned by digest, packages from one snapshot.debian.org date) and shared as one tarball, checked by its sha256. The image is mounted read-only at `/`, `pivot_root` detaches the host's root, and only `/proc`, `/dev`, `/sys`, fresh tmpfs at `/tmp`, `/run`, `/rfs`, and explicit `--bind host:inside` targets under `/rfs`, `/run` or `/tmp` come from outside. Plan 3.5 hashed allowlisted out-of-tree files "once per host"; with the image they are the same files on every host, so readers on other machines (B2) can hit records from the writer.

Every record made before D18 names host userspace files and misses inside the image, so M6 needs a new full baseline record (X4' rerun).

**Replay-divergence risk:** what still comes from the host: the kernel, `/proc`, `/sys`, `/dev` and the bound directories. Reads there are traced and checked as before (R4 stays covered by Y6 on the laptop). If the old root were not detached, eBPF path walks would return host paths for image files; that causes misses, not wrong hits, and `tests/m6/rootfs-test.sh` checks the detach. An image changed in place (written through its host directory) would be caught by the hash checks, also as misses.

<a id="d17"></a>

## D17. M6: design S1-S8 approved; B = empty store first, laptop later

**Milestone:** M6. **Decided:** 2026-11-10 by martin.

Approved [m6-design.md](m6-design.md) with these answers: (M6-C1) only writer hosts push, today the build VM, with `origin = "ci"`, and readers accept only `ci` records, so plan 3.6 and D16 both hold; (M6-C4) machine B is first an empty store on the build VM (B1), later martin's laptop as the fresh host (B2); (M6-C3) `android-16.0.0_r3` to `_r4` stands in for "about a week of `repo sync`"; Y6 (plain build on B diffed against B's replay) is part of the exit.

**Replay-divergence risk:** B1 shares the host with A, so it cannot show host-fact differences (R4); those are checked only when Y4 and Y6 run on the laptop.

<a id="d16"></a>

## D16. Shared cache: local store stays tier 1, every record also goes to Buildbarn

**Milestone:** M6. **Decided:** 2026-11-10 by martin. Closes the plan section 7 question "Buildbarn from day one vs. local store until M6".

The local store stays as the first tier: lookups go local first, then Buildbarn. Every record and every blob it references (outputs, stdout, stderr) is also written to Buildbarn's CAS and AC, synchronously or by a background upload, so a fresh host with an empty local store can replay fully from Buildbarn. The local copy only speeds up repeat replays on the same machine and keeps builds working when the cache host is down. Design: [m6-design.md](m6-design.md) (S4, S5).

**Replay-divergence risk:** an AC entry visible before all of its blobs are in the CAS would let another host replay a partial set of outputs. Guard: upload blobs first and the AC entry last, the AC's CAS completeness check, and a reader that fetches and BLAKE3-checks every blob of a record before writing any output (m6-design.md R1, R2). A background upload that has not finished yet only causes misses on other hosts.

<a id="d15"></a>

## D15. M5 closed

**Milestone:** M5. **Decided:** 2026-11-10 by martin.

M5 exit criteria (D14) met: X1 passes in the cloud and CI (git 2.56): status, commit, amend, stash, rebase, cherry-pick and reset in the checkout match a real clone, and `rfsd sync` keeps a dirty project. X2 (VM, AOSP 16 r4): `ls-files -s` identical to the real client in 1,011/1,011 projects, `git status` in `frameworks/base` 0.45-0.66 s steady (real client 0.81 s), checkout 57 s. X3 (VM): blobless depth-1 store 177 MB, `rfsd sync` from r3 to r4 in 148 s with 0 kept projects, then 1,011/1,011 projects clean at r4 with `ls-files -s` identical to the real client, 4 blobs fetched. Carried on: X4 (incremental `m droid` after a sync) starts M6; sizes still need a full mirror (M5-C2).

**Replay-divergence risk:** M1-M8 in [m5-design.md](m5-design.md); the stale hash-cache hit after a sync (M1) is guarded by a new ctime on every import (X1 step 6). No build has yet run on a synced tree, so M1 is not yet tested at AOSP scale (X4).

<a id="d14"></a>

## D14. M5: Git integration design G1-G7, validation X1-X3

**Milestone:** M5. **Decided:** 2026-11-09 by martin.

Approved [m5-design.md](m5-design.md) as proposed: a per-checkout repo client in the upper layer sharing one blobless object store per machine (G1/G2, contradicts plan 3.3: M5-C1), a Git index written by rfsd with the FUSE stat data (G3), an fsmonitor v2 hook fed from rfsd's change log with every write logged (G4), per-entry mtime generations with a fresh ctime on every import (G5), `rfsd sync` as fetch + incremental import + remount with a dirty project kept at its old revision (G6, M5-C3/C4), repo compatibility (G7). Sizes still come from a full mirror (M5-C2). M5 exit = X1 (cloud) + X2 + X3 (VM); the overnight incremental build X4 moves to M6 as the start of its realistic-incremental benchmark.

**Replay-divergence risk:** design M1-M8; the main one is a stale hash-cache hit after a sync (inodes reassigned, mtimes kept), guarded by a new ctime for every node on every import and tested in X1 step 6.

<a id="d13"></a>

## D13. M4 closed; remaining plain-build stalls go to M7

**Milestone:** M4. **Decided:** 2026-11-09 by martin.

M4 exit criterion met: full-droid lazy replay with the upper in tmpfs, warm 822 s (< 900 s; W3b r2, 99.97% hits, the 45 misses are Rust cascades as in M3), 0 lazily replayed outputs differ from V4. P4 resume test passed (libbase). W4 plain full-droid build with out/ in rfsd, after the backing-cache fix (7325fab): Ninja 18,456 s, native +10.0%, V3 +2.1%. martin chose to fix the first W4's +13.3% before closing (8 Nov) and to close at the bar. Carried to M7 with D5: slower getattr/fsync/dir ops and ~46 s stalls seen in W4 r2 (HDD 96% full), and treating paths an action deletes before reading as non-inputs (P4 finding).

**Replay-divergence risk:** none new; F1-F11 in [m4-design.md](m4-design.md). The backing cache (F11) reuses a backing only for the same blob or upper (dev, ino); W1 fails with that check removed.

<a id="d12"></a>

## D12. M4: Ninja patch 0002, lock file and replayed depfiles off `out/`

**Milestone:** M4. **Decided:** 2026-11-06 by martin (over "keep as is, measure full droid" and "pause lazy outputs").

W2 showed Ninja's single thread making ~7 FUSE requests per edge once `out/` is in rfsd (~9 ms per edge on the VM vs ~0.4 ms native). `third_party/ninja/0002-*.patch` adds two opt-in variables:
- `NINJA_LOCK_FILE`: path of the lock file Ninja rewrites before each edge to read the filesystem clock (upstream: `<builddir>/.ninja_lock`), e.g. in `/dev/shm`.
- `NINJA_DEPFILE_DIR`: for `deps = gcc` edges Ninja passes `--depfile-handoff <dir>/<pid>.<n>.d` to the wrapper. On a replay hit rfs-exec writes the depfile there instead of into `out/`; Ninja reads and deletes the handoff file, and still deletes the `out/` path as usual. On a miss nothing changes (the action writes the depfile into `out/`).

**Replay-divergence risks:**
- The deps log is built from the handoff copy: same blob as the `out/` depfile would be, so the same deps. W1 2b checks `ninja -t deps` is identical and the next build is a no-op.
- A stale handoff file (same Ninja pid and sequence number from an earlier crashed run) would be read in place of the real depfile. Handoff names include Ninja's pid; use a fresh directory per build (coverage.sh creates it).
- The edge start time now comes from the lock file's filesystem clock. If that filesystem's timestamps are finer than `out/`'s, an output could look older than its command start and rebuild next time: slower, not wrong. tmpfs and XFS both have ns timestamps.
- `-d keepdepfile` users see no depfile in `out/` on replayed edges.

<a id="d11"></a>

## D11. M4: lazy outputs in rfsd's upper layer (L1-L6), W4 included

**Milestone:** M4. **Decided:** 2026-11-06 by martin.

`out/` moves into rfsd's upper layer (ends D8); replayed outputs are lazy files (sparse placeholder + `trusted.rfs.blob`, reads served from the CAS blob, checks answered from the digest, any write makes the file real; depfiles still byte-copied). Plan deviations M4-C1 (only the upper layer in tmpfs, store on HDD) and M4-C2 (no keep-old-mtime) accepted. Validation W1-W4 including the overnight full-droid plain build with `out/` in rfsd (W4). See [m4-design.md](m4-design.md).

**Replay-divergence risk:** design F1-F9; the main one is a write that bypasses rfsd and leaves a stale digest (F2), guarded by realizing on every write open/truncate before the reply and tested by W1.

<a id="d10"></a>

## D10. M3: index format, fetch source and `.git` (C2-C4)

**Milestone:** M3. **Decided:** 2026-11-06 by martin.

C2: the base index is rfsd's own flat mmap format, not rkyv or LMDB (plan 3.2). C3: M3 fetches blobs from the local repo client, not a blobless promisor clone (plan 3.2; blob sizes for `ls-tree -l` are the open problem for M5). C4: each project's `.git` is a symlink to its git dir, with no partial-clone presentation, index or fsmonitor (plan 3.3; M5). See [m3-design.md section 2](m3-design.md#2-contradictions-with-the-plan).

**Replay-divergence risk:** none beyond design E1 and E8, which V1 and V2 test.

<a id="d9"></a>

## D9. M3: the 2-minute checkout target is met by incremental import

**Milestone:** M3. **Decided:** 2026-11-06 by martin.

A cold first import of AOSP 16 takes ~310 s on the VM's HDD pool (random reads of tree objects and blob headers; more jobs don't help). `rfsd import` keeps each project's listing in `<store>/importcache`, keyed by git version, commit, project path and checkout-conversion config, so a re-import after `repo sync` relists only projects that moved. The first cold import stays a known limit until an index is served (M5/M6).

**Replay-divergence risk:** a stale cached listing would serve an old tree. The key covers every input of the listing; converted content must still be in the CAS or the entry is ignored; V1 checks cached, uncached and post-commit imports give the same index.

<a id="d8"></a>

## D8. M3: `out/` stays a real directory until M4 (contradicts plan 3.2)

**Milestone:** M3. **Decided:** 2026-11-03 by martin.

Plan 3.2 puts `out/` in rfsd's upper layer. In M3 `out/` is a real XFS directory bind-mounted at `/rfs/src/out` inside `rfsd shell`'s namespace; it moves into rfsd with M4's replayed-output layer, so that layer is built once.

**Why:** reflink replay and Ninja's millions of `out/` stats stay native, which keeps the M3 build and replay targets realistic.

**Replay-divergence risk:** none from the choice itself: outputs live on the same filesystem as in M1/M2. Writes that land in the source tree instead of `out/` go to the upper layer and are logged in `changes.jsonl`.

<a id="d7"></a>

## D7. Hash-cache seeding on by default

**Milestone:** M1+ (P1). **Decided:** 2026-11-01 by martin.

After a hit, `rfs-exec` writes each replayed output's blob digest into the hash cache, keyed on the file's final stat, and waits for the coarse clock to pass the newest ctime before it exits. `RFS_SEED_HASHCACHE=0` turns it off. Full-droid replay went from 7,824 s to 5,399 s with page caches dropped, and output hashes were identical across all 358,985 outputs (docs/m1.md, P1).

**Replay-divergence risk:** a seeded entry is stale only if the same inode is rewritten in place, at the same size, within the same timestamp tick, before `rfs-exec` exits. Only a process that doesn't depend on the action could do that, and that also races in a clean build. Files with zero ctime nanoseconds (1–2 s timestamp filesystems) are not seeded (plan risk 8).

## Choices made while building M0

These fill gaps in the plan. Three of them contradict the plan as written and are flagged.

### C1. Environment is scrubbed, not checked (contradicts plan 3.5)

Plan 3.5 says reading an env var outside the allowlist makes an action uncacheable. ptrace can't see `getenv()`, so `rfs-exec` runs each action with **only** the allowlisted variables (`RFS_ENV_ALLOW`, default `PATH,LANG,LC_*,TZ,TMPDIR,SOURCE_DATE_EPOCH`), and those values are part of `key0`. A recorded output can't depend on a variable the action never had.

`OUT_DIR` and `JAVA_HOME` were added to the default allowlist in M1 (genrule scripts `exec java`; `tests/m1/coverage.sh` puts the tree's JDK on PATH like soong_ui's `out/.path/java`): soong_ui exports it and AOSP commands expand `$OUT_DIR` (header-abi-dumper). Its value is part of `key0`, so no replay risk.

AOSP 16 full droid (run 2) failed on a Rust action that reads `TARGET_BUILD_VARIANT` with `env!()`. The default allowlist now also has the rest of what soong_ui passes to Ninja (`build/soong/ui/build/ninja.go`): `TARGET_PRODUCT`, `TARGET_BUILD_VARIANT`, `TARGET_BUILD_APPS`, `PYTHONDONTWRITEBYTECODE`, `EMMA_INSTRUMENT_FRAMEWORK`, `BUILD_BROKEN_INCORRECT_PARTITION_IMAGES`, `SOONG_USE_PARTIAL_COMPILE`, `RUST_BACKTRACE`, `RUST_LOG`. Left out on purpose: `HOME`, `USER`, `PWD` (per user/machine, would split the cache), `CCACHE_*`, `ASAN_*`, `TOOLCHAIN_RUSAGE_OUTPUT`, `SOONG_METRICS_AGGREGATION_DIR`, `CIPD_PROXY_URL`. All values are in `key0`; a different lunch variant is a different key, never a wrong hit.

Cost: an action that needs e.g. `HOME` or `OUT_DIR` fails under `rfs-exec` until the variable is added to the allowlist. That is visible (the build breaks), not silent.

### C2. Out-of-tree negative lookups are verified, not uncacheable (contradicts plan 3.5)

Plan 3.5 makes any out-of-tree read outside the host allowlist uncacheable. On real machines `PATH` includes `~/.local/bin`, `~/.cargo/bin` and similar, so gcc's search for `as` probes them and every compile was uncacheable. Negative lookups (ENOENT/ENOTDIR) anywhere are now recorded and re-checked at lookup like host reads. A tool later dropped into `~/.local/bin` still causes a miss. Content reads outside the allowlist still make the action uncacheable.

Negative lookups under `/tmp` are dropped: they are random temp names (gcc's `/tmp/ccXXXXXX.s`).

### C3. Exit criterion wording: "touching a header" (contradicts plan section 4)

Lookup compares content hashes, so `touch` without a content change makes Ninja rerun the dependents and `rfs-exec` **replays** all of them. The exit test therefore checks two things:
- touch only: Ninja reruns N actions, all N are hits;
- content edit: the actions that really rerun are exactly the ones `ninja -n` lists.

`ninja -n` (dry run) is used as the predictor, not `ninja -t query`, which lists a node's inputs/outputs rather than what will rebuild.

### C4. Declared outputs

- Stat, existence and readlink observations of an action's own declared outputs (`--out`, `--depfile`) are ignored, so incremental and clean builds share records. Content reads of a declared output are kept (`ar r` on an existing archive depends on the old archive).
- An action that exits 0 without writing every declared output is uncacheable. Replaying it would leave a clean build without that output. This covers restat-style rules that skip writing an unchanged output.
- M1 refinement: if a declared output did not exist before the action and still doesn't after (javac's `anno.srcjar` with no annotation processors, metalava's optional API files), the record says "absent" and replay removes any stale copy. A clean run leaves it absent too, so there is no replay risk against a clean build. In an incremental build with a stale copy from an older run, the real tool might leave the stale file where replay removes it. That matches a clean build, which is the oracle. The restat case (output existed and was left alone) stays uncacheable unless the action read it.
- M1: a declared output that existed, was **content-read** by the action and left alone (`cmp -s new old || mv new old`, `symbols_map -write_if_changed`) is recorded as an output with that content. The content read is in the record, so a hit needs the same old content, and replay writes back exactly that. Replay-divergence risk: none against a real run, except the mtime, which replay always renews (see above).
- Plan 3.4 suggests a replay with identical content could keep the old mtime for `restat`. M0 always rewrites outputs (new mtime), like a real run.

### C5. `key0` tool identity

Under Ninja, argv[0] is always `/bin/sh`, so hashing it (plan 3.4) identifies nothing. `key0` still includes it, but the real tool identity comes from the `execve` reads: every executed binary, its `#!` interpreter and its ELF `PT_INTERP` loader are recorded as content reads and verified at lookup.

### C6. Absolute paths in records

Records store absolute paths, so they only replay in the same checkout location. Plan 7's "fixed mount path vs. root rewriting" is now decided: fixed path (D6, from M3). M0 to M2 run in one location.

### C7. Network: uncacheable on use, not on socket creation (contradicts plan 3.5)

**Milestone:** M1. Plan 3.5 lists "network sockets" as an uncacheable trigger. Every JVM creates an `AF_INET6` socket at start-up to probe IPv6 support and never uses it, so that rule made every Java action uncacheable. The tracer now taints only network *use*:

- `connect`, `bind`, or `sendto`/`sendmsg`/`sendmmsg` to an `AF_INET`/`AF_INET6` address;
- any `listen()` (an unbound IP socket binds implicitly; families aren't tracked per fd, so AF_UNIX `listen` counts too);
- socket ioctls in the `SIOC*` range (`0x89xx`), which reveal host interfaces without connecting;
- creating an `AF_NETLINK` or `AF_PACKET` socket (unchanged).

**Replay-divergence risk:** an action that learns host state from an IP socket some other way: `getsockopt`/`getsockname` on a never-connected socket, or `recv` on a socket inherited from outside the action (Ninja passes only stdio). `tests/m1/jvm-selftest.sh` checks the cases above.

### C8. Scratch directories the action creates are not inputs

**Milestone:** M1. Found on the AOSP libbase replay: sbox genrules, protoc, kotlinc and aconfig actions missed on every replay, because their records held "directory exists" for scratch dirs they create and delete themselves (`out/soong/.temp/sbox`, `proto0.tmp/com/google/..`, `kotlinc/srcJars/..`).

- Reads spelled with `..` are resolved by the kernel at observation time and dropped if they land on something the action wrote (file, or `d/..` naming a written directory).
- Existence, kind or absence of a directory the action later wrote *below*, or created itself with `mkdir`, is dropped: whatever its prior state, the action ends with it a directory, and replay creates it. Listings and content reads are kept. The `mkdir` case was found on AOSP 16 droid: zipsync extracts into an undeclared `aapt2/reszip/<name>.flata` dir that survives the clean, so all 163 `aapt2CompileZip` actions (and unzipAAR's `aar/values`) missed on replay.
- A listing of a directory the action itself created is not an input (already true since M0). If a leftover file sits in such a dir at lookup, replay gives the clean-build result, not what rerunning in the dirty tree would give.

- Files below a directory the action renamed into place are self-written (genrules `mv temp/absl my_include_dir/`, then sbox reads them). Renaming an *input* directory still taints the action (`InputDirMoved`).
- "x was absent", where the action's first write to x replaced it whole (O_TRUNC/O_EXCL open, rename onto it, successful unlink), is dropped. Found on AOSP 16: rustc probes and then writes an undeclared `<out>.rlib.d.raw`, which survives a clean, so every Rust action missed on replay. Appending to x (O_APPEND without O_TRUNC) keeps the observation.

**Replay-divergence risk:** an action that writes x differently depending on whether x existed before (without reading it), e.g. a "first run" marker; or one whose output depends on whether one of its output's ancestor directories already existed, without a listing or content read of it. A `mkdir` without `-p` that fails would fail the action, which isn't recorded.

Not relaxed (AOSP 16 droid, about 50 rustc/clippy misses): a listing of a *search* directory (rustc `-L`) that another, unrelated edge writes into (`meta_lic` from licenseMetadataRule). Whether the sibling's file exists at lookup depends on Ninja's scheduling, so these miss at random. They stay misses: dropping names from a search-dir listing could hide a new candidate the tool would have picked.

Not relaxed: the prior existence of a file the action deletes (`rm x` fails if `x` is absent, `rm -f x` doesn't, and the tracer can't tell them apart). A leftover `x.tmp` from an earlier write-if-changed run therefore causes a miss, not a wrong replay.

### C9. Device existence and stat are not inputs

**Milestone:** M1. mke2fs (via apexer) stats every block device in `/proc/mounts` (`/dev/loopN` for snaps, `/dev/fuse`) to check whether its target is mounted. Non-content observations under `/dev` are dropped; content reads and listings of `/dev` still make an action uncacheable.

mke2fs also reads `/proc/swaps` (dropped: the target must not be an active swap device, and its Used column changes constantly) and `/sys/fs/ext4/features/lazy_itable_init` (verified as a host fact: it sets mke2fs's default and can change the image).

**Replay-divergence risk:** a tool whose output depends on which device nodes exist or on swap state. None known in AOSP.

## Plan inconsistency found

Plan 3.1 says "**Later (M5):** map onto REAPI", but the milestone table puts Git integration at M5 and the shared cache (REAPI/Buildbarn) at M6. This repo assumes the table is right (REAPI = M6).

## Still open (plan section 7)

- None. Buildbarn vs. local store was decided in D16 (local store as tier 1, everything also in Buildbarn).

Plan section 0/4 says ~200k actions; AOSP 15 `sdk_car_x86_64` droid is 131k (see [m1.md](m1.md)).
