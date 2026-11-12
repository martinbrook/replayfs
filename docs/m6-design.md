# M6: Shared cache on Buildbarn, design and validation

Status (2026-11-10): design approved (D17, answers in section 5). Tier decision D16.
S1-S5 and S7 built (`crates/rfs-remote`, `rfs-exec`); **Y1 passes in the
cloud** on the in-memory fake cache, and CI runs it against a real bb-storage.
Milestone tag: **M6**.

Exit criteria (plan section 4): machine B replays a build recorded on
machine A; provenance rules enforced; a benchmark reports hit rate and wall
time for a full replay and for a realistic incremental build (record at
commit A, build after about a week of `repo sync`). D14 adds: M6 starts with
X4, the incremental `m droid` on a synced tree.

## 0. Where we start

- Local store (`crates/rfs-store`): blobs in `<store>/cas/` keyed by **BLAKE3**
  of the content; up to 8 records per `key0` in `<store>/ac/<key0>/<h>.json.zst`.
  `rfs-exec` looks up records, re-verifies every read on this host, and
  replays only if every output blob is in the local CAS.
- Records hold absolute paths (C6); every checkout mounts at one fixed path (D6).
- Host reads under `/usr`, `/lib`, `/etc`, ... are recorded and verified one
  by one. Some host facts are **dropped, not verified** (`policy.rs`:
  `/proc/cpuinfo`, `/proc/meminfo`, `osrelease`, cgroup limits, `/proc/mounts`,
  IPv6 interface list). Until now A and B were always the same machine, so
  these never mattered. In M6 they do (risk R4).
- Buildbarn: one bb-storage node (`<cache-host>`, [buildbarn.md](buildbarn.md)),
  CAS 640 GiB + AC 16 GiB, ring buffers, AC checks CAS completeness, no
  auth, no remote execution. Its capabilities list BLAKE3.
- Full-droid V4 store on the VM: ~93 GB (records + blobs), ~223k actions.

## 1. Proposal

| # | Proposal | Detail |
|---|---|---|
| S1 | REAPI with the BLAKE3 digest function | Local keys are already BLAKE3 of the content, so local CAS key = remote CAS key and nothing is rehashed. Every request sets `digest_function = BLAKE3`. Checked first by Y0. |
| S2 | One AC entry per `key0` | AC key = digest of a fixed synthetic `Action` built from `key0` (and a namespace version `replayfs/m6/v1`). `ActionResult.output_files` lists the up-to-8 newest **record blobs** plus **every blob they reference** (outputs, stdout, stderr). bb-storage's completeness check then refuses to return the entry once any of those blobs is evicted. Push = get, merge, keep newest 8, update. A lost update in a race drops a record: a miss, never a wrong hit. |
| S3 | `rfs-remote` daemon (new crate) | One gRPC channel (`tonic`) to Buildbarn, a Unix socket for `rfs-exec`. Needed because a build starts ~223k short-lived `rfs-exec` processes; a gRPC connection and runtime per process would cost more than a local lookup. Same shape as `rfs-traced`. |
| S4 | Read path: local first, then remote | Unchanged local lookup. On a local miss (no record, none verifies, or a blob missing) `rfs-exec` asks `rfs-remote`: `GetActionResult(key0)`, record blobs written into the local `ac/` dir, reads verified **locally exactly as today**, then the chosen record's missing blobs fetched into the local CAS (BatchReadBlobs for small ones, ByteStream above ~4 MiB), each **BLAKE3-checked before its atomic rename**. Only then replay. Any error, timeout or daemon down = run the action. Per-build negative cache for AC misses. |
| S5 | Write path: every record also lands in Buildbarn (D16) | After `put_record`, `rfs-exec` drops a spool entry in `<store>/push/`. `rfs-remote` drains it: `FindMissingBlobs` over all referenced blobs, upload the missing ones, and **only then** update the AC entry. The spool survives crashes and pushes are idempotent. `rfs-remote flush` waits for an empty spool (end of a record build); `rfs-remote push --all` backfills an existing store (the V4 store). |
| S6 | Lazy outputs (M4) on a fresh host | Phase 1: blobs are fetched at hit time, so rfsd's lazy files keep pointing into the local CAS and nothing in rfsd changes. Phase 2, only if Y4 is fetch-bound: rfsd fetches a blob from Buildbarn on first open. |
| S7 | Provenance | Hosts set `RFS_REMOTE_PUSH=1` to be writers; their records get `provenance.origin = "ci"` and are pushed. Readers accept remote records only with `origin = "ci"` (`RFS_REMOTE_ACCEPT=ci`). Records made with push off stay local. See M6-C1. |
| S8 | Remote records seed nothing else | A fetched record is stored locally like a local one (with its origin kept), so a second replay on B is local-only. Hash-cache seeding (D7) works as today. |

```sh
# writer (build VM, A)
rfs-remote serve --endpoint grpc://<cache-host>:8980 --store $RFS_STORE &
RFS_REMOTE=/run/rfs-remote.sock RFS_REMOTE_PUSH=1 m droid    # records + push
rfs-remote flush                                            # spool empty
rfs-remote push --all                                       # backfill an old store

# reader (fresh host, B): empty $RFS_STORE, same fixed mount path
rfs-remote serve --endpoint grpc://<cache-host>:8980 --store $RFS_STORE &
RFS_REMOTE=/run/rfs-remote.sock m droid
```

### As built

- `crates/rfs-remote`: vendored, wire-compatible subset of the REAPI v2 and
  ByteStream protos (compiled with protox, no protoc); `client` (BLAKE3 on
  every call, BatchUpdate/BatchRead up to 3 MiB per batch, ByteStream above);
  `ac` (AC key = digest of `Action{Command[replayfs/m6/v1, key0]}`, entry
  paths `r/<created>/<id>` and `b/<id>/<digest>`, merge newest first, 8 per
  key0); `sync` (push, spool, lookup, fetch); `daemon`; `fake` (in-memory
  cache with bb-storage's completeness check, for tests).
- `rfs-remote serve --socket S --endpoint E [--push-store DIR]`: the daemon.
  With `--push-store` it drains that store's spool every second.
  `flush`, `drain`, `push-all [--origin-override ci]`, `check`, `origins`,
  `fake-serve` as in the module doc.
- `rfs-exec`: `RFS_REMOTE=<socket>` asks the daemon after a local miss
  (`prof.remote` = `hit`/`miss`/`error`, `remote_us`, `remote_bytes` in
  exec.jsonl); `RFS_REMOTE_PUSH=1` makes records `ci` and spools them.
- Cache down: the daemon fails lookups fast for 15 s after an unreachable
  error, so a build doesn't wait a connect timeout per action.
- Local store additions: `Cas::writer` / `put_verified` (commit only if the
  bytes hash to the expected digest), `Store::put_record_json`,
  `record_files`, `has_record`, `all_keys`, `spool`.
- **Y1** (`tests/m6/y1-test.sh`, M0 CMake project): writer records and
  pushes; reader with an empty store replays 9/9 from the cache,
  bit-identical, all records `ci`; second replay local; cache down: all
  misses, outputs identical, nothing queued. Also 7 tests in
  `crates/rfs-remote/tests/remote.rs`: evicted blob hides the entry, corrupt
  blobs and records rejected, `local` records not pushed or accepted, merge
  of two writers, spool recovery after a failed push and a crash, daemon over
  the socket.

### Results on the build VM (2026-11-10)

- **Y0 passed.** `rfs-remote check` from the VM to `<cache-host>`: BLAKE3
  offered (`digest_functions=[9, 10, 3, 2, 1, 8, 5, 6]`). `rfs-remote bench`
  (256 MiB blob + 4,000 x 16 KiB, two runs): large blobs 113-115 MB/s up,
  107-109 MB/s down (gigabit line rate; the VM's virtio NIC reports no
  speed); small blobs 2,620-2,670/s up, 1,570-2,050/s down. Before the
  HTTP/2 window fix (16 MiB stream window) a ByteStream upload ran at
  25 MB/s even locally. So a fresh host that fetches all ~90 GB of
  full-droid outputs needs about 14 min of transfer at best (S6).
- **Y1 passed against the real bb-storage** (`RFS_TEST_ENDPOINT`, 28.6 s):
  9/9 replayed from the cache into an empty store, bit-identical; cache-down
  case all misses with identical outputs. On the VM, building `rfs-ebpf`
  needs `CLANG=<aosp>/prebuilts/clang/host/linux-x86/clang-r574158/bin/clang`
  (no system clang), also for the test scripts.
- **The V4 store was recorded at `android-16.0.0_r4`** (1,011/1,011 pinned
  SHAs = the r4 tags) and the VM's client is at r4. X4 therefore needs a new
  record run at r3 before the incremental build at r4.

### X4 and Y4 on the build VM (10-11 Nov, standing IO cap)

- **X4 record at r3 with push (passed).** New empty store, r3 checkout (1,000
  projects) at the fixed mount path, `RFS_TRACER=ebpf RFS_LAZY=1
  RFS_REMOTE_PUSH=1`. Ninja 26,125 s for 209,550 edges (V4 uncapped: 21,052 s);
  209,539 misses, 11 uncacheable, 0 failed (99.99% cacheable). Pushed live
  during the build: 209,539 records, 1,025,300 blobs, 91.15 GB, 0 errors; the
  final flush had nothing left. Local store 87 GB; with out/ in the rfsd upper
  the run used 198 GB. 0 source-tree writes by the build.
  Found: `rfsd import` silently dropped 7 r3-only projects that the r4
  client's `project.list` lacks (Soong then failed on `prebuilts/vndk/v30`);
  it now reports them (5701eb8).
- **X4 r3 to r4 is not an incremental build.** `rfsd sync` 320 s (676 moved),
  but r4 is the QPR2 release: default clang `clang-r547379` to
  `clang-r563880c` and rust 1.84.1 to 1.88.0, so `ninja -n -d explain` marks
  216,603 of 216,603 edges dirty (a real checkout would rebuild the same).
  Stopped at 44,031 edges: 9.06% hits, 40,040 misses. Every AOSP 16 tag after
  r3 changes the compiler (r1-r3 share `clang-r547379`). martin chose a
  replacement (X4'): r3 plus about a week of real r3-to-r4 commits in projects
  outside the toolchain, built incrementally on the X4 out/.
- **Y4 B1 (passed): empty store, same VM, Buildbarn only.** Same r3 checkout,
  fresh upper, empty store, reader daemon with `--accept ci`.

  | | cold | warm (local store) |
  |---|---|---|
  | Ninja wall | 5,350 s (+ Soong 492 s) | 1,312 s |
  | hits | 208,138 (99.33%), all from the cache | 208,481 (99.49%) |
  | misses | 1,272 lookup errors + 129 | 790 |
  | fetched | 76.15 GB | 0 |
  | output diffs vs X4 record | 66 | 66 |

  All 66 diffs are outputs of actions that ran locally (images, build.prop,
  vbmeta, openwrt rootfs: they embed build time); **0 wrong hits.** The 1,272
  cold errors are lookups that failed after about 30.5 s while the daemon
  downloaded large blobs; those actions ran locally. Cause not proven (the
  client's socket timeout is 60 s); guess: AC lookups queued behind slow,
  disk-capped ByteStream reads on the single HTTP/2 connection. faff932 moves
  blob transfers to 4 separate connections and logs every failed or slow op.
  732 of the warm misses are `cc` actions whose recorded listing of
  `out/soong/ndk/sysroot/usr/lib` differs: other actions fill that directory
  concurrently, so the listing an action sees depends on timing (a miss,
  never a wrong hit).

### X4' run 1 and the fixed image (11 Nov, D18)

- **X4' scouting.** r3 is on the QPR1 line and r4 on QPR2 (r3 is not an
  ancestor of r4 in 515 of 600 candidate projects), and no project has
  first-parent commits in r3 + 7 days, so "r3 plus a week" does not exist.
  martin chose instead A = r4 with the 36 non-toolchain projects that changed
  after 2025-10-29 set back to their last commit before it (43 commits, same
  clang and Rust), built r4 -> A on a reflink clone of V4's out/ with V4's
  store. Sync r4 -> A: 125 s, 36 moved, all 36 match `ls-tree A`.
- **Run 1, stopped at 73,333 of 223,514 edges** (martin): 37,078 local hits,
  18,475 from Buildbarn (X4 D's r4 records), 17,797 misses, 0 remote errors
  and no breaker trips (13e89ef). 17,214 misses name
  `/lib/x86_64-linux-gnu/libz.so.1`: `zlib1g` was upgraded on the VM on
  2026-11-09, after V4 recorded, and the prebuilt clang loads it. Correct
  (misses, no wrong hits), but it hides the incremental. Ninja also found
  `.ninja_log` reset ("build log version is too old") so every edge was
  dirty; cause under investigation.
- **D18: builds run in a fixed image.** `rfsd shell --rootfs <dir>
  [--bind host:inside]...` pivots into a read-only Debian 13 root filesystem
  (`tests/m6/rootfs/build-rootfs.sh`: base by digest, packages from one
  snapshot.debian.org date, `packages.txt` extended by
  `host-reads.sh` from the V4 records), detaches the host root, and mounts
  only `/proc`, `/dev`, `/sys`, tmpfs `/tmp`, `/run`, `/rfs` and the named
  binds. `tests/m6/rootfs-test.sh` (cloud, root): the same image at two host
  paths shares records, a changed library in the image misses with its image
  path, the image is read-only and the host root is gone. Next: build the
  image on the VM, check the eBPF tracer reports image paths (libbase), then a
  new r4 baseline record in the image and the A incremental.

### D18 runs on the build VM (11-12 Nov)

- **Image:** Debian 13 from `debian:trixie` by digest plus snapshot
  20261111T000000Z, 161 packages, 378 MB (`tests/m6/rootfs/lock.env`).
  `host-reads.sh` on 20,000 V4 records: 356 distinct out-of-tree paths; the
  packages that own them were added; gcc/libgcc-dev, cuda and similar stay
  out because clang only probes them and must keep seeing them absent.
  `rootfs-test.sh` passes on the VM with ptrace and eBPF.
- **libbase in the image (eBPF, fresh store):** 5,278 actions recorded, 100%
  cacheable, 324 s; clean replay 5,278/5,278 hits in 72 s, 5,348 outputs
  identical; 0 records name a host path. (Both runs stopped 245 edges early
  on the disk guard; no action failed.)
- **r4 baseline in the image (push on):** 223,514 actions, 100.00% cacheable
  (9 uncacheable: /dev/shm writes, nsjail boringssl, /proc/cmdline, trusty),
  0 failed, Ninja 25,235 s under the IO cap (X4 B on the host: 26,125 s), wall
  34,942 s; 223,505 records, 650,496 blobs, 79.4 GB pushed, final flush 0
  errors. Store 92 GB, out/ 118 GB. The first writer daemon hit bb-storage's
  4 MiB receive limit on one AC entry (merged with older records under the
  same key0), fixed by `ac::fit` (dfbe15f): oldest records are dropped first,
  an entry too big even alone is not published (counted as `too_big`; 0 here).
- **`.ninja_log`:** soong_ui runs its own Ninja and writes `out/.ninja_log`
  as v5; our Ninja (v7) then discards it and every edge looks dirty (the
  X4' run 1 symptom). On the baseline's fresh out/ it doesn't matter; for an
  incremental, keep the pre-Soong log (the run script restores it). This only
  changes what Ninja schedules, never what rfs-exec replays.
- **X4'' incremental (r4 -> A, 36 projects back two weeks, 43 commits), on a
  reflink clone of the baseline's out/ and its store:** sync 178 s; Soong 444
  s; Ninja dirty set 31,061 of 223,514 edges (13.9%); Ninja 4,867 s; 30,887
  actions: 28,674 local hits (92.84%), 2,212 misses, 1 uncacheable. Misses
  are the real downstream of the change: aapt2Link 567, CpWithBash 380, rustc
  204, aapt2Compile 143 (mismatches on framework-res's package-res.apk,
  dexpreopt boot.art, libbinder_ndk, the system image staging). 0 source
  writes; push 0 errors. **Spot check:** 20 hit actions under the 36
  projects rerun as plain commands in the image, 0 output differences (8
  skipped: they need Ninja rspfiles that exist only during a build).
- **Found:** (1) remote lookups from inside the image sent the store path as
  seen there (`/rfs/work/store`) and the daemon failed to open it: all 2,213
  were `remote=error` (misses). Fixed by `rfs-remote serve --store-map
  INSIDE=HOST` (dfe3884). (2) `git` inside the image says "not a git
  repository": the checkout's gitdirs name the host client's `.repo` path.
  Builds don't need it; `git status` from the host is clean in all 36
  projects. Open.

## 2. Contradictions with the plan

- **M6-C1 (plan 3.6 vs D16).** Plan 3.6: only CI-provenance records go to the
  shared cache. D16 (martin): every record and output also lands in
  Buildbarn. Proposed reading: every record a **writer** host makes is
  pushed; today the build VM is the only writer, so both hold. If martin
  wants records from every machine pushed (developer machines too), plan 3.6
  changes and readers must accept `local` records. **Needs martin's call.**
- **M6-C2 (enforcement).** Buildbarn has no auth (LAN-only, 2026-11-07), so
  "provenance rules enforced" can only be enforced by the client: any host on
  the LAN can write an AC entry. Real enforcement needs auth/TLS on the cache
  or signed records (M7 or before the cache leaves the LAN).
- **M6-C3 ("about a week of `repo sync`").** AOSP no longer publishes a weekly
  branch (found in X3); the nearest real step is one release tag
  (`android-16.0.0_r3` to `_r4`). The benchmark uses that and reports the
  number of projects and files changed, so the size of the step is visible.
- **M6-C4 (machine B).** The exit criterion needs a second machine. Proposed:
  a clone of the build VM's OS with an empty store (B2). An empty store on the
  same VM (B1) is a cheaper first step but cannot catch host differences (R4).
- **M6-C5 (plan 3.5, D18).** Plan 3.5 hashes allowlisted out-of-tree files
  "once per host". D18 runs every build in one fixed image instead, so those
  files are the same on all hosts and a host package update no longer
  invalidates the store.
- Minor: plan 3.1 puts a "record list" blob in the AC result; S2 lists the
  record blobs directly as outputs instead, so the completeness check also
  covers them. Same idea.

## 3. What could make a replayed output differ from a clean build

| # | Risk | Guard |
|---|---|---|
| R1 | AC entry visible before all its blobs are in the CAS (crash mid-push), or a blob evicted later: B replays a half set of outputs. | Push order blobs, then AC (S5); bb-storage completeness check on every `GetActionResult` (S2); B fetches **all** blobs of the record into its local CAS before writing any output; a fetch failure = run the action. Y2 kills the daemon mid-push. |
| R2 | Corrupt or truncated transfer. | Every fetched blob is BLAKE3-checked before it enters the local CAS (S4). |
| R3 | Poisoning: a host writes a wrong AC entry for a `key0`. B would replay it if the reads verify. | Client-side origin check only (S7, M6-C2). Single-user LAN today; signing or auth before anyone else can reach the cache. |
| R4 | **Host facts A read but did not verify** (`policy.rs` drop lists: `/proc/cpuinfo`, `/proc/meminfo`, `osrelease`, cgroup limits, `/proc/mounts`) and facts read without a file (`uname()`, `sysinfo()`, `sched_getaffinity` = `nproc`). An output that depends on them replays A's version on B. Never exercised before M6, because A and B were the same machine. | Y6: a plain build on B diffed against B's replay. Any difference outside the known non-reproducible images is a bug in the drop lists. |
| R5 | B's tree differs (other revision, local edits). | Every read verified on B against B's tree, Git OIDs as today. A miss, not a wrong hit. |
| R6 | B mounts the checkout or `out/` at another path. | Paths are in `key0` and reads (C6, D6): misses only. B uses the same fixed path. |
| R7 | Remote record from an older schema. | `SCHEMA_VERSION` is in `key0`; the AC namespace has its own version. |
| R8 | A record pushed while its key0 is merged concurrently by another writer. | Lost record = miss (S2). One writer today. |

Speed risk, not correctness: a fresh host fetches every replayed output over
the LAN. If the link is 1 GbE (not measured yet), ~90 GB of outputs is about
15 min of transfer at best. S6 phase 2 removes it if it dominates.

## 4. Validation

- **X4 (VM, overnight, carried from M5, local store only):** records at
  revision A, `rfsd sync` to B, incremental `m droid` on FUSE with
  `RFS_LAZY=1`. Checks from m5-design.md (dirty set = real checkout at the
  same revision via `ninja -n -d explain`, 0 source writes by build
  processes, `git status` clean after), plus hit rate and wall time vs a plain
  build. Needs records made at an **older** revision than the build: if the
  V4 store was recorded at r4 (to check on the VM), first record at r3
  (~6 h), then sync to r4 and build. Does not need any M6 code, so it can run
  while S1-S8 are built.
- **Y0 (VM, minutes):** `rt` round trip from the build VM to `<cache-host>`
  with BLAKE3; measure LAN throughput (ByteStream 64 MiB and many small blobs).
- **Y1 (cloud + CI):** bb-storage (same image tag) as a CI service container.
  Push and pull of the M0 test project: second store empty, 100% hits,
  outputs bit-identical; evict a blob (delete from the remote by restarting
  with a tiny CAS) and check B runs the action; corrupt blob rejected;
  `origin=local` record ignored by a reader.
- **Y2 (VM, ~1 h):** libbase recorded with push, local store wiped, replayed
  from Buildbarn only: 100% hits, outputs = V2. `kill -9` of `rfs-remote`
  mid-push, restart, flush: no AC entry without its blobs (R1).
- **Y3 (VM):** `rfs-remote push --all` of the V4 store: time, bytes,
  throughput, AC entries written.
- **Y4 (machine B, full droid):** empty store, same fixed path, replay from
  Buildbarn: hit rate, wall time (cold and second run), bytes fetched,
  outputs = V4 except the known non-reproducible images. **Exit: machine B
  replays a build recorded on A.**
- **Y5 (provenance):** a reader ignores remote `origin=local` records; a
  non-writer host pushes nothing. **Exit: provenance enforced (client-side,
  M6-C2).**
- **Y6 (machine B, plain build, ~5 h):** clean `m droid` on B with replayfs
  off, diffed against B's Y4 replay (R4).
- **Benchmark (exit):** full replay (Y4) and realistic incremental (X4 on A,
  then the same revision on B from Buildbarn): hit rate and wall time each.

Proposed M6 exit = Y1 + Y2 + Y4 + Y5 + benchmark (X4 + Y4) pass; Y6 shows no
cross-host differences outside the known non-reproducible outputs.

## 5. Answers (martin, 2026-11-10, D17)

1. M6-C1: only writer hosts push (proposed reading).
2. M6-C4: B1 first (empty store on the build VM), then martin's laptop as the
   fresh host (B2). Y4 runs on both; Y6 only means something on the laptop.
3. M6-C3: r3 to r4 is the incremental step.
4. Y6 is in the exit (on the laptop).
