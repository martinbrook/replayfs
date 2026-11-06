# M3: FUSE virtual checkout, design and validation

Status (2026-11-06): V1 to V4 pass (V1 in the cloud, V2 to V4 on the build
VM, results in section 4); the checkout target is met by incremental import
(D9); C2 to C4 are decided (D10)
([design doc](https://claude.ai/artifact/PhLiPCjjLeTsetbS6WAPWy)). Milestone
tag: **M3**.

Exit criteria (plan section 4): `repo init` + checkout in < 2 min; a full
normal build on replayfs within 10% of native (native plain build 16,763 s, M2
V4, so <= 18,440 s); full-droid replay on the VM's disks no slower than run 6
(7,080 s), with input checks for unchanged sources answered from Git OIDs.

## 1. As built (`crates/rfsd`)

| Piece | File | What it does |
|---|---|---|
| Base index | `index.rs` | One mmap'd file per checkout: 64-byte nodes in breadth-first order (children contiguous, sorted, so lookup is a binary search), a project table, a string table. Inode = node + 1. |
| Import | `import.rs` | `rfsd import --top <client> --manifest <resolved.xml> --index <f> --store <s>`: `git ls-tree -r -l -z` per project in parallel, symlink targets via `cat-file`, checkout conversions from `.gitattributes` (below), `copyfile` (read-only, as repo makes it)/`linkfile` as repo applies them, `<project>/.git` -> its git dir, `.repo` -> the client's, empty `out/` as mount point. Honours `.repo/project.list`. |
| Fetch + bridge | `blobs.rs` | Long-lived `git cat-file --batch` per project; blobs stream into the existing CAS (`<store>/cas`). `<store>/gitbridge` (the M1+ shared hash table) maps Git OID -> BLAKE3. |
| Filesystem | `fs.rs` | `fuser` 0.18, multi-threaded with `clone_fd`. Base entries/attrs cached by the kernel for a day, negative entries too; upper attrs not cached. Passthrough on the CAS blob (base) or the upper file. Upper layer with copy-up (reflink from the CAS), whiteouts and opaque dirs (journal `<state>/whiteouts`), change log `<state>/changes.jsonl` (op, path, pid, comm), `--strict-ro` (EROFS). |
| Fixed path | `shell.rs` | `sudo rfsd shell --mnt M --out O -- cmd`: new mount namespace, checkout bind-mounted at `/rfs/src`, real `out/` at `/rfs/src/out` (C1), drops to `SUDO_UID`, execs. |
| OID checks | `rfs-store/src/hashcache.rs` | On a hash-cache miss on a FUSE file, `getxattr(user.rfs.blake3)`; rfsd answers from the bridge (hashing the blob from Git once if needed, without storing it). Counted as `oid` in the `prof` hash-cache counters. |

```sh
rfsd import --top ~/aosp --manifest m.xml --index /srv/rfs2/m3/index
sudo rfsd mount --index /srv/rfs2/m3/index --store /srv/rfs2/work/m3 \
     --upper /srv/rfs2/m3/upper --mnt /rfs/mnt/aosp &
sudo rfsd shell --mnt /rfs/mnt/aosp --out /srv/rfs2/m3/out -- bash
```

Listing cache: `<store>/importcache/<key>` keeps each project's listing,
keyed by BLAKE3 of the git version, commit, project path, `core.autocrlf`,
`core.eol`, `filter.*` config and `info/attributes`, so a re-import after
`repo sync` lists only projects that moved (`--no-cache` turns it off). A
cold first import of AOSP 16 is disk-bound: ~310 s at `-j 8` after
`drop_caches`, half tree objects and half blob headers (`ls-tree -l`) read
at random from the HDD pool; frameworks/base lists in 21 s alone but 147 s
among 8 jobs. With the cache (D9): a re-import of all 1,011 unchanged projects
takes 6.2 s (6.8 s with cache files and refs evicted), byte-identical to an
uncached index; 181 MB of cache.

Found while building (kernel 6.18, git 2.43):

- `git cat-file --batch --filters` prints the blob's size in the header but
  the converted bytes after it, so conversions run one `cat-file --filters`
  per file (617 in AOSP 16).

- `FOPEN_KEEP_CACHE` together with `FOPEN_PASSTHROUGH` fails the open with EIO.
- The kernel allows one passthrough backing file per inode at a time; a second
  open with a different backing fails with EIO. rfsd shares one backing per
  inode (upper files are backed read-write; the kernel applies each caller's
  mode). Consequence: opening a source file for write while another process
  has it open for read fails with EIO (copy-up switches the backing). Builds
  don't do this to sources (0 of 223,507 run-5 actions write to the tree).

Changes from the design doc: `rfsd shell` is a sudo command, not a request
to the daemon over a socket; upper files have no `user.rfs.blake3` yet (their
content is read and hashed, as on a real FS).

## 2. Contradictions with the plan

- **C1 (decided, D8, 2026-11-03).** Plan 3.2 puts `out/` in the upper layer.
  M3 bind-mounts a real XFS directory at `/rfs/src/out`; `out/` moves into
  rfsd with M4's lazy outputs.
- **C2-C4 (decided, D10, 2026-11-06).**
- **C2.** Plan 3.2 suggests rkyv or LMDB for the index; it is a flat mmap
  format of our own (write-once data, no dependency).
- **C3.** Plan 3.2 fetches from a blobless promisor clone. M3 fetches from the
  VM's repo client, which has every HEAD blob. `ls-tree -l` needs blob sizes,
  which a blobless clone only gets by fetching each blob: open for M5.
- **C4.** Plan 3.3 bind-presents a partial clone at `.git`. M3 uses a symlink
  to the existing git dir, no index or fsmonitor (M5).

Records made before M3 hold `/home/vgrade/aosp` paths and don't replay at
`/rfs/src`: V4 records afresh.

## 3. What could make a replayed output differ

| # | Risk | Guard |
|---|---|---|
| E1 | Wrong OID -> BLAKE3 bridge entry: stale hit on changed source | Written only by rfsd, from the bytes Git returns for that OID; full 20-byte OID in the key; xattr trusted only on FUSE (`statfs` magic). V1 step 2: the xattr names the blob rfsd later serves. |
| E2 | Stale hash for an edited source | Edited (upper) files return no xattr and are hashed from content; V1 step 3. |
| E3 | Kernel caches hide an upper-layer change | All changes go through the mount (the kernel invalidates its own dentries, readdir cache and a changed directory's attrs); upper file attrs TTL 0, upper directory attrs cached like the base (a TTL of 0 on the checkout's top made every path walk a GETATTR: 60 us vs 3 us per stat, ~1 ms per check in V2's first libbase replay); passthrough writes invalidate size/mtime. Changing the upper dir behind rfsd's back is not supported. |
| E4 | Synthetic base mtimes (import time) | The base never changes while mounted. M5's base swap must give changed files a new mtime above all prior outputs. |
| E5 | Soong's finder misses a new file (directory mtime) | Any change in a directory moves its mtime; V1 step 3. |
| E6 | Paths inside the namespace differ (eBPF path walk, mountinfo) | V1 step 5 with `RFS_TRACER=dual`: 16/16 actions agree. `/proc/self/mountinfo` and `/etc/mtab` show two extra mounts; actions reading them record it. |
| E7 | `st_dev`/`st_ino` differ from a real FS | Stable per index; V2/V3 compare outputs with a native build. |
| E8 | Imported tree differs from `repo sync` | V2 found it: 617 AOSP 16 files with `eol=crlf` (angle, python, cronet, zstd, mesa3d...) were served as LF blobs, and the one copyfile destination was writable. Import now finds files whose checkout differs (`git check-attr` with `--attr-source=<commit>`: `eol=crlf`, `filter`, `ident`, `working-tree-encoding`, or `core.autocrlf`/`core.eol=crlf`), takes their bytes from `git cat-file --filters` (git's own checkout conversion), stores them in the CAS and records their size and BLAKE3 in the index; copyfile destinations are read-only. V1 step 1 compares against `git clone` checkouts (content too); V2 diffs the AOSP tree against the real checkout. Not covered: a smudge filter that is configured but behaves differently in `git checkout` than in `cat-file --filters` (git-lfs: AOSP uses none). |
| E9 | Directory `nlink` | Reported as 1 so `find` doesn't use the leaf optimisation. |

## 4. Validation

- **V1 (cloud, done):** `sudo tests/m3/v1-test.sh` (also with
  `RFS_TRACER=dual` and `RFSD_ARGS=--no-passthrough`). Tree identical to `git
  archive`; xattr hash without storing the blob; upper-layer operations and
  remount; `--strict-ro`; the M0 exit test at `/rfs/src` (9 actions, all
  steps pass, outputs bit-identical); a clean rebuild with an empty hash cache
  replays 9/9 with 10 source checks answered from OIDs and none read.
- **V2 (VM, done 2026-11-04 except cold import time):** import 1,011
  projects, 1,848,969 entries (277 s first, page cache cold; 18 s warm);
  tree, sizes and modes identical to the real checkout (modes up to umask),
  617 CRLF files + 3,000 random files byte-identical. libbase closure
  (`tests/m1/coverage.sh`, ptrace): 5,523/5,523 cacheable and replayed, 5,593
  outputs bit-identical to record and plain, 0 source writes. Times (run 2,
  warm): record 310 s, plain 270 s, replay 80 s vs 70 s native (72 s of it
  Ninja startup). Run 1 replay was 261 s before 9d5ff4c (upper dir attr TTL).
- **V3 (VM, passed 2026-11-05):** full-droid plain build on FUSE, `-j32`
  from an empty `out/`: 18,084 s vs 16,774 s native (+7.8%, target <= 18,440
  s), Soong 345 s on top; 223,514 edges, rc 0. `changes.jsonl` empty: Soong,
  Kati, nsjail and all actions wrote nothing to the source tree. The CAS grew
  by 5.8 GB of the tree's 89 GiB.
- **V4 (VM, passed 2026-11-06):** full-droid eBPF record on FUSE from an
  empty `out/`: 21,053 s (+16.4% vs V3 plain), 223,503/223,514 cacheable (11
  known uncacheable classes). Replay after `drop_caches` 1,923 s (target
  7,080 s; run D 3,175 s), warm 671 s (run K 1,432 s). Cold 222,349 hits / 860
  misses (737 NDK stub compiles whose recorded listing of
  `out/soong/ndk/sysroot/usr/lib` differs: a safe miss, re-recorded), warm
  223,147 / 62 (rustc/clippy cascade). 0 outputs of hit actions differ from
  the record; 7 differ, all from missed openwrt/userdata image actions. No
  source-tree writes. Against run B 46,706 outputs differ, mostly the build
  date in aapt2's version string (`.flat`, APK `resources.pb`); not a replay
  difference. All 73.3M source checks hit the hash cache filled by record, so
  `oid` answered 0. A warm replay with the hash cache moved aside (v4-oid):
  751 s (+80 s, mostly re-hashing 3.45 GiB of outputs), 223,142 hits / 67
  misses, same 7 image diffs; all 278,525 first checks of source files
  answered from Git OIDs with 0 bytes read.
