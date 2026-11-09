# M4: lazy outputs, design and validation

**M4 DONE 2026-11-09 (D13).** Status (2026-11-06): design approved (D11, W4 included); L1-L6 built, W1 passes in the cloud
(`sudo tests/m4/w1-test.sh`, also with `RFSD_ARGS=--no-passthrough`). W2 libbase:
outputs = V2, replay 90 s vs 80 s, the gap is Ninja's per-edge FUSE requests;
Ninja patch 0002 (D12): W1 passes; W2 rerun all 5,593 outputs = V2, 4,925
depfiles handed over, action window 26 s -> 13 s (V2 8 s), rfsd requests
299k -> 156k; wall 90.2 s unchanged because Ninja's graph load on the mount
varied (64 s vs 78 s). W3a (full droid, V4 store, upper on HDD): cold
2,453 s (V4 1,923), warm 821 s (V4 671); 223,305 hits; every lazily replayed
output = V4 (the 93 diffs are all outputs of the 209 re-run actions:
images, vbmeta, openwrt); upper 16-25 GB real vs 127 GB apparent. Lazy
links cost ~2 ms of rfsd time per output (mknod, setxattr, setattr, rename)
vs V4's reflinks. W3b r2 (upper in a 40 GB tmpfs, 8 Nov; the first W3b
attempt was cut short by coverage.sh's 25 GB free-disk guard): **cold 1,904 s,
warm 822 s, exit criterion met** (< 900 s; 223,164 hits, 45 misses = Rust
cascades as in M3, 99.97%); 0 lazily replayed outputs differ from V4; upper
17 GB real / 128 GB apparent. tmpfs helps cold only. rfsd profile (wchan
samples, no perf on the VM): 85% of worker samples idle, ~2% futex, no disk
wait; the ~600 us per mknod/rename looks like CPU time or run-queue wait with
32 actions on 32 cores (guess). P4 (libbase, 8 Nov): record killed with
-9 at 1,680 and 3,901 of 5,523 actions and restarted, then a lazy replay
killed at 50% and restarted; all checks pass: 0 completed actions
re-recorded, 0 missing blobs, 0 `.tmp` files in the CAS, 0 half-linked
names in out/ (also after remount, `.rfs-work` empty), outputs = V2 for both
record and replay. Finding: 3 strip actions re-run right after kill 1
recorded the killed run's leftover `stripped/libc++.so.tmp` as an observed
input, so the clean replay missed them (2,797 hits, 3 misses before its own
kill). A miss, not a wrong output: a leftover can only change what an action
observes, and a different observation is a miss. Native Ninja resumes see
the same leftovers. Left for M7 (resume hardening): treat paths an action
deletes before reading as non-inputs. W4 (8 Nov, full-droid plain build,
out/ in rfsd's upper on the HDD XFS): Ninja 19,005 s vs V3 18,084 s (+5.1%)
and native 16,774 s (+13.3%; the M3 bar for plain builds was +10%, so this
is over it); Soong 470 s vs 345 s. 0 failed edges, 0 source writes, no FUSE
errors; out/ 120 GB. Cost: 260M FUSE requests in the Ninja phase, 79M
open + 81M release (78% of rfsd time), mean open 236 us, some ops stalled
up to ~7 s on the HDD. martin chose to fix this before closing M4
(8 Nov). Found in rfsd: every open created a passthrough backing (a second
open of the file + register ioctl) under one global mutex, and release
unregistered it; fsync, daemon reads and truncates held the global `files`
lock during the I/O (fsync on the HDD: 140 ms mean). Fix: backings stay
registered for the last 4,096 inodes (`--backing-cache`), keyed by what they
read (risk F11); the daemon reuses the backing's fd instead of opening a
second one; backing creation is serialized per inode, not globally; I/O runs
outside the `files` lock. Cloud open bench (tests/m4/open-bench.py, 32
processes): rfsd open 128 -> 8 us, 113k -> 177k opens/s; with a concurrent
fsync loop 203 -> 12 us, 88k -> 156k opens/s. VM open bench: 9,907 ->
73,095 opens/s (rfsd open 2,923 -> 75 us); W2 libbase outputs = V2. W4 r2
(9 Nov, same setup, 7325fab): Ninja **18,456 s**: old W4 -2.9%, V3 +2.1%,
native +10.0% (bar 18,452 s; one run each, so at the bar within noise);
Soong 479 s. 0 failed edges, 0 source writes, no FUSE errors. rfsd time in
the Ninja phase 32,541 -> 19,131 s (open + release 25,200 -> 8,400 s);
getattr, fsync, lookup and dir ops got slower on average and a few ops
stalled ~46 s (HDD at 96% full during the run; cause not found). Milestone tag:
**M4**. The P4 resume test (SourceFS comparison) is folded in.

Exit criteria (plan section 4): a full-replay AOSP build materializes only the
files that are touched, so disk use is tens of GB rather than hundreds; with
the working set in tmpfs, full-droid replay (100% hits, Soong analysis
excluded) in under 15 min.

Where we start (M3 V4, outputs reflinked into a real XFS `out/`): cold replay
1,923 s, warm 671 s; RAM-disk run R2 722 s. V4's `out/` is 119 GB apparent
(~25 GB unique blocks), 358,982 outputs. Remaining replay costs from the M1+
profile: per-output XFS metadata work for reflink + rename (`xfs_buf_lock` /
`ilock` ~33% of rfs-exec samples in run K), hash-cache seeding of every output
(`wait_past`), input checks (52% of R's time), 175 s Ninja startup.

## 1. Proposal

`out/` moves into rfsd's upper layer (ends D8). A replayed output becomes a
**lazy file**: a real entry in the upper directory that holds no data and
points at its CAS blob. Reads are passthrough to the blob, so nothing is
copied unless something writes to the file.

| # | Proposal | Detail |
|---|---|---|
| L1 | `out/` in the upper layer (plan 3.2; ends D8) | `rfsd shell` without `--out` leaves `out/` to rfsd. rfsd gains what a build needs there and the source tree never did: `mknod` (FIFOs: Soong's `out/.ninja_fifo`), `link` (hard links), `fsync`. `--out` stays for comparison runs. |
| L2 | Lazy file = sparse placeholder + xattr | In the upper dir: a regular file, `ftruncate`d to the blob size (no blocks), real mode and mtime, xattr `trusted.rfs.blob` = BLAKE3. Survives an rfsd restart and keeps `stat` right with no extra state; `du` of the upper dir is the real disk use. |
| L3 | Link protocol through the mount | rfs-exec: `open(tmp, O_CREAT\|O_EXCL)`, `fsetxattr(fd, "user.rfs.link", digest)`, `fchmod`, `rename(tmp, dest)`. rfsd accepts the link only on an empty file whose blob is in the CAS. Every step goes through FUSE, so the kernel's caches stay coherent by construction (no out-of-band notify). About 5 requests per output; a batched socket request is the fallback if the profile says so. Without rfsd (real `out/`), rfs-exec materializes as today. |
| L4 | Input checks of lazy files from the xattr | `user.rfs.blake3` on a lazy file returns its digest, like a source file's OID answer. No hashing and no hash-cache seeding for lazy outputs (D7 seeding stays for real files). |
| L5 | Any write makes it real | `open` with write access or `O_TRUNC`, `truncate`, and `fallocate` convert the file before rfsd replies: `O_TRUNC` -> empty real file, otherwise copy-up (reflink from the CAS when on the same XFS, else copy), then the xattr is dropped. `chmod`, `utimens`, `rename`, `link`, `unlink` keep it lazy. `touch(1)` opens for write first, so it realizes the file (one copy, correct). |
| L6 | Depfiles stay byte-copied | Ninja reads each depfile serially, then deletes it; the PR #9 fix (copy it so it is in page cache) stays. With Ninja patch 0002 (D12, `NINJA_DEPFILE_DIR`) a replayed depfile is handed to Ninja in a real directory and never written to `out/`; `NINJA_LOCK_FILE` moves Ninja's per-edge `.ninja_lock` rewrite off `out/` too. |

What the M4 run measures (exit criterion): the upper layer (the `out/` working
set: placeholders, Soong's outputs, missed actions' outputs) in **tmpfs**, the
store on the HDD XFS, full-droid replay of the V4 store. Also with the upper on
HDD, cold and warm. Guess, not measured: tmpfs warm around 8-10 min, because
per-output XFS metadata work, seeding and most output reads go away; Ninja
startup (175 s) and input checks stay.

## 2. Contradictions with the plan

- **M4-C1.** The plan puts the whole working set in tmpfs. M4 puts only the
  upper layer there and leaves the store (93 GB) on the HDD, since a full
  replay reads almost no blobs. This is a harder test; if it misses 15 min,
  the fallback is the R2 setup (store in a RAM-disk too).
- **M4-C2.** Plan 3.4 says a replayed output that is identical can keep its
  old mtime (`restat`). Not done in M0-M3 and not proposed here: outputs get
  the link time as mtime, as today.
- D8 (`out/` real until M4) ends, as it said it would.

## 3. What could make a replayed output differ

| # | Risk | Guard |
|---|---|---|
| F1 | A lazy file reads a different blob than its xattr says | One xattr is both what reads are served from and what checks answer. Set only through L3, which checks the blob exists in the CAS (write-once, named by its BLAKE3). |
| F2 | A write bypasses rfsd (passthrough) and leaves a stale digest: a later check matches old content | Conversion (L5) happens in `open`/`setattr`/`fallocate` before the reply, so no writable fd ever points at the blob, and the blob fd is read-only. Test: every write path (`O_WRONLY`, `O_RDWR`, `O_APPEND`, `O_TRUNC`, `truncate`, `fallocate`, `copy_file_range` into it, `mmap` write) then a check. |
| F3 | Stale cached attrs (size/mtime/ctime) feed the hash-cache key of a real file in `out/` | W2 showed the cost of TTL 0 (Ninja's single thread stat'ing outputs through FUSE), so upper file attrs are now cached like the base, except while the inode has a writable handle open and when it has hard links (each name has its own rfsd inode number); rfsd invalidates the kernel's copy when the last writer releases (a shared mmap can change mtime unseen), after a lazy link and after `link`. W1 checks size after a lazy link, write, mmap write (also with the mapping kept after close), and hard links; with the guards removed W1 fails. `--no-file-attr-cache` restores TTL 0. A blanket 1 s TTL (measurement only) showed a stale nlink after `ln`. |
| F4 | `st_blocks` = 0 on a non-empty file: tools that treat that as sparse (tar, cp) | rfsd reports `st_blocks` from the size for lazy files; `SEEK_DATA/HOLE` go to the blob through passthrough. |
| F5 | Blob deleted from the store while a lazy file points at it | Read fails with EIO (loud, not wrong). No store GC exists yet; M7's GC must treat lazy files as roots. Rule until then: don't delete store blobs while an `out/` uses them. |
| F6 | rfsd killed or restarted | Placeholders are the state; a half-done link is an empty file under a temporary name (rename comes last). Tested by remount in W1, crash in P4. |
| F7 | Kernel allows one passthrough backing per inode | Opening a lazy file for write while another process reads it fails with EIO (loud). Same as M3 for sources; more likely in `out/`. Counted in the logs. |
| F8 | Moving `out/` under FUSE changes what actions observe (`st_dev`, `st_ino`, listing order, `/proc/self/mountinfo`) | Observations don't include `dev`/`ino`; listings are hashed sorted. mountinfo: one mount fewer than M3 (no `out/` bind); actions that read it are already uncacheable or recorded. W2 compares outputs with V2 and plain. |
| F9 | Upper in tmpfs is lost on reboot | Same as `rm -rf out/`: Ninja's log is in `out/` too, so the next build rebuilds or replays everything. |
| F11 | A cached passthrough backing reads an old file after the name got new content | Each backing records what it reads: a CAS blob path (immutable) or the upper file's (dev, ino), which the cached fd keeps from being reused. An open reuses a backing only if that matches the file the lookup just found; rename over, unlink + create, lazy link, realize (both ways) all change it. W1 checks each, with a reader open across a rewrite; with the match removed W1 fails. `--backing-cache 0` drops backings at last close. |
| F10 | Ninja patch 0002 (D12): deps from the handoff copy; edge start time from the lock file's clock | Same blob as the `out/` depfile; W1 2b checks `ninja -t deps` unchanged and a no-op rebuild. A coarser `out/` clock could only cause a rebuild, not a wrong output. |

## 4. P4: resume after a killed build

Plan 5.9 / M7: a record run killed mid-build must replay every completed
action, with outputs bit-identical to a clean build. M4 runs it early, at
libbase scale (full droid would need a fresh 6 h record and stays in M7).

- Fresh store, libbase closure (`tests/m1/coverage.sh`) on rfsd with lazy
  `out/`. Record, `kill -9` the whole build process group at ~30% of actions,
  restart `m`; again at ~70%. Pass: every action completed before the kill
  replays (hits = actions recorded before the kill), the rest record, all
  outputs bit-identical to an uninterrupted run, no record whose blobs are
  missing (`put_record` is written after the blobs).
- Same kill during a lazy replay: the restart replays the rest, no half-linked
  outputs remain (F6).
- Process kill only: no power-loss test (store writes are not fsynced; that is
  M7).

## 5. Validation

- **W1 (cloud):** `tests/m4/w1-test.sh` on the M0 exit test project with
  `out/` in rfsd: lazy replay is bit-identical when read through the mount;
  the upper dir uses ~0 blocks; checks answered from the xattr (0 bytes read);
  every write path of F2 makes the file real and the next check sees the new
  content; `chmod`/`touch`/rename/hard link keep it lazy; FIFO and hard links
  work; lazy files survive a remount.
  As built: rfsd `--out-store <store>` names the action store whose CAS
  holds the blobs; rfs-exec links lazily only with `RFS_LAZY=1` and when the
  output's directory is on FUSE, and checks the size after the rename. A
  file is realized in `<upper>/.rfs-work` (hidden) and renamed over the
  placeholder, or filled in place when it has hard links. First W1 numbers
  (M0 project): 9/13 outputs of a clean rebuild lazy (the other 4 are
  depfiles), 18 `out/` checks answered by rfsd, 0 bytes hashed.
- **W2 (VM):** libbase closure, plain + record + lazy replay on rfsd with
  `out/` in rfsd; outputs bit-identical to V2; times vs V2 (replay 80 s, plain
  270 s); P4 here.
- **W3 (VM):** full-droid replay of the V4 store (no new record): upper on
  HDD cold + warm, then upper in tmpfs cold + warm (exit criterion). Every
  output read through the mount and compared with V4's record hashes; disk
  use of the upper dir and the store growth.
- **W4 (VM, overnight, optional):** full-droid plain build with `out/` in
  rfsd, against V3 (18,084 s with `out/` real) and native (16,774 s). Tells
  us what L1 costs a normal (non-replay) build.
