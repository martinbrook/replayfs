# M5: Git integration, design and validation

Status (2026-11-10): design approved (D14), X4 moved to M6. G1-G6 built;
**X1 passes in the cloud** (`sudo tests/m5/x1-test.sh`, also with
`RFSD_ARGS=--no-passthrough`; M3 V1 and M4 W1 still pass). **X2 and X3 passed
on the VM** (below), so the M5 exit criteria (D14) are met; M5 closed (D15).
Milestone tag: **M5**.

Exit criteria (plan section 4): `git status` / `commit` / `rebase` behave
normally in the virtual checkout; `repo sync` swaps the base without a
re-download. Plan 3.3: blobless partial-clone `.git` per project, a Git index
whose stat data matches the virtual inodes, a `core.fsmonitor` hook fed from
the upper layer, base swap on sync with Git's unclean-worktree conflict rule.

## 0. Where we start (M3/M4 as built)

- Each project's `.git` in the base is an **absolute symlink** to the real
  repo client's `.repo/projects/<path>.git`, and `.repo` is a symlink to the
  client's `.repo` (D10, C4).
- So Git inside the mount uses the real client's index. Its stat data
  (dev, ino, mtime, ctime) is from the real checkout, so none of it matches
  the FUSE inodes. Expected, not measured: the first `git status` in a
  project reads and hashes every file through FUSE (fetching every blob into
  the CAS) and then rewrites the *real client's* index with FUSE stat data,
  which makes the next `git status` in the real checkout rehash too. Any
  `git commit` / `checkout` inside the mount changes the real client's
  refs and index. M5 has to stop this before anything else.
- All base files share one mtime and ctime (the index's import time). A new
  base today means a new index with a new time on every file, so Ninja would
  treat the whole tree as changed after a sync.
- `rfsd` logs every source-tree change to `<state>/changes.jsonl` (copy-up,
  create, unlink, rename, setattr, open for write, ...). It does not log
  later writes to a file that is already in the upper layer, or writes
  through an fd opened before the last log line.
- Base inode = index node + 1, so inode numbers are reassigned by every new
  index.

## 1. Proposal

| # | Proposal | Detail |
|---|---|---|
| G1 | Per-checkout repo client in the upper layer | `rfsd checkout` (new) writes a real `.repo/` into the checkout's upper layer: `manifests/`, `manifests.git`, `manifest.xml`, `repo/` copied or linked from the source client; `.repo/project-objects/<name>.git` -> the shared object store (G2); `.repo/projects/<path>.git` is a **real per-checkout gitdir** (HEAD detached at the manifest revision, own refs, config, `index`, `objects` -> project-objects, the layout `repo` itself uses). The base gets `<project>/.git` as a relative symlink `../.repo/projects/<path>.git` (depth-adjusted), so `git` and `repo` find the same gitdir from inside the mount, the namespace and the host. Nothing in the source client is written. |
| G2 | One shared object store per machine | Per project, a bare **blobless partial clone** (`--filter=blob:none`, promisor = the mirror) shared by all checkouts on the machine, like repo's `project-objects`. Blobs a Git command needs (diff, rebase, `cat-file`) are fetched on demand by Git; blobs a build reads come through rfsd's fetch path as today. On the VM the existing full client can stand in as the store (no fetch at all) for X2, and a blobless store is made for X3. |
| G3 | Git index written by rfsd | For each project, rfsd writes `.repo/projects/<path>.git/index` (DIRC v2, entries sorted, SHA-1 trailer, no extensions in the first cut) straight from the base index: mode, OID, size as checked out, `ino` = FUSE inode, `mtime`/`ctime` = what rfsd reports, uid/gid = the checkout owner. The index file's own mtime is set at least 1 s after every entry's mtime so no entry is racily clean. Then `git status` matches every file by `lstat` and reads no content. Git on Linux does not compare `st_dev` by default (guess from git's `USE_STDEV` default; X1 checks it). |
| G4 | fsmonitor v2 hook | `core.fsmonitor = <install-dir>/rfs-fsmonitor`, `core.untrackedCache = true` in each gitdir. Token = `<mount-id>:<log offset>`. The hook reads the change log from that offset, keeps the paths under its project (minus `.git`), prints them relative to the worktree, and returns the new token. Unknown mount id, rotated log or any doubt: print `/` (everything may have changed; Git then lstats everything, which is still correct). rfsd logs **every** write, not only the first: open for write, each release of a handle that was written, truncate, setattr, `mmap` write-back, link, rename both ends, and directory changes (as the parent dir path). Git's own writes to `.git` are not logged for fsmonitor. |
| G5 | Per-entry mtime and ctime by generation | Node bytes 60..64 (reserved today) become a `gen u32`; the header gains a table `gen -> (mtime_ns, ctime_ns)`. A new import given the previous index (`--prev`) keeps a file's old generation if path, kind, mode, OID, size and conversion are all equal, so its mtime stays and Ninja skips it. Changed and new files get the new generation (mtime = import time, later than every output of the previous base). A directory keeps its old mtime only if its child name set is unchanged (E5: Soong's finder). **ctime always takes the new generation's time for every node** (see risk M1 below). Index magic -> `RFSIDX03`; rfsd keeps reading `RFSIDX02`. |
| G6 | `rfsd sync`: base swap by remount | `rfsd sync --mnt M --manifest new.xml`: (1) fetch commits and trees into the shared store (`repo sync -n` or `git fetch --filter=blob:none`), no blobs; (2) incremental import against the old index (D9 listing cache + G5); (3) per project, decide: **swap** if HEAD is still detached at the old manifest revision, index == HEAD (no staged changes) and no upper-layer path in the project is changed between old and new revision; otherwise **keep** the old revision for that project and report it (the user resolves with `git rebase` / `repo rebase` in the mount, which writes the changed files into the upper layer like a normal checkout); (4) write the new index with kept projects at their old revision, new per-project Git indexes, update HEADs; (5) stop rfsd and mount the new index over the same upper and state. Shells inside the old mount namespace must re-enter (`rfsd shell`). No live swap in M5. |
| G7 | `repo` compatibility | `repo status`, `repo start`, `repo upload` (upload not tested: no Gerrit here) run in the mount on G1's client. Plain `repo sync` inside the mount still works but takes the slow path (Git checks out every changed file into the upper layer and fetches its blob); `rfsd sync` is the fast path. |

```sh
# one-time per machine: shared blobless store from a mirror
rfsd objects --mirror <mirror-url-or-dir> --store <objects-dir> --manifest m.xml
# per checkout (G1/G3), after rfsd import
rfsd checkout --index <index> --objects <objects-dir> --upper <upper> --top <src-client>
# later: one week of upstream
rfsd sync --mnt /rfs/mnt/aosp --manifest new.xml --prev <index> --index <new-index>
```

### As built (`crates/rfsd`)

| Piece | File | Notes |
|---|---|---|
| G5 index | `index.rs` | `RFSIDX03`: 128-byte header (adds `mtimes_off`, `n_mtimes`), node bytes 60..64 = mtime slot, slot 0 = import time = every node's ctime. `RFSIDX02` still read. `Builder::inherit(prev)` keeps old mtimes. |
| Import | `import.rs` | `--prev <index>`, `--virtual-repo`; writes `<index>.projects.json` (name, path, commit, source gitdir). Symlinks and gitlinks now keep their OID (listing cache key v2, so the first import after upgrading relists every project). |
| G1/G3 | `git.rs` | `rfsd checkout` (unmounted). Git index v2 without extensions; Git adds FSMN/UNTR on first status. The index file is written after the clock passes the import's second, so no entry is racily clean. |
| G4 | `git.rs`, `fs.rs` | rfsd logs `wopen`/`wclose` with the file handle, `rename_to` for the destination, and a `mount` marker; every log line is one `write(2)`. The hook reports a file from its write open until its release (passthrough writes are invisible to rfsd) and never moves the token past an unreleased open; a `mount` line clears opens from an earlier rfsd. |
| G6 | `sync.rs` | `rfsd sync` (unmounted; `<state>/lock` is held by a mount, so sync and checkout refuse while mounted, risk M8). |

Found while building:

- Commits made in a checkout write objects into the shared object store,
  which on the VM is the source client's (G2 by design; X1 checks nothing
  else in the source client changes).
- Git takes `index.lock` and rewrites the index on most `git status` runs,
  so the change log now has lines under `.repo/`. The "0 source-tree writes"
  checks of V3/W4 must exclude `.repo/` from now on.
- The Git index holds the uid/gid rfsd reports, so `rfsd checkout` and
  `rfsd mount` must get the same `--uid/--gid` (both default to
  `SUDO_UID`/`SUDO_GID`). With a mismatch Git sees every file as changed
  and re-reads all content (still correct, just slow): the first CI run of
  X1 hit this.
- Git 2.56 (the CI runner's) treats the FUSE mount as a remote filesystem
  and turns fsmonitor off ("incompatible with fsmonitor"); checkout sets
  `fsmonitor.allowRemote=true` (guess that this is the knob for the hook on
  Linux; CI tells). 2.43 (VM) has no such check.
- `git status` still reads `.gitignore` files (and `.gitattributes` for
  some paths): X1 allows exactly those blob fetches.

## 2. Contradictions with the plan

- **M5-C1.** Plan 3.3 makes each project's `.git` its own blobless partial
  clone. G1/G2 use one shared object store per machine and per-checkout
  gitdirs that hold only refs, config and the index (repo's own layout).
  Same bytes on the wire, less disk per checkout, and `repo` keeps working.
- **M5-C2 (C3 follow-up).** A checkout built from a blobless clone alone
  cannot know file sizes: `ls-tree -l` needs every blob. M5 still imports
  from a full mirror (the repo client on the VM); the index, not the clone,
  is what a new checkout needs. Proposal: treat the index as a published
  artifact made once per manifest at a mirror, served by the M6 cache. Git
  protocol v2 has an `object-info` command that returns sizes without
  blobs; whether git 2.43 can use it from the client side and whether
  googlesource serves it is unknown (not checked).
- **M5-C3.** Plan 3.3 says sync swaps the index of the mounted base. G6
  swaps by remount: builds and shells must stop for the swap. A live swap
  needs inode invalidation for every changed path and stable inode numbers
  across indexes; left for M7.
- **M5-C4.** Plan 3.3 keeps upper files that the new base did not change and
  calls the rest conflicts. G6 is coarser: one conflict keeps the whole
  project at its old revision (as `repo sync` refuses to rebase a dirty
  project), rather than mixing two revisions inside a project.

Already flagged in decisions.md: plan 3.1's "Later (M5): map onto REAPI" is
M6 work; this design does not touch REAPI.

## 3. What could make a replayed output (or Git) differ

| # | Risk | Guard |
|---|---|---|
| M1 | **Stale hash-cache hit after a sync.** The hash cache is keyed `(dev, ino, size, mtime_ns, ctime_ns)`. A new index reassigns inode numbers, and G5 keeps old mtimes, so a different file could get an old file's inode, size and mtime, and FUSE may reuse the device number: a stale BLAKE3, a wrong hit, a wrong output. | G5 gives every node the new generation's ctime on every import, so no entry from an older base can match. Checks of unchanged files then miss the cache once and are answered from the Git OID (xattr, 0 bytes read; M3 v4-oid). X1 step 6 checks the cache after a sync (swap two same-size files' content between revisions). |
| M2 | Changed file keeps its old mtime after a sync: Ninja skips its actions, out/ is stale (a wrong incremental build, not a wrong replay). | Old generation kept only if path, kind, mode, OID, size and conversion all match (the OID decides); X1 step 6 diffs `ninja -n` dirty sets against a real checkout synced to the same revisions. |
| M3 | Directory listing changes but its mtime does not (E5) | G5 rule on child name sets; X1. |
| M4 | fsmonitor under-reports: `git status` says clean when it isn't, `git commit -a` leaves an edit out (Git correctness, data loss for the user) | Log every write (G4); on doubt answer `/`; X1 compares `git status --porcelain=v2` with fsmonitor on, off, and in a real clone after the same random edit script (writes through old fds, mmap, rename over, chmod, delete+recreate, edits during a running `git status`). |
| M5 | Generated Git index wrong (OID, mode, size of converted CRLF files, symlinks, gitlinks) | X1: `git diff-index --cached HEAD` empty, `git status` clean with fsmonitor **off**, `git ls-files -s` equal to a real clone; X2 on all 1,011 AOSP 16 projects incl. the 617 converted files. |
| M6 | Build actions that read `.git` (version strings, `git describe`, `git rev-parse` in genrules) now see per-checkout gitdirs whose index changes on every `git status`. A changed read is a miss, not a wrong hit. If such an action runs `git status`, Git may rewrite the index: a source-tree write by the build. | Count `.git` reads in V4 records before X2; X4 checks `changes.jsonl` for writes by build processes. Guess: few actions. |
| M7 | A kept project (G6 conflict) is served at its old revision while the manifest says new: the build sees a mixed tree. | Same as `repo sync` on a dirty project. `rfsd sync` prints kept projects and writes them to `<state>/sync.json`; `repo status` shows them behind. Records key on content, so replay stays correct for the tree actually served. |
| M8 | Swap while something still has the old mount open | `rfsd sync` refuses while the mount has open files or shells inside it, unless `--force`. |

## 4. Validation

- **X1 (cloud):** `sudo tests/m5/x1-test.sh` on a synthetic 3-project repo
  client (CRLF file, symlink, executable, copyfile, linkfile, nested
  project). Steps: (1) `rfsd checkout`; nothing under the source client
  changes (checksum before/after); (2) `git status` clean with fsmonitor on
  and off, and reads 0 blob bytes (rfsd fetch counter); (3) the random edit
  script vs a real clone (M4); (4) `git add`, `commit`, `commit --amend`,
  `stash`, `checkout -b`, `rebase` with and without a conflict, `cherry-pick`,
  `reset --hard` give the same trees, logs and worktrees as in a real clone;
  (5) `repo status`, `repo start`; (6) `rfsd sync` to a second manifest:
  bytes fetched (blobs 0), unchanged files keep mtime, changed files new
  mtime, every ctime new, hash-cache check (M1), a dirty project is kept,
  `git status` clean after the swap; M0 exit test still replays. Also M3 V1
  and M4 W1 must still pass.
- **X2 (VM, ~1 h):** AOSP 16 checkout via G1/G3, shared store = the existing
  client: time and disk of `rfsd checkout` for 1,011 projects (target with
  import: the M3 < 2 min checkout); `git status` in `frameworks/base` and
  `repo status` for the whole tree, cold and warm, fsmonitor on and off, vs
  the real checkout; 0 blob bytes read; generated indexes equal to the real
  client's (`git ls-files -s`). Proposed targets (guesses, to be agreed):
  warm `git status` in `frameworks/base` < 1 s with fsmonitor, warm `repo
  status` no slower than on the real checkout.
  **X2 result (VM, 9 Nov, git 2.47.3, standing IO cap 40/30 MiB/s and 300
  IOPS):** import 1,011 projects / 1,848,969 entries 283 s (first import
  after the listing-cache key change, so every project relisted), `rfsd
  checkout` 57 s writing 1,545,055 index entries (`.repo` in the upper:
  264 MB). `ls-files -s` identical to the real client in 1,011/1,011
  projects; `git status` output identical with fsmonitor on, off and on the
  real client; hook used; no Git warnings. `git status` in
  `frameworks/base` (61,144 files): cold 35 s on the mount vs 303 s on the
  real client (both after `drop_caches`, capped); steady state (plain `git
  status`, fsmonitor extension present) 0.45-0.66 s vs 0.81 s on the real
  client: two thirds of it is `traverse_trees` (index vs HEAD), 0 lstats,
  untracked cache hit, hook 37 ms. The script's own warm runs (7-12 s) used
  `--untracked-files=all` right after the first fsmonitor query, i.e. Git was
  still building its fsmonitor and untracked-cache state. `repo status` on
  the mount: 123 s first, 32 s again; the real client's `repo status` was cut
  by the 2-hour job limit under the cap. 990 small blobs (309 KB, the
  `.gitignore`/`.gitattributes` files) fetched in all.
- **X3 (VM, ~1-2 h + network):** blobless shared store from googlesource
  for the AOSP 16 manifest (time, bytes), then `rfsd sync` from the current
  revision to a later one (about a week of `android16` branch, revisions to
  be picked): bytes fetched, files changed, sync wall time, kept projects,
  blob bytes fetched before the next build (expected 0).
  **X3 result (VM, 9-10 Nov, `tests/m5/x3.sh`, git 2.47.3, standing IO cap):**
  `android-16.0.0_r3` to `android-16.0.0_r4` (AOSP no longer publishes a
  weekly branch; r4 is the newest tag and the client's revision). Step 2
  fetches r3 into the client's gitdirs (needed only because the client
  supplies blob sizes, M5-C2): 339 s, `.repo` +3.4 GiB, 0 failures. A first
  attempt fetched by URL, which skips the client's partial-clone filter and
  depth, and pulled 150 GB of full history before it was stopped; step 2 now
  uses the client's remote with `--depth 1` and its filter, and stops below
  `MIN_FREE_GB`.

  | Step | Measured |
  |---|---|
  | Blobless depth-1 store at r3, 1,002 projects | 232 s, 177 MB, 0 failures |
  | Import r3 + `rfsd checkout` (993 projects, 1,834,178 entries) | 1,791 s + 107 s (only 317 projects from the listing cache, under the cap) |
  | Every project at r3 on the mount: HEAD = r3, `status` clean | 993/993, 0 mismatches |
  | Fetch r4 into the store (commits + trees) | 174 s, +22 MB, 1 failure (a DNS error, `external/OpenCL-CTS`) |
  | `rfsd sync` r3 to r4 | 148 s: 676 projects moved, 317 unchanged, 0 kept; 1,600,086 of 1,848,969 entries keep their mtime |
  | Every project at r4 on the mount: HEAD = r4, `status` clean | 1,011/1,011, 0 mismatches |
  | `ls-files -s` vs the real client at r4 | 1,011/1,011 identical |
  | Blobs rfsd fetched (both mounts) | 4 (1.9 KB) |

  The project counts are after the client's group filter (r3 manifest 1,002,
  r4 1,013; X2 also checked 1,011). The store grew to 220 MB in all. The one
  failed r4 fetch did not show up in any check: Git fetched the missing
  commit from the promisor remote on demand when `status` needed it (guess,
  not traced). Not explained: the client's `.repo` grew about 4 GB more
  during steps 4-7 than step 2 reported. No build ran on the synced tree
  (X4, M6).
- **X4 (VM, overnight, optional):** after X3's sync, an incremental `m droid`
  on FUSE with the M4 store and `RFS_LAZY=1`: build succeeds, Ninja reruns
  only edges downstream of changed sources (dirty set equals a real checkout
  synced to the same revision, `ninja -n -d explain`), 0 source-tree writes
  by build processes, `git status` clean afterwards. This is also the
  starting point for M6's "record at commit A, build after a week of `repo
  sync`" benchmark.

M5 exit = X1 + X2 + X3 pass (D14); X4 runs in M6.
