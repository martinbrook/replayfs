# Implementation plan: a SourceFS-style virtual FS with build-step replay

Working name: **replayfs**. This plan reproduces the *behaviour* inferred in `sourcefs-sandbox.md`. Source.dev's actual internals are unknown, and where this plan picks a different mechanism, that's called out.

---

## 0. Scope and assumptions

- **Target build:** AOSP 16 (Soong → Ninja). Use the same tree as the AOSP-on-BuildStream work, so the existing reproducibility baselines (diffoscope, build-id canaries) can serve as the correctness oracle.
- **Platform:** Linux ≥ 6.9 (needed for FUSE passthrough), cgroup v2, unprivileged user namespaces. A root-run daemon is acceptable to start with.
- **Language:** Rust for the daemon and tracer. Small C patch to Ninja.
- **Cache scope:** start single-machine. Add a shared cache later via REAPI v2 CAS/AC (Buildbarn), so no bespoke backend is needed.
- **Non-goals for v1:** Yocto/Kati-only flows, Windows/macOS, multi-tenant security hardening.

---

## 1. Architecture

```
            ┌─────────────── developer / CI ───────────────┐
            │  repo / git      m (Soong)      patched ninja │
            └──────┬──────────────┬─────────────┬───────────┘
                   │              │             │ per action
                   ▼              ▼             ▼
            ┌──────────────────────────┐   ┌──────────────┐
            │  replayfs FUSE daemon     │◄──│  rfs-exec     │  lookup/replay
            │  - virtual base tree      │   │  (action      │  or run+record
            │  - writable upper layer   │   │   runner)     │
            │  - lazy materialization   │   └──────┬───────┘
            └──────────┬───────────────┘          │ cgroup per action
                       │                          ▼
                       │                   ┌──────────────┐
                       │                   │ tracer (eBPF │
                       │                   │  or ptrace)  │
                       ▼                   └──────┬───────┘
            ┌──────────────────────────────────────────────┐
            │ store: local CAS + action records (→ REAPI)   │
            └──────────────────────────────────────────────┘
```

There are five components:

1. **Content store**: blobs plus action records.
2. **Virtual tree + FUSE daemon**: lazy checkout and lazy outputs.
3. **Action hook**: patched Ninja → `rfs-exec`.
4. **Tracer**: records what each action read and wrote.
5. **Replay engine**: matches records and materializes outputs.

---

## 2. Key design decision: where access tracking happens

The obvious approach is to let the FUSE daemon record accesses. On its own, that **isn't sound**:

- The kernel caches dentries, attributes and *negative* lookups. A second action that `stat()`s the same header, or probes a missing include path, never reaches the daemon.
- With FUSE passthrough, reads bypass the daemon entirely. That's fine for content, but stat-only dependencies stay invisible.
- Disabling caching (zero TTLs) would make every lookup a round trip and wipe out the speed-up.

**Plan:** split the two jobs.

- **FUSE** handles *materialization*: what exists and fetching content lazily.
- A **separate tracer** handles *attribution*: which action touched what.
  - **Reference tracer (M0):** `ptrace`/seccomp-based, like `strace -f -e trace=%file`. It's slow but simple, and it's the correctness oracle.
  - **Production tracer (M2):** eBPF on syscall tracepoints or LSM hooks (`file_open`, `inode_getattr`, path lookups, `readdir`, `rename`, `unlink`). Events are filtered by **cgroup id**, with one cgroup per action. Overhead is in the single-digit-percent range.

> SourceFS may well do all of this inside FUSE with a custom cache policy. Treat it as an open question and revisit it once M2 numbers exist.

---

## 3. Components in detail

### 3.1 Content store (`rfs-store`)

- **Blob CAS:** BLAKE3-keyed, sharded directory on local NVMe. Write-once, with an LRU GC.
- **Git bridge:** a mapping from Git blob SHA-1 → BLAKE3. Source blobs then need no hashing until they're fetched; the Git object ID is enough as the identity for input checks.
- **Action records:** stored under `key0 = H(argv, cwd, filtered env, tool-identity)`. Each record is:

  ```
  ActionRecord {
    reads:   [(path, Observation)]   // Observation = FileHash | DirListingHash | Absent | StatMeta
    writes:  [(path, blob, mode, kind)]  // kind = file | symlink | dir | deleted
    exit_code, stdout_blob, stderr_blob
    host_fingerprint                 // hash of the allowlisted out-of-tree files that were read
    provenance                       // ci | local, timestamp, runner id
  }
  ```

- **Multiple records per `key0`:** the same command can have different input sets. Keep the N most recent.
- **Later (M5):** map onto REAPI. Blobs go in CAS. `key0` becomes an ActionCache entry whose result is a small "record list" blob. Buildbarn then provides the shared cache.

### 3.2 Virtual tree and FUSE daemon (`rfsd`)

- **Base layer:** immutable, built from the repo manifest. A tree of Git trees for each project, holding per inode the path, mode, size and Git OID. The metadata of the whole AOSP tree, sized for at least 1.7M entries (the file count SourceFS quotes for current AOSP), sits in an mmap'd index (e.g. `rkyv` or an LMDB file), so creating a checkout means writing this index, not files. Reference point: SourceFS reports 2.1 GB for a virtual AOSP 16 checkout, metadata plus `.git` (their figure, not measured here).
- **Upper layer:** a real directory on local disk or tmpfs that holds edits and `out/`. Copy-up on write, plus whiteouts for deletes, as in overlayfs.
- **Replayed-output layer:** virtual inodes in `out/` that point at CAS blobs and are materialized only on open.
- **FUSE:** use the `fuser` crate if its passthrough support is mature by then; otherwise, raw `/dev/fuse`.
  - Long entry/attr TTLs on the base layer, which is immutable.
  - `FOPEN_PASSTHROUGH` with a backing fd once a file is materialized.
  - `readdirplus` everywhere.
  - Note that registering a passthrough backing file currently needs `CAP_SYS_ADMIN`.
- **Fetch path:** open → is the blob in the local CAS? → otherwise fetch from the Git server (a blobless partial clone acting as promisor) or the remote CAS. Parallel prefetch for whole directories when a burst of opens hits them.
- **Write path:** hash upper-layer files on `release()` and cache `(inode, mtime, size) → hash`, so input checks don't rehash.
- **Fixed mount path:** every checkout is mounted at the same path (e.g. `/rfs/src`) inside its own mount namespace, so several checkouts can share one store and records replay across checkouts and machines without rewriting paths (decision D6).

### 3.3 Git integration

- Each project's `.git` is a real **blobless partial clone** (`--filter=blob:none --no-checkout`) stored outside the virtual tree and bind-presented at `<project>/.git`.
- The worktree is the virtual tree. The index is created with stat data matching the virtual inodes, so `git status` doesn't read file content.
- Implement a **`core.fsmonitor` hook** (fsmonitor v2 protocol) that reports exactly the dirty paths from the upper layer. This keeps `git status` and `repo status` fast.
- `repo sync` / checkout: swap the base-layer index to the new commit and keep the upper layer. Upper-layer files the new base has also changed are conflicts, which is the same rule Git uses for an unclean worktree.

### 3.4 Action hook

- **Patched Ninja:** if `NINJA_ACTION_WRAPPER` is set, it runs `wrapper -- /bin/sh -c '<cmd>'` and passes along output paths, depfile path and rule name. That's a small, contained patch. Because `prebuilts/build-tools/.../ninja` lives on replayfs, the patched binary can be swapped in transparently.
- **`rfs-exec`** sequence:
  1. Compute `key0` from argv, cwd, an env allowlist and the hashes of the tool binaries in argv[0].
  2. **Lookup:** for each candidate record, verify every `read` against the current view. This is cheap: the base layer has OIDs, the upper layer has cached hashes, and absent/listing checks are index lookups.
  3. **Hit:** ask `rfsd` to link the outputs as virtual inodes, set their mtimes to now, replay stdout/stderr and return the exit code.
  4. **Miss:** create a cgroup, run the command inside it (optionally in a mount namespace with a private `/tmp`), let the tracer collect events, then build and store a record.
- **Ninja compatibility:** depfiles (`deps = gcc`) are just outputs, so Ninja reads them as usual. `restat` rules work as normal because a replay that produces identical content can keep the old mtime.

### 3.5 Tracer

- Events are normalized to tree-relative paths. Anything under `/tmp` (private), `/proc/self` and `/dev/null` is dropped.
- **Out-of-tree reads** (`/usr/lib`, `/etc/…`):
  - If the path is on the allowlist, it's hashed once per host and folded into `host_fingerprint`.
  - If it isn't, the action is marked **uncacheable** and logged. This list of uncacheable actions is the to-do list for reaching high coverage.
- **Uncacheable triggers:** network sockets, reads of files the same action wrote earlier that aren't declared outputs, reading `$(date)`-style environment variables outside the allowlist, `/dev/urandom`. Some of these can be relaxed later with per-rule overrides.

### 3.6 Correctness safeguards

- **Shared-cache poisoning:** only CI-provenance records are written to the shared cache. Developer records stay local.
- **Determinism audits:** re-execute a configurable percentage of cache hits and compare outputs, alerting on mismatches. This feeds the existing diffoscope workflow.
- **Escape hatch:** `RFS_DISABLE=1` gives a plain build, and `rfs explain <output>` shows why a step replayed or reran.

---

## 4. Milestones

| # | Milestone | Deliverable | Exit criteria |
|---|---|---|---|
| **M0** | Memoizing Ninja on a real filesystem | patched ninja + `rfs-exec` + ptrace tracer + local store | Small CMake project, then one AOSP module: a clean rebuild replays 100% of actions with bit-identical outputs. Touching a header reruns exactly the actions `ninja -t query` predicts. |
| **M1** | Full AOSP on a real filesystem | coverage report of uncacheable actions | ≥ 95% of the ~200k actions cacheable. Replayed `out/` matches a clean build (diffoscope, using the AOSP-on-BuildStream baselines). |
| **M1+** | Replay speed | replay profile, hash-cache seeding, soong_ui analysis timing | Profile of a full-droid replay split into input hashing, `rfs-exec` spawn, output materialization and Ninja graph load. Outputs materialized from the store seed the hash cache. Time for soong_ui analysis of an unchanged tree measured. |
| **M2** | eBPF tracer | cgroup-scoped eBPF recorder | Event sets agree with the ptrace tracer on a full build. Tracing overhead < 10% on a miss-only build. |
| **M3** | Virtual checkout (FUSE, read-only base + upper) | `rfsd`, manifest import, lazy fetch, passthrough | `repo init`+checkout in < 2 min. A full normal build on replayfs within 10% of the native build time. Full-droid replay on the build VM's disks no slower than on a real FS (run 6: 7,080 s on HDD), with input checks for unchanged sources answered from Git OIDs, not by reading content. |
| **M4** | Lazy outputs | replayed-output layer | Full-replay AOSP build: only the touched files are materialized, disk use in the tens of GB rather than hundreds. With the working set in tmpfs (it fits in the VM's 128 GB once outputs are lazy), full-droid replay (100% hits, excluding Soong analysis) in under 15 min. SourceFS's 4m32s is also tmpfs (32 vCPU); HDD numbers are not comparable. |
| **M5** | Git integration | partial-clone `.git`, fsmonitor hook | `git status`/`commit`/`rebase` behave normally. `repo sync` swaps the base without a re-download. |
| **M6** | Shared cache | REAPI CAS/AC mapping on Buildbarn | Machine B replays a build recorded on machine A. Provenance rules enforced. Benchmark reports hit rate and wall time for both a full replay and a realistic incremental build (record at commit A, build after about a week of `repo sync`). |
| **M7** | Hardening | GC, `rfs explain`, audits, metrics | Determinism-audit dashboard. Crash/restart recovery of `rfsd` without corrupting the upper layer. A record run killed mid-build and restarted replays every completed action, with all outputs bit-identical to a clean build. |

**Why M0 comes first:** replay correctness is the hard, risky part, and it doesn't need the filesystem at all. If memoized Ninja on plain ext4 isn't correct and fast, the virtual FS won't fix that.

---

## 5. Risks and open questions

1. **Tracking completeness:** stats, negative lookups, `readdir` and `realpath` storms. Mitigation: two tracers that are cross-checked against each other (M2).
2. **Action identity:** argv often contains absolute paths, so different checkout roots produce different keys. Rewrite the tree root to a placeholder in `key0`, or mount every checkout at a fixed path inside a mount namespace.
3. **mtime semantics:** Ninja and Soong both rely on mtimes, and Soong's own bootstrap steps (`soong_build`, Kati) may not go through Ninja at all. They need separate handling, or accept running them. Measure soong_ui analysis on an unchanged tree first (M1+); replay `soong_build`/Kati only if it costs minutes, because a missed input there silently produces a wrong build graph.
4. **Large-output actions:** for example, `.img` packaging. Replaying those means fetching GB blobs, and lazy materialization doesn't help if the next step reads them.
5. **Soong genrules already in nsjail/sbox:** nested sandboxes have to work with the cgroup/eBPF scheme.
6. **FUSE daemon as single point of failure:** a crash kills every build. Keep the state in the index and upper layer so a restart is cheap.
7. **Privileges:** passthrough and eBPF both need root today. Fine for CI and a single workstation, but this needs a story for shared dev machines.
8. **Hash-cache seeding (M1+):** an entry that survives a content change with the same `(dev, ino, size, mtime_ns, ctime_ns)` gives a stale hit. Needs a forged ctime or a filesystem with coarse timestamps: check timestamp granularity at startup and disable the cache if it's coarse. Seed only after the output is renamed into its final place, keyed on its final stat.
9. **Interrupted record runs (M7):** a record committed before all its outputs are stored, or a half-written output, would replay wrong bytes. Records must be written atomically after their outputs are in the store; the resume test checks it.

---

## 6. Hardware notes for a home-lab build

- **AI Workstation 300 (128 GiB):** a full-replay build at roughly 16–20 GB fits in **tmpfs**, mirroring the AWS result. A good place to develop M0–M4.
- **Proxmox box (20 CPUs, spinning disks):** usable for a Buildbarn cache node in M6. Spinning disks are fine for large sequential CAS reads but poor for many small blobs. Consider adding a small SSD for the CAS index.
  - *Update 2026-11-07 (M6 prep):* the cache node went on a separate PC with the whole CAS on NVMe instead of the Proxmox HDDs. See [buildbarn.md](buildbarn.md).
- **Kernel:** confirm ≥ 6.9 with `CONFIG_FUSE_PASSTHROUGH=y` and BTF enabled (for eBPF CO-RE) on whichever host runs `rfsd`.

---

## 7. Decisions to make before starting

- [x] Ptrace-only for M0, or go straight to eBPF? **Ptrace + seccomp for M0** (see [decisions.md](decisions.md#d1)).
- [x] Ninja patch vs. a `/bin/sh` shim as the action hook. **Ninja patch** (see [decisions.md](decisions.md#d2)).
- [x] Use Buildbarn from day one, or keep a local store until M6. **Local store until M6, then local store as tier 1 with every record and blob also in Buildbarn** (see [decisions.md](decisions.md#d16)).
- [x] Fixed mount path vs. root-rewriting for action identity. **Fixed mount path per checkout** (see [decisions.md](decisions.md#d6)).
- [x] Whether ART/Java steps are in scope for M1 or frozen as in the BuildStream work. **In scope, on a scoped target on martin's PC** (see [decisions.md](decisions.md#d3)).
