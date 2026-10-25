# M0 exit test on an AOSP module

Milestone **M0**, last exit criterion of [plan.md section 4](plan.md#4-milestones): the replay test from `tests/m0/exit-test.sh`, on one real AOSP 16 module. Default module: `libbase`.

## Where to run it

Not in a cloud container: an AOSP 16 checkout is ~150 GB before `out/`, and Soong analysis wants ~32 GB+ RAM. Plan section 6 names the AI Workstation 300 (128 GiB) for M0–M4. Reusing the AOSP-on-BuildStream tree (plan section 0) is preferred, so its reproducibility baselines apply.

## Run

```sh
# Tree (skip if the BuildStream-work tree is an AOSP 16 tree). Branch name is a guess.
mkdir -p ~/aosp && cd ~/aosp
repo init --partial-clone -b android-16.0.0_r1 -u https://android.googlesource.com/platform/manifest
repo sync -c -j"$(nproc)" --no-tags

# Test
cd ~/replayfs
cargo build --release && scripts/build-ninja.sh
TOP=~/aosp LUNCH=aosp_cf_x86_64_phone-trunk_staging-userdebug tests/m0/aosp-exit-test.sh
```

`SELFTEST=1 tests/m0/aosp-exit-test.sh` runs the same script on `tests/m0/proj` to check the script itself (passes in a 4-core cloud container). Variables are documented at the top of the script. It runs every step even after a failure and writes `$WORK/results.json` plus per-step logs (`steps/*.jsonl`, `uncacheable-reasons.tsv`, `nondeterministic.list`).

## Steps

| step | what | pass condition |
|---|---|---|
| 0 | `m --skip-ninja $MODULE` | `out/combined-<product>.ninja` exists, patched Ninja loads it |
| 1 | clean (`ninja -t clean $MODULE`), build with `rfs-exec` | no uncacheable or failed actions |
| 2 | two plain clean builds | recorded outputs equal the plain build, except outputs that differ between the two plain builds |
| 3 | clean, build with `rfs-exec` | 100% hits, every output bit-identical to step 1 |
| 4 | `touch` the header | Ninja runs exactly the `ninja -n` count, all hits |
| 5 | add a used static string to the header | every action whose depfile lists the header misses; ran ≤ `ninja -n`; result equals a plain clean build of the edited tree |

## How this differs from the plan (flagged)

- **A1. Ninja is run directly, not through `soong_ui`.** soong_ui runs Ninja with a prebuilt AOSP Ninja fork and no wrapper hook. The test runs our patched Ninja on `out/combined-<product>.ninja` after soong_ui has generated it. `soong_build` and Kati are not wrapped (plan risk 3); M0 only covers Ninja actions. Replay risk: none from this, but actions that rely on env or PATH set up by soong_ui behave differently (A3).
- **A2. Upstream Ninja vs. the AOSP fork.** Our patch is against upstream v1.13.2 (`real_command_runner.cc` exists only since 1.12). AOSP builds use the fork in `external/ninja`. The preflight step checks that upstream Ninja can load the AOSP graph. *Guess:* it may reject fork-only rule bindings such as `phony_output`; if so the patch has to be ported to `external/ninja` (it's 4 hunks in the subprocess code plus the runner).
- **A3. Action environment and PATH.** Plain and wrapped builds both get only the rfs-exec allowlist (decisions C1), with `PATH` set to `prebuilts/build-tools/path/linux-x86`, `prebuilts/build-tools/linux-x86/bin`, `/usr/bin`, `/bin` instead of soong_ui's `out/.path` interposer (which connects to soong_ui over a socket and would make every action uncacheable). *Guess* at what soong_ui exposes; compare with `build/soong/ui/build/paths/config.go`. Replay risk: none (same env for both), but the plain build is not byte-for-byte the build `m` would do.
- **A4. Determinism baseline.** If two plain clean builds already disagree on an output, it is excluded from plain-vs-recorded comparisons and listed in `nondeterministic.list`. It is *not* excluded from replay-vs-record (step 3): a replay must reproduce what was recorded exactly. Those outputs are R4/R5 in [m0-design.md](m0-design.md) and belong to the M7 determinism audit.
- **A5. Step 5 asserts "ran ≤ predicted", not equality.** Soong uses `restat` (e.g. the shared-library `.toc` rule writes only when the exported symbols change), so Ninja prunes part of what `ninja -n` predicts. Equality would be wrong for any restat graph. The stronger checks are that every direct dependent (from `ninja -t deps`) reruns, and that the result equals a plain clean build. Step 4 does keep equality, because a replay always rewrites outputs (decisions C4).
- **A7. No-input outputs survive cleans.** `ninja -t clean` also deletes files soong_ui writes itself behind a no-op Ninja rule (`out/soong/build_number.txt`), and nothing recreates them, so every build after a clean failed. The script backs up the cleaned outputs whose edge has no inputs (besides order-only) and restores them after each clean. Replay risk: none, a normal build doesn't rebuild them either.
- **A6. restat rules are uncacheable on incremental builds.** An action that exits 0 without writing a declared output is uncacheable (decisions C4). Step 5 allows that reason and no other. This costs cache coverage in M1, not correctness; flagging it now because AOSP has many such rules.

## AOSP-specific replay-divergence risks

On top of R1–R12 in [m0-design.md](m0-design.md):

| # | Risk | Status |
|---|---|---|
| A-R1 | sbox genrules copy inputs into `out/soong/.temp/sbox/<hash>` and back; nsjail (if enabled) puts the action in new namespaces | sbox paths are in-tree and traced. nsjail under ptrace is untested; expect failures, not wrong replays |
| A-R2 | Tools reading `out/soong/*.ninja` or soong-generated files that Ninja doesn't list as inputs | Traced as in-tree content reads, so a changed file causes a miss |
| A-R3 | `ninja -t clean $MODULE` leaves stale non-declared files behind (e.g. sbox temp dirs) that a later action reads | Reads are recorded by content, so a stale file only replays a record made against the same stale file (R8). The plain-vs-replay comparison would catch an output difference |
| A-R4 | Prebuilt clang reads host files outside `/usr`, `/lib`, `/etc` (e.g. `$HOME/.config`) | Uncacheable with the reason in `uncacheable-reasons.tsv` |
| A-R5 | Records hold absolute paths (decisions C6), so they replay only in the same checkout | Fine for this test; open decision for M1+ |

## First run: AOSP 15, `sdk_car_x86_64`, 2026-10-25

martin's tree is AOSP 15 (`android-15.0.0_r1`), not 16 as the plan targets. `libbase` expands to 5355 actions, including host Java tools (javac, turbine, d8, kotlinc, metalava).

- Every build failed on one aapt2 `symbol_inject` action until A7 was fixed.
- Two plain builds were bit-identical; recorded outputs matched plain.
- 5026/5355 actions were uncacheable. Fixed in `policy.rs`: `/sys/kernel/mm/transparent_hugepage/hpage_pmd_size` (glibc malloc, almost every process) is now a verified host read, and lookups under `/dev/null/` (rustc) are dropped. Not fixed, all from the JVM: `/sys/fs/cgroup`, `/sys/devices`, `/proc/cgroups`, `/tmp/hsperfdata_<user>`, and `socket(AF_INET/AF_INET6)`. Whether Java is in scope is plan section 7's open "ART/Java in M1" decision.

## Native run: `libbase.so`, 2026-10-25

martin chose native libbase only for M0 (Java to M1). Target: `out/soong/.intermediates/system/libbase/libbase/android_x86_64_shared/<hash>/libbase.so`, 578 actions after a clean, header `android-base/strings.h`.

| step | result |
|---|---|
| 1 record | 578 recorded, 0 uncacheable or failed, 197.2 s |
| 2 plain ×2 | bit-identical, 172.4 s / 175.6 s; recorded = plain |
| 3 replay | 578/578 hits, all 584 outputs bit-identical, 28.8 s |
| 4 touch | 6 predicted, 6 ran, all hits |
| 5 edit | 6 of 6 predicted ran, all 4 in-module direct dependents reran, result = plain clean build, 30.3 s |

Step 5 first reported a failure from the script itself: `ninja -t deps` lists stale dependents from the earlier, wider build (art, host objects). The script now limits them to MODULE's outputs.

Confirmation rerun with the fixed script: **PASS**, 0 failures. 578/578 replayed in 30.8 s, 584 outputs bit-identical, all 4 direct dependents reran (plain 186.1 s, record 199.1 s, edit 32.4 s).

### Timing

Wall-clock seconds for the whole Ninja invocation on martin's PC (Dell XPS 13 9370: 4 cores / 8 threads, 15 GB RAM), one run each, warm page cache.

| | first native run | confirmation run |
|---|---|---|
| plain A / plain B | 172.4 / 175.6 | 186.1 / 195.7 |
| record (`rfs-exec`, miss) | 197.2 | 199.1 |
| replay (all hits) | 28.8 | 30.8 |
| incremental after the edit (6 actions) | 30.3 | 32.4 |

- **Recording overhead is 2–14%, depending on which plain build it's compared with.** The two plain builds in one run differ by up to 5%, and the two runs differ by about 10%, so these numbers can't resolve anything finer. Cost is low because seccomp only stops the tracee on file syscalls, and compiles spend most of their time computing. It is well below the M2 target (< 10% for eBPF), but that target is for a full AOSP build, where many more actions are small and syscall-heavy.
- **Ninja graph load dominates the fast paths.** `ninja -n` alone, which runs nothing, takes about 33 s and 8.5 GB RSS to load `out/combined-sdk_car_x86_64.ninja`, the graph for the whole product. The replay and the 6-action edit are therefore almost all Ninja start-up. Plain Ninja pays the same cost. The 578 replayed actions add up to 23.6 s of action time (median 44 ms), which is a few seconds of wall time on 8 threads. Net of graph load, a clean replay takes a few seconds against ~155 s of building.
- **The header edit** reran 6 actions (4 compiles, link, strip) in 14.2 s of action time.
- Record build: 1416 s of summed action time (median 2.7 s, max 38 s).
- Not measured: tracer overhead split by syscall, and store size for this target.
- These are single runs on a thermally limited laptop, not benchmarks. They're M0 sanity numbers. M2 has to produce the real overhead figure.
