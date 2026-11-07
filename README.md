# replayfs

A SourceFS-style virtual filesystem with build-step record/replay for AOSP (Soong → Ninja), in Rust. See [docs/plan.md](docs/plan.md) for the architecture and milestones M0–M7.

**Current milestone: M0**, memoizing Ninja on a real filesystem (no FUSE yet).

| crate | what it does |
|---|---|
| `rfs-store` | BLAKE3 CAS, stat-keyed hash cache, `ActionRecord` store keyed on `key0` |
| `rfs-trace` | ptrace + seccomp tracer: reads (incl. ENOENT lookups and readdir), writes |
| `rfs-exec` | Ninja action wrapper: lookup → replay, or run under the tracer and record |
| `rfsd` | M3 FUSE daemon: virtual checkout from a repo client's Git trees (`import`, `mount`, `shell`) |

Plus a small Ninja patch (`third_party/ninja/`) adding `NINJA_ACTION_WRAPPER`.

## Quick start

Requires Linux x86_64, Rust ≥ 1.80, CMake, a C++ compiler.

```sh
cargo build --release
scripts/build-ninja.sh                     # -> third_party/ninja/out/ninja
tests/m0/exit-test.sh                      # M0 exit test on a small CMake project
TOP=~/aosp tests/m0/aosp-exit-test.sh      # same, on an AOSP module (docs/m0-aosp.md)

# Use it on any Ninja build:
export RFS_ROOT=/path/to/src:/path/to/out  # in-tree roots
NINJA_ACTION_WRAPPER=$PWD/target/release/rfs-exec third_party/ninja/out/ninja -C out
tail $HOME/.cache/replayfs/log/exec.jsonl  # hit / miss / uncacheable, with reasons
```

`RFS_DISABLE=1` runs every action directly. `rfs-trace -- cmd...` prints the raw trace of any command as JSON.

## Docs

- [docs/plan.md](docs/plan.md): implementation plan (source of truth)
- [docs/decisions.md](docs/decisions.md): decisions taken, and where M0 deviates from the plan
- [docs/m0-design.md](docs/m0-design.md): how recording and lookup work, replay-divergence risks, exit-test results
- [docs/m2-design.md](docs/m2-design.md): M2 eBPF tracer (eBPF reads + seccomp-notify writes, rfs-traced daemon, dual mode), replay risks, validation
- [docs/m3-design.md](docs/m3-design.md): M3 virtual checkout (`rfsd`: base index from Git trees, lazy fetch, passthrough, upper layer, `/rfs/src` namespace, OID input checks), replay risks, validation
- [docs/buildbarn.md](docs/buildbarn.md): M6 shared cache, the bb-storage (CAS + AC) deployment in `deploy/buildbarn/`, sizing, operations, round-trip check
- [docs/m0-aosp.md](docs/m0-aosp.md): running the exit test on an AOSP module, and where that deviates from the plan
