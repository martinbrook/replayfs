#!/bin/bash
# M1 (plan section 4): cache coverage of a real AOSP build on a real FS.
#
#  0. preflight: patched Ninja loads the graph; action count per target
#  1. clean TARGETS, build with rfs-exec (record)  -> coverage.md: cacheable %,
#                                                     uncacheable actions by
#                                                     rule and by reason
#  2. clean, build with rfs-exec again (REPLAY=1)  -> every recorded action
#                                                     hits; recorded outputs
#                                                     bit-identical
#  3. clean, plain build (PLAIN=1)                 -> recorded outputs equal
#                                                     a build without rfs-exec
#
# The exit criterion is >= 95% cacheable over the full product (~200k actions).
# On a small machine run it on a subset (TARGETS) and say so in the results.
#
#   TOP      AOSP checkout (required)
#   LUNCH    lunch target (default sdk_car_x86_64-trunk_staging-userdebug)
#   TARGETS  space-separated Ninja targets (default framework-minus-apex)
#   WORK     store, logs, results (default ~/.cache/replayfs-m1)
#   NINJA    ninja with the NINJA_ACTION_WRAPPER patch
#   REPLAY   1 (default) runs step 2
#   PLAIN    1 runs step 3 (default 0: one more full build)
#   RECORD   0 skips step 1 and keeps WORK's store (M1+ replay profile): a
#            replay-only run against a finished run's store and steps/. Its
#            files go to WORK/replay-RUN/ (RUN defaults to the date) so the
#            first run's are kept. Needs the first run's keep.tar.
#   NOOP=1   with RECORD=0: replay with rfs-noop instead of rfs-exec (M1+
#            dispatch profile: Ninja and process spawn only; outputs are
#            empty files, so no output check, and out/ is cleaned after)
#   DRY=1    with RECORD=0: also time `ninja -n` (graph load + scheduling)
#   RFS_SEED_HASHCACHE=0  rfs-exec doesn't seed the hash cache with
#            replayed outputs (on by default, decisions D7)
#   SKIP_SOONG=1  reuse the Ninja files from a previous run
#   OUT_DIR  build output dir, relative to TOP (default out); another name
#            keeps an existing out/ untouched
#   NINJA_LOCK_FILE, NINJA_DEPFILE_DIR  passed to Ninja (patch 0002, M4):
#            move .ninja_lock and replayed depfiles off out/, e.g. /dev/shm
#   MIN_PCT  pass threshold (default 95)
#   JOBS     ninja -j (default 4: JVM actions plus the ~8 GB Ninja graph
#            overrun 15 GB of RAM at -j8)
#   MIN_FREE_GB  stop a build when free disk drops below this (default 3)
#   RFS_TRACER   ptrace (default), ebpf or dual (M2, docs/m2-design.md);
#                RFS_TRACED names the rfs-traced socket if not the default
set -uo pipefail
OUT_DIR=${OUT_DIR:-out}
case $OUT_DIR in /*|*..*) echo "OUT_DIR must be a name relative to TOP" >&2; exit 2 ;; esac
export OUT_DIR
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
NINJA=${NINJA:-$ROOT/third_party/ninja/out/ninja}
RFS_EXEC=$ROOT/target/release/rfs-exec
PYLOG="python3 -I $ROOT/tests/m0/rfslog.py"
WORK=${WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/replayfs-m1}
read -ra TGT <<< "${TARGETS:-framework-minus-apex}"
MIN_PCT=${MIN_PCT:-95}
JOBS=${JOBS:-4}
MIN_FREE_GB=${MIN_FREE_GB:-3}

FAILS=()
fail() { echo "FAIL: $*" >&2; FAILS+=("$*"); }
pass() { echo "ok:   $*"; }
die() { echo "FATAL: $*" >&2; exit 2; }
now() { date +%s.%N; }
secs() { python3 -c "print(round($2 - $1, 1))"; }
disk() { echo "   disk: $(df -h --output=avail "$1" | tail -1 | tr -d ' ') free, store $(du -sh "$RFS_STORE" 2>/dev/null | cut -f1)"; }

: "${TOP:?set TOP to the AOSP checkout}"
TOP=$(cd "$TOP" && pwd)
LUNCH=${LUNCH:-sdk_car_x86_64-trunk_staging-userdebug}
[ -f "$TOP/build/envsetup.sh" ] || die "$TOP is not an AOSP checkout"
[ -x "$NINJA" ] || "$ROOT/scripts/build-ninja.sh" >/dev/null || die "building patched ninja"
(cd "$ROOT" && cargo build --release -q -p rfs-exec) || die "building rfs-exec"
WRAPPER=$RFS_EXEC
if [ "${NOOP:-0}" = 1 ]; then
  [ "${RECORD:-1}" = 0 ] || die "NOOP=1 needs RECORD=0"
  WRAPPER=$ROOT/target/release/rfs-noop
fi

# `ninja -t clean T` removes T's closure by walking inputs, so it removes
# each edge's outputs only when they are inputs of something: implicit
# outputs (javac's anno.srcjar, write-if-changed .textproto) and validation
# timestamps survive, and a "clean" build then skips writing them. Every
# declared output rfs-exec has seen is kept in all-outs.list and removed too.
# The list lives in OUT_DIR, not WORK: the outputs left behind belong to the
# out dir, whichever run (or store) built them. It takes the whole exec log
# too, so a run killed before its record step was cut still contributes.
ALL_OUTS=$TOP/$OUT_DIR/.rfs-all-outs.list
mkdir -p "$TOP/$OUT_DIR"
merge_outs() { [ -f "$1" ] && python3 -I -c '
import json, sys
for l in open(sys.argv[1]):
    try: outs = json.loads(l).get("outs")
    except ValueError: continue  # a line cut short by a kill
    for o in outs or []: print(o)' "$1" >> "$ALL_OUTS"; true; }
[ -f "$WORK/all-outs.list" ] && cat "$WORK/all-outs.list" >> "$ALL_OUTS"
merge_outs "$WORK/steps/record.jsonl"
merge_outs "$WORK/store/log/exec.jsonl"
[ -f "$ALL_OUTS" ] && sort -u -o "$ALL_OUTS" "$ALL_OUTS"
RECORD=${RECORD:-1}
S=$WORK/steps
if [ "$RECORD" = 1 ]; then
  rm -rf "$WORK/store" "$WORK/steps"
  mkdir -p "$WORK/steps"
  R=$S
else
  for f in record.jsonl outputs.list record.sha closure.count; do
    [ -s "$S/$f" ] || die "RECORD=0 needs $S/$f from a finished run"
  done
  [ -d "$WORK/store/ac" ] || die "RECORD=0 needs the store $WORK/store"
  R=$WORK/replay-${RUN:-$(date +%m%d-%H%M)}
  mkdir -p "$R"
fi
export RFS_STORE=$WORK/store RFS_ROOT=$TOP
LOG=$RFS_STORE/log/exec.jsonl
# RFS_LOG_DIR=/dev/shm/x: rfs-exec logs there during this run (dispatch
# profile: is the append to the big shared log slow?); appended to the
# store's log at the end, which the next run's clean list reads.
if [ -n "${RFS_LOG_DIR:-}" ]; then
  mkdir -p "$RFS_LOG_DIR"; LOG=$RFS_LOG_DIR/exec.jsonl
  trap 'for f in "$RFS_LOG_DIR"/*.jsonl; do [ -s "$f" ] && cat "$f" >> "$RFS_STORE/log/${f##*/}" && rm -f "$f"; done' EXIT
fi

echo "== 0. soong_ui: generate Ninja files ($LUNCH)"
if [ "${SKIP_SOONG:-0}" != 1 ]; then
  (cd "$TOP" && bash -c "source build/envsetup.sh >/dev/null && lunch $LUNCH >/dev/null && m --skip-ninja ${TGT[*]}") \
    || die "soong_ui failed"
fi
PRODUCT=${LUNCH%%-*}
NINJA_FILE=$OUT_DIR/combined-$PRODUCT.ninja
[ -f "$TOP/$NINJA_FILE" ] || die "no $NINJA_FILE"
# Same environment as tests/m0/aosp-exit-test.sh (docs/m0-aosp.md A3), plus
# OUT_DIR, which soong_ui exports and commands use (header-abi-dumper
# --root-dir $OUT_DIR:out fails without it).
# soong_ui also puts `java` on PATH (out/.path/java) and exports JAVA_HOME;
# genrule scripts (metalava-antlr4-tool) `exec java`.
JDK=$(ls -d "$TOP"/prebuilts/jdk/jdk21/linux-x86 "$TOP"/prebuilts/jdk/jdk*/linux-x86 2>/dev/null | head -1)
ACTION_PATH=$TOP/prebuilts/build-tools/path/linux-x86:$TOP/prebuilts/build-tools/linux-x86/bin${JDK:+:$JDK/bin}:/usr/bin:/bin
# Rust code reads TARGET_BUILD_VARIANT at compile time (authfs_service's
# env!()); soong_ui exports it and TARGET_PRODUCT from lunch.
ENVV=(PATH="$ACTION_PATH" LANG=C.UTF-8 TZ=UTC OUT_DIR="$OUT_DIR" ${JDK:+JAVA_HOME="$JDK"}
      TARGET_PRODUCT="$PRODUCT" TARGET_BUILD_VARIANT="${LUNCH##*-}" PYTHONDONTWRITEBYTECODE=1 RFS_STORE="$RFS_STORE" RFS_ROOT="$RFS_ROOT"
      ${RFS_ENV_ALLOW:+RFS_ENV_ALLOW="$RFS_ENV_ALLOW"}
      ${RFS_HOST_PREFIXES:+RFS_HOST_PREFIXES="$RFS_HOST_PREFIXES"}
      ${RFS_TRACER:+RFS_TRACER="$RFS_TRACER"} ${RFS_TRACED:+RFS_TRACED="$RFS_TRACED"}
      ${RFS_SEED_HASHCACHE:+RFS_SEED_HASHCACHE="$RFS_SEED_HASHCACHE"} \
      ${RFS_LOG_DIR:+RFS_LOG_DIR="$RFS_LOG_DIR"} \
      ${RFS_COPY_BELOW:+RFS_COPY_BELOW="$RFS_COPY_BELOW"} \
      ${RFS_LAZY:+RFS_LAZY="$RFS_LAZY"} \
      ${RFS_REMOTE:+RFS_REMOTE="$RFS_REMOTE"} ${RFS_REMOTE_PUSH:+RFS_REMOTE_PUSH="$RFS_REMOTE_PUSH"} \
      ${NINJA_LOCK_FILE:+NINJA_LOCK_FILE="$NINJA_LOCK_FILE"} \
      ${NINJA_DEPFILE_DIR:+NINJA_DEPFILE_DIR="$NINJA_DEPFILE_DIR"})
[ -z "${NINJA_DEPFILE_DIR:-}" ] || mkdir -p "$NINJA_DEPFILE_DIR"
nj() { (cd "$TOP" && env -i "${ENVV[@]}" "$NINJA" -f "$NINJA_FILE" "$@"); }
# See aosp-exit-test.sh: outputs of no-input edges survive cleans (A7).
# keep.tar lives outside steps/ and is restored at start, so a run killed
# between a clean and its restore doesn't leave the tree broken.
K=$WORK/keep
restore_keep() { if [ -s "$K.list" ] && [ -f "$K.tar" ]; then tar -C "$TOP" -xf "$K.tar"; fi; }
keep_noinput() {
  restore_keep
  nj -n -t clean "${TGT[@]}" | sed -n 's/^Remove //p' | sort -u > "$S/clean.list"
  # One graph load per batch (~60 s on full droid): use the largest batches the kernel allows.
  (cd "$TOP" && xargs -r -s $(($(getconf ARG_MAX) - 65536)) -a "$S/clean.list" env -i "${ENVV[@]}" "$NINJA" -f "$NINJA_FILE" -t query) \
    | $PYLOG noinput | sort -u > "$S/keep.list"
  # A file a killed run deleted is still in the old tar: keep using it.
  if [ -s "$S/keep.list" ] && (cd "$TOP" && xargs -a "$S/keep.list" ls -d >/dev/null 2>&1); then
    cp "$S/keep.list" "$K.list" && tar -C "$TOP" -cf "$K.tar" -T "$K.list"
  fi
  echo "   kept $(wc -l < "$S/keep.list") no-input outputs across cleans"
  missing=$(cd "$TOP" && xargs -r -a "$S/keep.list" ls -d 2>&1 >/dev/null | wc -l)
  [ "$missing" = 0 ] || die "$missing no-input outputs are missing and not in $K.tar (rerun without SKIP_SOONG)"
}
clean() {
  trap 'restore_keep; exit 130' INT TERM
  nj -t clean "${TGT[@]}" >/dev/null
  if [ -s "$ALL_OUTS" ]; then
    sort -u -o "$ALL_OUTS" "$ALL_OUTS"
    # Also <out>.tmp: write-if-changed rules (javac's `cmp -s x.tmp x || mv`)
    # leave it behind when the output was unchanged. A fresh tree has none,
    # and an existing one makes the action miss (decisions C8).
    (cd "$TOP" && sed 's/$/.tmp/' "$ALL_OUTS" | cat "$ALL_OUTS" - | xargs -r -d '\n' rm -f)
  fi
  restore_keep
  trap - INT TERM
}
# Run a build, stopping it if free disk on the filesystem of TOP, OUT_DIR or
# the store falls below MIN_FREE_GB (the store grows by about the size of the
# outputs; OUT_DIR and WORK may be on another disk than TOP).
min_free_gb() { df -BG --output=avail "$TOP" "$TOP/$OUT_DIR" "$WORK" | tail -n +2 | tr -dc '0-9\n' | sort -n | head -1; }
guarded() {
  local out=$1; shift
  "$@" > "$out" 2>&1 & local pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    if [ "$(min_free_gb)" -lt "$MIN_FREE_GB" ]; then
      echo "disk below ${MIN_FREE_GB}G free: stopping build" | tee -a "$out" >&2
      pkill -TERM -P "$pid"; kill -TERM "$pid"; wait "$pid"; return 3
    fi
    sleep 10
  done
  wait "$pid"
}
wrapped() { guarded "$S/$1.ninja.out" bash -c 'cd "$0" && exec env -i "${@}"' "$TOP" "${ENVV[@]}" NINJA_ACTION_WRAPPER="$WRAPPER" "$NINJA" -j"$JOBS" -f "$NINJA_FILE" "${TGT[@]}"; }
plain() { guarded "$S/$1.ninja.out" bash -c 'cd "$0" && exec env -i "${@}"' "$TOP" "${ENVV[@]}" "$NINJA" -j"$JOBS" -f "$NINJA_FILE" "${TGT[@]}"; }
mark() { [ -f "$LOG" ] && wc -l < "$LOG" || echo 0; }
cut_log() { $PYLOG slice "$LOG" "$2" "$(mark)" > "${3:-$S}/$1.jsonl"; }
# Disk and pressure every 10 s for the replay profile: ts, reads,
# sectors read, writes, sectors written (all vd*/sd*/nvme disks),
# io some/full avg10, page cache KB.
sample_io() {
  echo "# ts reads rsect writes wsect io_some io_full cached_kb ninja_ticks" > "$1"
  while :; do
    # utime+stime of the running ninja (0 if none): is its one thread saturated?
    np=$(pgrep -n -x ninja); nt=0
    [ -n "$np" ] && nt=$(awk '{print $14 + $15}' "/proc/$np/stat" 2>/dev/null || echo 0)
    awk -v ts="$(date +%s)" -v nt="${nt:-0}" '
      FILENAME == "/proc/diskstats" && $3 ~ /^(vd[a-z]+|sd[a-z]+|nvme[0-9]+n[0-9]+)$/ { r += $4; rs += $6; w += $8; ws += $10 }
      FILENAME == "/proc/pressure/io" { split($2, a, "="); if ($1 == "some") s = a[2]; else f = a[2] }
      FILENAME == "/proc/meminfo" && $1 == "Cached:" { c = $2 }
      END { printf "%s\t%d\t%d\t%d\t%d\t%s\t%s\t%d\t%d\n", ts, r, rs, w, ws, s, f, c, nt }' \
      /proc/diskstats /proc/pressure/io /proc/meminfo >> "$1"
    sleep 10
  done
}
# Every second: what the running rfs-exec processes wait on (state and
# kernel wchan), e.g. "D balance_dirty_pages" (dirty throttling),
# "D rwsem_down_write_slowpath" (inode lock), "Z -" (exited, not yet reaped
# by Ninja). Lines: ts, count, state, wchan.
sample_procs() {
  while :; do
    ts=$(date +%s)
    for p in $(pgrep -x rfs-exec); do
      st=$(awk '{print $3}' "/proc/$p/stat" 2>/dev/null) || continue
      wc=$(cat "/proc/$p/wchan" 2>/dev/null); echo "$st ${wc:--}"
    done | sort | uniq -c | awk -v ts="$ts" '{print ts "\t" $1 "\t" $2 "\t" $3}' >> "$1"
    sleep 1
  done
}
declare -A TIME

if [ "$RECORD" = 1 ]; then
echo "== preflight"
nj -t commands "${TGT[@]}" | wc -l > "$S/closure.count"
pass "$(cat "$S/closure.count") actions in the closure of ${TGT[*]}"
keep_noinput
disk "$WORK"

echo "== 1. clean build with rfs-exec (record)"
clean; m=$(mark); t0=$(now)
wrapped record || fail "record build failed (see $S/record.ninja.out)"
TIME[record]=$(secs "$t0" "$(now)"); cut_log record "$m"
merge_outs "$S/record.jsonl"
$PYLOG coverage "$S/record.jsonl" "$TOP" > "$WORK/coverage.md"
$PYLOG reasons "$S/record.jsonl" > "$S/uncacheable-reasons.tsv"
head -1 "$WORK/coverage.md"
PCT=$(head -1 "$WORK/coverage.md" | sed -E 's/^# Coverage: ([0-9.]+)%.*/\1/')
python3 -c "import sys; sys.exit(0 if $PCT >= $MIN_PCT else 1)" \
  && pass "$PCT% cacheable >= $MIN_PCT% (${TIME[record]}s)" \
  || fail "$PCT% cacheable < $MIN_PCT% (see $WORK/coverage.md)"
$PYLOG outs "$S/record.jsonl" miss > "$S/outputs.list"
$PYLOG hash "$TOP" "$S/outputs.list" > "$S/record.sha"
# On a fresh out/ the preflight finds none of the no-input outputs, so the
# next clean would delete them for good (A7). The record build made them.
if [ ! -s "$K.list" ]; then echo "== keep no-input outputs made by the record build"; keep_noinput; fi
disk "$WORK"
else
  # An empty steps/keep.list (libbase: no no-input outputs) leaves no keep.tar.
  if [ ! -f "$S/keep.list" ] || [ -s "$S/keep.list" ]; then
    [ -s "$K.list" ] && [ -f "$K.tar" ] || die "RECORD=0 needs $K.list and $K.tar from the first run"
  fi
  PCT=$(head -1 "$WORK/coverage.md" | sed -E 's/^# Coverage: ([0-9.]+)%.*/\1/')
  echo "== 1. skipped (RECORD=0): replaying against $RFS_STORE, results in $R"
fi

if [ "${REPLAY:-1}" = 1 ]; then
  echo "== 2. clean rebuild with rfs-exec (replay)"
  clean
  if [ "${DRY:-0}" = 1 ]; then
    t0=$(now); nj -n -j"$JOBS" "${TGT[@]}" > /dev/null
    echo "ninja -n: $(secs "$t0" "$(now)") s" | tee "$R/dry.txt"
  fi
  m=$(mark); t0=$(now)
  sample_io "$R/io.tsv" & SAMPLER=$!
  sample_procs "$R/procs.tsv" & PSAMPLER=$!
  S=$R wrapped replay || fail "replay build failed (see $R/replay.ninja.out)"
  kill "$SAMPLER" "$PSAMPLER" 2>/dev/null; wait "$SAMPLER" "$PSAMPLER" 2>/dev/null
  python3 -I -c '
import collections, sys
c = collections.Counter(); n = 0; ts = set()
for l in open(sys.argv[1]):
    t, k, st, wc = l.rstrip("\n").split("\t"); c[st + " " + wc] += int(k); ts.add(t)
tot = sum(c.values()) or 1
print(f"# rfs-exec wait states, {len(ts)} 1 s samples, {tot / max(len(ts), 1):.1f} processes per sample\n")
print("| state wchan | share |\n|---|---:|")
for k, v in c.most_common(15): print(f"| {k} | {100 * v / tot:.1f}% |")' "$R/procs.tsv" > "$R/procs.md" 2>/dev/null && sed -n 1,12p "$R/procs.md"
  TIME[replay]=$(secs "$t0" "$(now)"); cut_log replay "$m" "$R"
  NLOG=$(ls "$TOP/$OUT_DIR/.ninja_log" "$TOP/$OUT_DIR"/*/.ninja_log 2>/dev/null | head -1)
  if [ -n "$NLOG" ]; then
    cp "$NLOG" "$R/ninja_log"
    python3 -I "$ROOT/tests/m1/ninja-log.py" "$R/ninja_log" --jobs "$JOBS" --exec "$R/replay.jsonl" --io "$R/io.tsv" > "$R/ninja.md"
    echo "   ninja view: $R/ninja.md"; sed -n 3,5p "$R/ninja.md"
  fi
  if [ "${NOOP:-0}" = 1 ]; then
    echo "   NOOP: wall ${TIME[replay]}s; cleaning the empty outputs"
    clean
    echo "results: $R"; exit 0
  fi
  $PYLOG summary "$R/replay.jsonl"
  python3 -I "$ROOT/tests/m1/replay-profile.py" "$R/replay.jsonl" --jobs "$JOBS" --wall "${TIME[replay]}" --io "$R/io.tsv" > "$R/profile.md"
  echo "   profile: $R/profile.md"; sed -n 3,4p "$R/profile.md"
  REC=$(wc -l < "$S/outputs.list")
  $PYLOG hash "$TOP" "$S/outputs.list" > "$R/replay.sha"
  $PYLOG diff "$S/record.sha" "$R/replay.sha" > "$R/replay.diff"
  # Every action recorded in step 1 that runs again must hit. Some recorded
  # actions don't run again: `ninja -t clean TARGETS` leaves their outputs
  # (they were rebuilt in step 1 only because soong_ui had regenerated the
  # graph). Those are counted apart.
  read -r MISSED NOTRUN < <(python3 -I -c '
import json, sys
log = lambda f: list(map(json.loads, open(f)))
rec = {tuple(e["outs"]) for e in log(sys.argv[1]) if e["result"] == "miss"}
rep = log(sys.argv[2])
ran = {tuple(e["outs"]) for e in rep}
hit = {tuple(e["outs"]) for e in rep if e["result"] == "hit"}
print(len((rec & ran) - hit), len(rec - ran))' "$S/record.jsonl" "$R/replay.jsonl")
  echo "   $NOTRUN recorded actions did not run again (outputs survived the clean)"
  [ "$MISSED" = 0 ] && pass "every recorded action that ran again replayed (${TIME[replay]}s)" \
    || fail "$MISSED recorded actions did not hit on replay"
  # Why: first mismatching read of each replay miss (rule, output, path).
  python3 -I -c '
import json, sys
for e in map(json.loads, open(sys.argv[1])):
    if e["result"] == "miss":
        print(e.get("rule"), (e.get("outs") or ["?"])[0], e.get("mismatch"), sep="\t")' "$R/replay.jsonl" > "$R/replay-misses.tsv"
  [ -s "$R/replay.diff" ] && fail "$(wc -l < "$R/replay.diff") of $REC recorded outputs differ after replay ($R/replay.diff)" \
    || pass "$REC recorded outputs bit-identical after replay"
fi

# AFTER_REPLAY: a command run after the replay checks, before the plain
# build rewrites every output (M4 W2: disk use of lazy outputs).
if [ -n "${AFTER_REPLAY:-}" ]; then bash -c "$AFTER_REPLAY" || fail "AFTER_REPLAY failed"; fi

if [ "${PLAIN:-0}" = 1 ]; then
  echo "== 3. clean plain build"
  clean; t0=$(now)
  plain plain || fail "plain build failed (see $S/plain.ninja.out)"
  TIME[plain]=$(secs "$t0" "$(now)")
  $PYLOG hash "$TOP" "$S/outputs.list" > "$S/plain.sha"
  $PYLOG diff "$S/record.sha" "$S/plain.sha" > "$S/plain.diff"
  [ -s "$S/plain.diff" ] && fail "$(wc -l < "$S/plain.diff") recorded outputs differ from the plain build ($S/plain.diff; check for nondeterminism before blaming replay)" \
    || pass "recorded outputs equal the plain build (${TIME[plain]}s)"
fi
disk "$WORK"

RESULTS=$WORK/results.json
[ "$RECORD" = 1 ] || RESULTS=$R/results.json
python3 -I - "$RESULTS" "${TGT[*]}" "$(cat "$S/closure.count")" "$PCT" "${TIME[record]:-}" "${TIME[replay]:-}" "${TIME[plain]:-}" "${FAILS[@]}" <<'PY'
import json, sys
out, targets, closure, pct, rec, rep, plain, *fails = sys.argv[1:]
json.dump({"targets": targets, "closure_actions": int(closure), "cacheable_pct": float(pct),
           "seconds": {"record": rec, "replay": rep, "plain": plain}, "failures": fails},
          open(out, "w"), indent=2)
PY
# M2 dual mode: per-action differences between ptrace and eBPF.
if [ -s "$RFS_STORE/log/dual.jsonl" ]; then
  python3 -c '
import json, sys, collections
n = bad = 0; kinds = collections.Counter()
for l in open(sys.argv[1]):
    j = json.loads(l); n += 1
    if not j["agree"]:
        bad += 1
        kinds.update(d["kind"] for d in j["diffs"])
print(f"   dual: {n} actions, {bad} with differences {dict(kinds)}")' "$RFS_STORE/log/dual.jsonl"
fi
echo "results: $RESULTS, report: $WORK/coverage.md"
[ ${#FAILS[@]} = 0 ] && { echo PASS; exit 0; } || { echo "FAIL (${#FAILS[@]})"; exit 1; }
