#!/bin/bash
# M0 exit test (plan section 4) on one real AOSP module, default libbase.
#
#  0. soong_ui generates the Ninja files (m --skip-ninja MODULE)
#  1. clean build of MODULE with rfs-exec (record)   -> no uncacheable/failed
#  2. two plain clean builds (no wrapper)            -> determinism baseline;
#                                                       recorded outputs must
#                                                       match the plain build
#  3. clean rebuild with rfs-exec                    -> 100% replayed, outputs
#                                                       bit-identical to step 1
#  4. touch HEADER (same content)                    -> Ninja reruns exactly
#                                                       what `ninja -n` predicts,
#                                                       all replayed
#  5. edit HEADER                                    -> every action whose
#                                                       depfile lists HEADER
#                                                       reruns; nothing outside
#                                                       `ninja -n` runs; result
#                                                       matches a plain clean
#                                                       build of the edited tree
#
# Unlike tests/m0/exit-test.sh it runs every step and fails at the end, so one
# long run on a real tree reports everything (results in $WORK/results.json).
#
# Usage, from an AOSP 16 checkout:
#   TOP=~/aosp LUNCH=aosp_cf_x86_64_phone-trunk_staging-userdebug \
#     tests/m0/aosp-exit-test.sh
#
#   TOP        AOSP checkout (required)
#   LUNCH      lunch target (default above; guessed, check `lunch` on your tree)
#   MODULE     Ninja target (default libbase)
#   HEADER     header for steps 4-5, relative to TOP
#              (default system/libbase/include/android-base/strings.h)
#   WORK       store, logs, results (default ~/.cache/replayfs-m0-aosp)
#   NINJA      ninja with the NINJA_ACTION_WRAPPER patch
#   SKIP_SOONG=1  reuse the Ninja files from a previous run
#
# SELFTEST=1 runs the same steps on tests/m0/proj (CMake) to check the script.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
NINJA=${NINJA:-$ROOT/third_party/ninja/out/ninja}
RFS_EXEC=$ROOT/target/release/rfs-exec
PYLOG="python3 -I $ROOT/tests/m0/rfslog.py"
MODULE=${MODULE:-libbase}
WORK=${WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/replayfs-m0-aosp}

FAILS=()
fail() { echo "FAIL: $*" >&2; FAILS+=("$*"); }
pass() { echo "ok:   $*"; }
die() { echo "FATAL: $*" >&2; exit 2; }
now() { date +%s.%N; }
secs() { python3 -c "print(round($2 - $1, 1))"; }

[ -x "$NINJA" ] || "$ROOT/scripts/build-ninja.sh" >/dev/null || die "building patched ninja"
(cd "$ROOT" && cargo build --release -q -p rfs-exec) || die "building rfs-exec"

rm -rf "$WORK/store" "$WORK/steps"
mkdir -p "$WORK/steps"
export RFS_STORE=$WORK/store
LOG=$RFS_STORE/log/exec.jsonl
S=$WORK/steps

if [ "${SELFTEST:-0}" = 1 ]; then
  MODULE=all
  rm -rf "$WORK/src" "$WORK/build"
  cp -r "$ROOT/tests/m0/proj" "$WORK/src"
  cmake -S "$WORK/src" -B "$WORK/build" -G Ninja -DCMAKE_MAKE_PROGRAM="$NINJA" >/dev/null || die cmake
  DIR=$WORK/build NINJA_FILE=build.ninja HEADER=$WORK/src/include/config.h
  export RFS_ROOT=$WORK/src:$WORK/build
  ACTION_PATH=$PATH
else
  : "${TOP:?set TOP to the AOSP checkout}"
  TOP=$(cd "$TOP" && pwd)
  LUNCH=${LUNCH:-aosp_cf_x86_64_phone-trunk_staging-userdebug}
  HEADER=$TOP/${HEADER:-system/libbase/include/android-base/strings.h}
  [ -f "$TOP/build/envsetup.sh" ] || die "$TOP is not an AOSP checkout"
  [ -f "$HEADER" ] || die "no $HEADER"
  echo "== 0. soong_ui: generate Ninja files ($LUNCH, $MODULE)"
  t0=$(now)
  if [ "${SKIP_SOONG:-0}" != 1 ]; then
    (cd "$TOP" && bash -c "source build/envsetup.sh >/dev/null && lunch $LUNCH >/dev/null && m --skip-ninja $MODULE") \
      || die "soong_ui failed"
  fi
  PRODUCT=${LUNCH%%-*}
  DIR=$TOP NINJA_FILE=out/combined-$PRODUCT.ninja
  [ -f "$TOP/$NINJA_FILE" ] || die "no $NINJA_FILE (ls $TOP/out/combined-*.ninja)"
  echo "   $(secs "$t0" "$(now)")s"
  export RFS_ROOT=$TOP
  # soong_ui runs Ninja with PATH=out/.path (path_interposer, which talks to
  # soong_ui over a socket). We run Ninja directly, so use the allowed host
  # tools soong_ui would have exposed instead. Guess: check against
  # build/soong/ui/build/paths/config.go on your tree.
  ACTION_PATH=$TOP/prebuilts/build-tools/path/linux-x86:$TOP/prebuilts/build-tools/linux-x86/bin:/usr/bin:/bin
fi

# Plain and wrapped builds get the same environment: the rfs-exec allowlist.
# A difference between them is then replay, not env (decisions C1).
ENVV=(PATH="$ACTION_PATH" LANG=C.UTF-8 TZ=UTC RFS_STORE="$RFS_STORE" RFS_ROOT="$RFS_ROOT"
      ${RFS_ENV_ALLOW:+RFS_ENV_ALLOW="$RFS_ENV_ALLOW"}
      ${RFS_HOST_PREFIXES:+RFS_HOST_PREFIXES="$RFS_HOST_PREFIXES"})
nj() { (cd "$DIR" && env -i "${ENVV[@]}" "$NINJA" -f "$NINJA_FILE" "$@"); }
# `ninja -t clean` also deletes outputs of edges with no inputs that soong_ui
# writes itself and whose Ninja rule is a no-op (out/soong/build_number.txt):
# nothing would recreate them. Back those up once and put them back after
# every clean. Replay risk: none, a real build doesn't rebuild them either.
keep_noinput() {
  nj -n -t clean "$MODULE" | sed -n 's/^Remove //p' > "$S/clean.list"
  (cd "$DIR" && xargs -r -s $(($(getconf ARG_MAX) - 65536)) -a "$S/clean.list" env -i "${ENVV[@]}" "$NINJA" -f "$NINJA_FILE" -t query) \
    | $PYLOG noinput | sort -u > "$S/keep.list"
  [ -s "$S/keep.list" ] && tar -C "$DIR" -cf "$S/keep.tar" -T "$S/keep.list"
  echo "   kept $(wc -l < "$S/keep.list") no-input outputs across cleans ($S/keep.list)"
}
clean() {
  nj -t clean "$MODULE" >/dev/null
  if [ -s "$S/keep.list" ]; then tar -C "$DIR" -xf "$S/keep.tar"; fi
}
plain() { nj "$MODULE" > "$S/$1.ninja.out" 2>&1; }
wrapped() { (cd "$DIR" && env -i "${ENVV[@]}" NINJA_ACTION_WRAPPER="$RFS_EXEC" "$NINJA" -f "$NINJA_FILE" "$MODULE") > "$S/$1.ninja.out" 2>&1; }
mark() { [ -f "$LOG" ] && wc -l < "$LOG" || echo 0; }
cut_log() { $PYLOG slice "$LOG" "$2" "$(mark)" > "$S/$1.jsonl"; }
predict() { nj -n "$MODULE" | grep -c '^\[' || true; }
declare -A TIME

echo "== preflight: can this ninja load the AOSP graph?"
nj -n "$MODULE" > "$S/dry.out" 2>&1 || { tail -5 "$S/dry.out"; die "patched ninja can't load $NINJA_FILE: port third_party/ninja/*.patch to the ninja fork in external/ninja (see docs/m0-aosp.md)"; }
pass "$(grep -c '^\[' "$S/dry.out") actions in the $MODULE closure (before clean)"
keep_noinput

echo "== 1. clean build with rfs-exec (record)"
clean; m=$(mark); t0=$(now)
wrapped record || fail "record build failed (see $S/record.ninja.out)"
TIME[record]=$(secs "$t0" "$(now)"); cut_log record "$m"
$PYLOG summary "$S/record.jsonl"
$PYLOG outs "$S/record.jsonl" > "$S/outputs.list"
TOTAL=$(wc -l < "$S/record.jsonl")
BAD=$(( $($PYLOG count "$S/record.jsonl" uncacheable) + $($PYLOG count "$S/record.jsonl" failed) ))
$PYLOG reasons "$S/record.jsonl" > "$S/uncacheable-reasons.tsv"
[ "$BAD" = 0 ] && pass "$TOTAL actions recorded in ${TIME[record]}s" \
  || fail "$BAD/$TOTAL actions uncacheable or failed (reasons: $S/uncacheable-reasons.tsv)"
$PYLOG hash "$DIR" "$S/outputs.list" > "$S/record.sha"

echo "== 2. plain clean builds: determinism baseline"
for b in plainA plainB; do
  clean; t0=$(now); plain $b || fail "plain build $b failed (see $S/$b.ninja.out)"
  TIME[$b]=$(secs "$t0" "$(now)")
  $PYLOG hash "$DIR" "$S/outputs.list" > "$S/$b.sha"
done
$PYLOG diff "$S/plainA.sha" "$S/plainB.sha" > "$S/nondeterministic.list"
NONDET=$(wc -l < "$S/nondeterministic.list")
[ "$NONDET" = 0 ] && pass "two plain builds are bit-identical (${TIME[plainA]}s each)" \
  || echo "note: $NONDET outputs differ between two plain builds, excluded from plain-vs-replay checks ($S/nondeterministic.list)"
$PYLOG diff "$S/record.sha" "$S/plainA.sha" "$S/nondeterministic.list" > "$S/record-vs-plain.diff"
[ -s "$S/record-vs-plain.diff" ] && fail "recorded build differs from plain build: $(head -3 "$S/record-vs-plain.diff" | tr '\n' ' ')" \
  || pass "recorded outputs identical to plain build (deterministic outputs)"

echo "== 3. clean rebuild: everything must replay"
clean; m=$(mark); t0=$(now)
wrapped replay || fail "replay build failed (see $S/replay.ninja.out)"
TIME[replay]=$(secs "$t0" "$(now)"); cut_log replay "$m"
$PYLOG summary "$S/replay.jsonl"
HITS=$($PYLOG count "$S/replay.jsonl" hit)
[ "$HITS" = "$TOTAL" ] && pass "$HITS/$TOTAL replayed in ${TIME[replay]}s" || fail "$HITS/$TOTAL replayed"
$PYLOG hash "$DIR" "$S/outputs.list" > "$S/replay.sha"
$PYLOG diff "$S/record.sha" "$S/replay.sha" > "$S/replay-vs-record.diff"
[ -s "$S/replay-vs-record.diff" ] && fail "replayed outputs differ from recorded: $(head -3 "$S/replay-vs-record.diff" | tr '\n' ' ')" \
  || pass "replayed outputs bit-identical to the recorded build (all $(wc -l < "$S/outputs.list") outputs)"

cp "$HEADER" "$S/header.orig"
restore() { [ -f "$S/header.orig" ] && cp "$S/header.orig" "$HEADER"; }
trap restore EXIT

echo "== 4. touch $(basename "$HEADER") (content unchanged)"
sleep 1; touch "$HEADER"
PRED=$(predict); m=$(mark)
wrapped touch || fail "touch build failed"
cut_log touch "$m"; $PYLOG summary "$S/touch.jsonl"
RAN=$(wc -l < "$S/touch.jsonl"); HITS=$($PYLOG count "$S/touch.jsonl" hit)
[ "$PRED" -gt 0 ] || fail "touching the header predicts no actions; pick another HEADER"
[ "$RAN" = "$PRED" ] || fail "ninja ran $RAN actions, -n predicted $PRED"
[ "$HITS" = "$RAN" ] || fail "only $HITS/$RAN replayed (content unchanged, all should)"
[ "$RAN" = "$PRED" ] && [ "$HITS" = "$RAN" ] && pass "ninja reran $PRED predicted actions, all replayed"

echo "== 5. edit $(basename "$HEADER")"
nj -t deps > "$S/deps.txt"
# .ninja_deps covers the whole graph, including stale entries from wider
# builds: keep only outputs in MODULE's closure.
$PYLOG deps "$DIR" "$HEADER" < "$S/deps.txt" | sort -u | comm -12 - <(sort -u "$S/outputs.list") > "$S/direct.list"
# Code-changing edit, so object files really change: a used static string in
# every translation unit that includes the header.
python3 -I - "$HEADER" <<'EOF'
import sys
p = sys.argv[1]; s = open(p).read()
probe = 'static const char rfs_m0_probe[] __attribute__((used)) = "rfs-m0-edit";\n'
if "#pragma once" in s or "#endif" not in s:
    s += probe
else:  # include guard: insert before the last #endif
    i = s.rindex("#endif"); s = s[:i] + probe + s[i:]
open(p, "w").write(s)
EOF
PRED=$(predict); m=$(mark); t0=$(now)
wrapped edit || fail "incremental build after edit failed"
TIME[edit]=$(secs "$t0" "$(now)"); cut_log edit "$m"; $PYLOG summary "$S/edit.jsonl"
RAN=$(wc -l < "$S/edit.jsonl")
$PYLOG outs "$S/edit.jsonl" miss | sort -u > "$S/edit-miss.list"
[ -s "$S/direct.list" ] || fail "no action in $MODULE lists the header in its depfile; pick another HEADER"
MISSING_DIRECT=$(comm -23 "$S/direct.list" "$S/edit-miss.list")
[ -z "$MISSING_DIRECT" ] && pass "all $(wc -l < "$S/direct.list") actions whose depfile lists the header reran" \
  || fail "depend on the header but did not rerun: $(echo "$MISSING_DIRECT" | head -3 | tr '\n' ' ')"
[ "$RAN" -le "$PRED" ] && pass "ninja ran $RAN of $PRED predicted actions ($((PRED - RAN)) pruned by restat)" \
  || fail "ninja ran $RAN actions, more than the $PRED -n predicted"
# Uncacheable is allowed here only for restat-style rules that keep an
# unchanged output (decisions C4), e.g. Soong's .toc rule.
OTHER=$($PYLOG reasons "$S/edit.jsonl" | grep -v '^declared output not written' || true)
[ -z "$OTHER" ] || fail "unexpected uncacheable/failed after edit: $(echo "$OTHER" | head -3 | tr '\n' ' ')"
$PYLOG hash "$DIR" "$S/outputs.list" > "$S/edit.sha"
clean; plain edit-plain || fail "plain build of the edited tree failed"
$PYLOG hash "$DIR" "$S/outputs.list" > "$S/edit-plain.sha"
$PYLOG diff "$S/edit.sha" "$S/edit-plain.sha" "$S/nondeterministic.list" > "$S/edit-vs-plain.diff"
[ -s "$S/edit-vs-plain.diff" ] && fail "incremental result differs from plain clean build: $(head -3 "$S/edit-vs-plain.diff" | tr '\n' ' ')" \
  || pass "incremental result matches a plain clean build of the edited tree"
restore; trap - EXIT

python3 -I - "$WORK/results.json" <<EOF
import json, sys
json.dump({
  "module": "$MODULE", "ninja_file": "$NINJA_FILE", "header": "$HEADER",
  "actions": $TOTAL, "outputs": $(wc -l < "$S/outputs.list"),
  "nondeterministic_outputs": $NONDET,
  "seconds": {$(for k in "${!TIME[@]}"; do printf '"%s": %s, ' "$k" "${TIME[$k]}"; done)},
  "failures": $(printf '%s\n' "${FAILS[@]+"${FAILS[@]}"}" | python3 -c 'import json,sys; print(json.dumps([l for l in sys.stdin.read().splitlines() if l]))'),
}, open(sys.argv[1], "w"), indent=2)
EOF
echo "== times (s): plain ${TIME[plainA]}, record ${TIME[record]}, replay ${TIME[replay]}, edit ${TIME[edit]}"
echo "== results: $WORK/results.json, per-step logs: $S/"
if [ ${#FAILS[@]} = 0 ]; then echo "PASS: M0 exit test ($MODULE)"; else echo "FAIL: ${#FAILS[@]} check(s) failed"; exit 1; fi
