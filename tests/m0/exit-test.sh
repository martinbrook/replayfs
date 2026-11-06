#!/bin/bash
# M0 exit test (plan section 4) on the small CMake project in tests/m0/proj.
#
#  1. clean build, recording         -> outputs bit-identical to a plain build
#  2. clean rebuild                  -> 100% of actions replayed, bit-identical
#  3. touch a header (same content)  -> Ninja reruns its dependents, all replay
#  4. edit a header                  -> exactly the actions `ninja -n` predicts
#                                       miss; outputs match a plain clean build
#  5. include-path shadowing: add shadow/config.h, clean rebuild
#                                    -> main.c (and the demo link) miss, all
#                                       else replays; outputs match plain build
#  6. glob inside an action: add plugins/gamma.txt, clean rebuild
#                                    -> gen/plugins.h, other.c.o and other
#                                       miss (directory listing changed), all
#                                       else replays; outputs match plain build
#
# Usage: tests/m0/exit-test.sh   (builds rfs-exec and patched ninja if needed)
# M3: SRC=<checkout of tests/m0/proj> B=<build dir> runs it on sources that
# are already in place (an rfsd virtual checkout) instead of a copy.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${WORK:-$ROOT/tests/m0/work}
NINJA=${NINJA:-$ROOT/third_party/ninja/out/ninja}
RFS_EXEC=$ROOT/target/release/rfs-exec

[ -x "$NINJA" ] || "$ROOT/scripts/build-ninja.sh" >/dev/null
(cd "$ROOT" && cargo build --release -q -p rfs-exec)

rm -rf "$WORK"
mkdir -p "$WORK"
if [ -n "${SRC:-}" ]; then
  S=$SRC; B=${B:?B= is required with SRC=}
else
  S=$WORK/src; B=$WORK/build
  cp -r "$ROOT/tests/m0/proj" "$S"
fi
mkdir -p "$S/shadow"
export RFS_STORE=${RFS_STORE:-$WORK/store} RFS_ROOT=$S:$B
LOG=$RFS_STORE/log/exec.jsonl

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok:   $*"; }

configure() { rm -rf "$B"; cmake -S "$S" -B "$B" -G Ninja -DCMAKE_MAKE_PROGRAM="$NINJA" >/dev/null; }
outputs() {
  (cd "$B" && find . -type f \( -name '*.o' -o -name '*.a' -o -name demo -o -name other -o -path './gen/*' \) \
     | sort | xargs sha256sum)
}
plain_clean() { configure; "$NINJA" -C "$B" >/dev/null; outputs; }
wrapped() { NINJA_ACTION_WRAPPER=$RFS_EXEC "$NINJA" -C "$B" "$@" >/dev/null; }
mark() { [ -f "$LOG" ] && wc -l < "$LOG" || echo 0; }
# Summarize log lines after mark $1: "<result> <out>" per action.
since() { tail -n +$(( $1 + 1 )) "$LOG" | python3 -c '
import json, sys
for l in sys.stdin:
    e = json.loads(l)
    print(e["result"], " ".join(e["outs"]), "|", "; ".join(e.get("uncacheable") or []))'; }
count() { since "$1" | grep -c "^$2 " || true; }

echo "== 0. reference: plain clean build"
REF=$(plain_clean)
NACTIONS=$(echo "$REF" | wc -l)

echo "== 1. clean build with rfs-exec (record)"
configure; m=$(mark); wrapped
since "$m"
[ "$(count "$m" uncacheable)$(count "$m" failed)" = "00" ] || fail "uncacheable or failed actions"
[ "$(outputs)" = "$REF" ] || fail "recorded build differs from plain build"
TOTAL=$(since "$m" | wc -l)
pass "$TOTAL actions recorded, outputs identical to plain build"

echo "== 2. clean rebuild: everything must replay"
configure; m=$(mark); wrapped
[ "$(count "$m" hit)" = "$TOTAL" ] || { since "$m"; fail "expected $TOTAL hits"; }
[ "$(outputs)" = "$REF" ] || fail "replayed outputs differ"
pass "$TOTAL/$TOTAL replayed, bit-identical"

echo "== 3. touch include/config.h (content unchanged)"
sleep 1; touch "$S/include/config.h"
PRED=$("$NINJA" -C "$B" -n | grep -c '^\[' || true)
m=$(mark); wrapped
since "$m"
[ "$(since "$m" | wc -l)" = "$PRED" ] || fail "ninja ran $(since "$m" | wc -l) actions, -n predicted $PRED"
[ "$(count "$m" hit)" = "$PRED" ] || fail "content-identical inputs must replay"
pass "ninja reran $PRED actions, all replayed (content unchanged)"

echo "== 4. edit include/config.h"
sed -i 's/hello from include/howdy from include/' "$S/include/config.h"
PRED=$("$NINJA" -C "$B" -n | grep -c '^\[' || true)
m=$(mark); wrapped
since "$m"
[ "$(since "$m" | wc -l)" = "$PRED" ] || fail "ninja ran a different set than -n predicted"
[ "$(count "$m" miss)" = "$PRED" ] || fail "every predicted action must rerun"
since "$m" | grep -q 'other' && fail "other/ must not be affected"
INCR=$(outputs)
[ "$INCR" = "$(plain_clean)" ] || fail "incremental result differs from plain clean build"
pass "$PRED predicted actions reran; result matches plain clean build"

echo "== 5. include-path shadowing: add shadow/config.h, clean rebuild"
echo '#define GREETING "hello from shadow/"' > "$S/shadow/config.h"
EXPECT=$(plain_clean)
configure; m=$(mark); wrapped
since "$m"
MISSES=$(since "$m" | awk '$1=="miss"{print $2}' | sort | tr '\n' ' ')
[ "$MISSES" = "CMakeFiles/demo.dir/src/main.c.o demo " ] || fail "expected main.c.o and demo to rerun, got: $MISSES"
[ "$(outputs)" = "$EXPECT" ] || fail "shadowed build differs from plain clean build"
"$B/demo" | grep -q "hello from shadow/" || fail "demo did not pick up shadow/config.h"
pass "negative lookup caught: only main.c.o and demo reran; demo prints: $("$B/demo")"

echo "== 6. glob inside an action: add plugins/gamma.txt, clean rebuild"
echo gamma > "$S/plugins/gamma.txt"
EXPECT=$(plain_clean)
configure; m=$(mark); wrapped
since "$m"
MISSES=$(since "$m" | awk '$1=="miss"{print $2}' | sort | tr '\n' ' ')
[ "$MISSES" = "CMakeFiles/other.dir/src/other.c.o gen/plugins.h other " ] || fail "expected plugins.h, other.c.o and other to rerun, got: $MISSES"
[ "$(outputs)" = "$EXPECT" ] || fail "globbed build differs from plain clean build"
"$B/other" | grep -q "alpha beta gamma" || fail "other did not pick up plugins/gamma.txt"
pass "new file in a globbed directory caught: only plugins.h, other.c.o and other reran"

echo "PASS: M0 exit test (CMake project)"
