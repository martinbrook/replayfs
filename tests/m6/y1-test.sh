#!/bin/bash
# M6 Y1 (docs/m6-design.md): shared cache end to end on the M0 CMake project.
#
#  1. writer A records a clean build with RFS_REMOTE_PUSH=1, `rfs-remote
#     flush` empties the spool                -> outputs = plain build
#  2. reader B, same paths, EMPTY store, clean build through the cache
#                                             -> 100% hits from the cache,
#                                                outputs bit-identical, every
#                                                record origin "ci"
#  3. B again                                 -> 100% local hits, cache not asked
#  4. reader C, empty store, cache down       -> build works, all misses,
#                                                outputs identical
#  5. a host without RFS_REMOTE_PUSH queues nothing (D17)
#
# Cache: RFS_TEST_ENDPOINT=grpc://host:port (e.g. bb-storage in CI), else the
# in-memory `rfs-remote fake-serve`.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${WORK:-$ROOT/tests/m6/work}
NINJA=${NINJA:-$ROOT/third_party/ninja/out/ninja}
BIN=$ROOT/target/release
RFS_EXEC=$BIN/rfs-exec

[ -x "$NINJA" ] || "$ROOT/scripts/build-ninja.sh" >/dev/null
(cd "$ROOT" && cargo build --release -q -p rfs-exec -p rfs-remote)

rm -rf "$WORK"; mkdir -p "$WORK"
S=$WORK/src; B=$WORK/build
cp -r "$ROOT/tests/m0/proj" "$S"
export RFS_ROOT=$S:$B
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok:   $*"; }

ENDPOINT=${RFS_TEST_ENDPOINT:-}
if [ -z "$ENDPOINT" ]; then
  "$BIN/rfs-remote" fake-serve --listen 127.0.0.1:0 > "$WORK/fake.addr" 2>"$WORK/fake.log" &
  PIDS+=($!)
  for _ in $(seq 100); do [ -s "$WORK/fake.addr" ] && break; sleep 0.05; done
  ENDPOINT=grpc://$(cat "$WORK/fake.addr")
fi
"$BIN/rfs-remote" check --endpoint "$ENDPOINT"

serve() { # name endpoint [extra args]
  local n=$1 e=$2; shift 2
  "$BIN/rfs-remote" serve --socket "$WORK/$n.sock" --endpoint "$e" "$@" 2>"$WORK/$n.log" &
  PIDS+=($!)
  for _ in $(seq 100); do [ -S "$WORK/$n.sock" ] && break; sleep 0.05; done
  [ -S "$WORK/$n.sock" ] || fail "daemon $n did not start"
}

configure() { rm -rf "$B"; cmake -S "$S" -B "$B" -G Ninja -DCMAKE_MAKE_PROGRAM="$NINJA" >/dev/null; }
outputs() {
  (cd "$B" && find . -type f \( -name '*.o' -o -name '*.a' -o -name demo -o -name other -o -path './gen/*' \) \
     | sort | xargs sha256sum)
}
wrapped() { NINJA_ACTION_WRAPPER=$RFS_EXEC "$NINJA" -C "$B" >/dev/null; }
# "<result> <remote>" per action in store $1's exec log.
results() { python3 -c '
import json, sys
for l in open(sys.argv[1]):
    e = json.loads(l)
    print(e["result"], e["prof"].get("remote") or "-")' "$1/log/exec.jsonl" | sort | uniq -c | sed 's/^ *//'; }

echo "== 0. reference: plain clean build"
configure; "$NINJA" -C "$B" >/dev/null; REF=$(outputs)
N=$(echo "$REF" | wc -l)

echo "== 1. writer A: record + push"
serve a "$ENDPOINT" --push-store "$WORK/store-a"
configure
RFS_STORE=$WORK/store-a RFS_REMOTE_PUSH=1 wrapped
[ "$(outputs)" = "$REF" ] || fail "recorded build differs from plain build"
TOTAL=$(wc -l < "$WORK/store-a/log/exec.jsonl")
"$BIN/rfs-remote" flush --socket "$WORK/a.sock" | tee "$WORK/flush.json"
python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); assert v["left"]==0 and v["errors"]==0, v' "$WORK/flush.json"
[ -z "$(ls -A "$WORK/store-a/push")" ] || fail "spool not empty"
pass "$TOTAL actions recorded and pushed"

echo "== 2. reader B: empty store, everything from the cache"
serve b "$ENDPOINT"
configure
RFS_STORE=$WORK/store-b RFS_REMOTE=$WORK/b.sock wrapped
results "$WORK/store-b"
[ "$(results "$WORK/store-b")" = "$TOTAL hit hit" ] || fail "expected $TOTAL remote hits"
[ "$(outputs)" = "$REF" ] || fail "outputs replayed from the cache differ"
ORIGINS=$("$BIN/rfs-remote" origins --store "$WORK/store-b")
[ "$ORIGINS" = "{\"ci\":$TOTAL}" ] || fail "fetched record origins: $ORIGINS"
pass "$TOTAL/$TOTAL replayed from the cache into an empty store, bit-identical"

echo "== 3. reader B again: local hits only"
configure; rm "$WORK/store-b/log/exec.jsonl"
RFS_STORE=$WORK/store-b RFS_REMOTE=$WORK/b.sock wrapped
[ "$(results "$WORK/store-b")" = "$TOTAL hit -" ] || { results "$WORK/store-b"; fail "expected $TOTAL local hits"; }
[ "$(outputs)" = "$REF" ] || fail "outputs differ"
pass "second replay on B is local"

echo "== 4. reader C: cache down"
serve c grpc://127.0.0.1:1
configure
RFS_STORE=$WORK/store-c RFS_REMOTE=$WORK/c.sock wrapped
results "$WORK/store-c"
[ "$(results "$WORK/store-c")" = "$TOTAL miss error" ] || fail "expected $TOTAL misses with remote error"
[ "$(outputs)" = "$REF" ] || fail "outputs differ with the cache down"
[ ! -d "$WORK/store-c/push" ] || fail "a non-writer queued records for upload"
pass "cache down: build ran, all misses, outputs identical; nothing queued (D17)"

echo "PASS: M6 Y1"
