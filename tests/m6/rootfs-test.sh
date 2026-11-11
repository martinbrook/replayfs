#!/bin/bash
# M6 D18: `rfsd shell --rootfs` runs actions inside a fixed image, so the
# host's userspace stops being an input. Runs as root; no FUSE or AOSP needed
# (the "checkout" is a plain directory).
#
#  1. record in image A                     -> miss, recorded
#  2. same image content at another host path (B) -> hit, so the record names
#                                              image paths (/lib/...), never
#                                              the image's host location
#  3. image C = A with one library changed  -> miss, mismatch names that
#                                              library by its image path
#  4. the image is read-only, the old root is gone, host dirs are not visible
#  5. --bind outside /rfs, /run, /tmp is refused
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${WORK:-/tmp/rfs-m6-rootfs}
BIN=$ROOT/target/release
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
(cd "$ROOT" && cargo build --release -q -p rfsd -p rfs-exec)
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok:   $*"; }
rm -rf "$WORK"; mkdir -p "$WORK"

# A tiny image: the tools the action and rfs-exec need, with their libraries.
mkimg() { # dir
  local d=$1 f
  mkdir -p "$d"/{proc,dev,sys,tmp,run,rfs,etc,bin}
  echo 'root:x:0:0::/:/bin/sh' > "$d/etc/passwd"
  for f in sh cat ls touch; do cp -L "$(command -v $f)" "$d/bin/$f"; done
  for f in "$d"/bin/* "$BIN/rfs-exec"; do
    ldd "$f" | grep -o '/[^ ]*' | while read -r l; do
      mkdir -p "$d$(dirname "$l")"; [ -e "$d$l" ] || cp -L "$l" "$d$l"
    done
  done
}
mkimg "$WORK/imgA"
mkdir -p "$WORK/other"; cp -a "$WORK/imgA" "$WORK/other/imgB"
cp -a "$WORK/imgA" "$WORK/imgC"
LIBC=$(cd "$WORK/imgC" && ls lib*/*/libc.so.6 lib*/libc.so.6 2>/dev/null | head -1 || true)
[ -n "$LIBC" ] || fail "no libc.so.6 in the image"
printf '\0' >> "$WORK/imgC/$LIBC"   # trailing byte: still loads, new hash

CO=$WORK/checkout; mkdir -p "$CO/out"; echo hello > "$CO/in.txt"
STORE=$WORK/store; mkdir -p "$STORE"
# RFS_TRACER=ebpf RFS_TRACED=<rfs-traced socket>: the eBPF tracer, whose
# path walk must stop at the image root (old root detached).
TRACER=${RFS_TRACER:-ptrace}
TB=(); TENV=
if [ -n "${RFS_TRACED:-}" ]; then TB=(--bind "$RFS_TRACED:/run/rfs-traced.sock"); TENV="RFS_TRACED=/run/rfs-traced.sock"; fi
echo "tracer: $TRACER"
run() { # image -- cmd...
  local img=$1; shift
  "$BIN/rfsd" shell --uid 0 --gid 0 --mnt "$CO" --rootfs "$img" \
    --bind "$BIN:/rfs/bin" --bind "$STORE:/rfs/store" "${TB[@]}" -- \
    /bin/sh -c "export RFS_STORE=/rfs/store RFS_ROOT=/rfs/src RFS_TRACER=$TRACER $TENV; exec \"\$@\"" sh "$@"
}
act() { rm -f "$CO/out/o.txt"; run "$1" /rfs/bin/rfs-exec --out out/o.txt -- /bin/sh -c 'cat in.txt > out/o.txt'; }
last() { tail -1 "$STORE/log/exec.jsonl"; }
field() { python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d.get(sys.argv[2]))' "$(last)" "$1"; }

echo "== 1. record in image A"
act "$WORK/imgA"
[ "$(cat "$CO/out/o.txt")" = hello ] || fail "output wrong"
[ "$(field result)" = miss ] || [ "$(field result)" = record ] || fail "expected a miss: $(last)"
[ -n "$(find "$STORE/ac" -name '*.json.zst' | head -1)" ] || fail "no record written"
pass "recorded inside image A"

echo "== 2. same content at another host path"
act "$WORK/other/imgB"
[ "$(field result)" = hit ] || fail "expected a hit: $(last)"
[ "$(cat "$CO/out/o.txt")" = hello ] || fail "replayed output wrong"
pass "image B hits A's record"

echo "== 3. image C with a changed libc"
act "$WORK/imgC"
[ "$(field result)" != hit ] || fail "changed libc still hit"
M=$(field mismatch)
[ "$M" = "/$LIBC" ] || fail "mismatch $M, want /$LIBC"
pass "changed library -> miss, mismatch $M"

echo "== 4. isolation"
run "$WORK/imgA" /bin/sh -c 'touch /etc/x 2>/dev/null' && fail "image is writable"
run "$WORK/imgA" /bin/sh -c '[ ! -e /rfs/.oldroot ] && [ ! -e '"$WORK"' ] && [ -e /rfs/src/in.txt ]' \
  || fail "old root or host dirs visible"
[ ! -e "$WORK/imgA/etc/x" ] || fail "write reached the image"
pass "image read-only, old root detached, host dirs hidden"

echo "== 5. bind targets"
"$BIN/rfsd" shell --uid 0 --gid 0 --mnt "$CO" --rootfs "$WORK/imgA" --bind "$STORE:/etc/store" -- /bin/sh -c true 2>/dev/null \
  && fail "bind into the image accepted"
pass "--bind into the image refused"
echo "PASS: M6 rootfs"
