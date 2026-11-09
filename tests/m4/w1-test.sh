#!/bin/bash
# M4 W1 (docs/m4-design.md): lazy outputs on rfsd, no AOSP needed. Root.
#
#  1. the M0 exit test at /rfs/src with out/ in rfsd's upper layer and
#     RFS_LAZY=1: every step passes (outputs bit-identical to plain builds,
#     read through the mount), replays link outputs lazily
#  2. a clean lazy rebuild with an empty hash cache: all hits, out/ checks
#     answered by rfsd (oid), the upper layer holds ~no data blocks;
#     again with Ninja patch 0002 (lock file + depfile handoff in /dev/shm)
#  3. one lazy output: content and size = blob, st_blocks reported (F4);
#     chmod/touch/rename/hard link keep it lazy; every write path makes it
#     real with the right bytes and drops the digest (F2)
#  4. FIFO (Soong's out/.ninja_fifo), state survives a remount (F6),
#     rfsd without --out-store: rfs-exec falls back to materializing
#
# Usage: sudo tests/m4/w1-test.sh   (RFSD_ARGS=--no-passthrough too)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${WORK:-/tmp/rfs-m4-w1}
RFSD=$ROOT/target/release/rfsd
NINJA=$ROOT/third_party/ninja/out/ninja
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
(cd "$ROOT" && cargo build --release -q -p rfsd -p rfs-exec)
[ -x "$NINJA" ] || "$ROOT/scripts/build-ninja.sh" >/dev/null

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok:   $*"; }
MNT=$WORK/mnt
PID=
unmount() {
  if mountpoint -q "$MNT"; then umount "$MNT" || umount -l "$MNT"; fi
  if [ -n "$PID" ]; then wait "$PID" || true; PID=; fi
}
trap unmount EXIT
mount_rfsd() { # upper-name [extra args]
  local up=$1; shift
  "$RFSD" mount --index "$WORK/index" --store "$WORK/store" --upper "$WORK/$up" --mnt "$MNT" \
    --threads 4 ${RFSD_ARGS:-} "$@" 2>>"$WORK/rfsd.log" &
  PID=$!
  for _ in $(seq 100); do mountpoint -q "$MNT" && return 0; sleep 0.05; done
  fail "rfsd did not mount (see $WORK/rfsd.log)"
}
unmount
rm -rf "$WORK"; mkdir -p "$WORK/client/.repo/projects"
G="git -c user.name=t -c user.email=t@t -c init.defaultBranch=main"
g=$WORK/client/.repo/projects/proj.git
$G init -q --bare "$g"
$G --git-dir="$g" --work-tree="$ROOT/tests/m0/proj" add -A
$G --git-dir="$g" --work-tree="$ROOT/tests/m0/proj" commit -q -m init
echo proj > "$WORK/client/.repo/project.list"
echo '<manifest><default revision="main"/><project name="proj" path="proj"/></manifest>' > "$WORK/manifest.xml"
"$RFSD" import --top "$WORK/client" --manifest "$WORK/manifest.xml" --index "$WORK/index" --store "$WORK/store" -j 2 >/dev/null
STORE=$WORK/m0/store   # the action store the exit test fills
UP=$WORK/upper
sh_() { "$RFSD" shell --mnt "$MNT" --uid 0 --gid 0 -- env PATH="$PATH" HOME="$HOME" RFS_LAZY=1 "$@"; }
lazy_in_upper() { python3 -c 'import os,sys; os.getxattr(sys.argv[1], "trusted.rfs.blob", follow_symlinks=False)' "$UP/$1" 2>/dev/null; }

echo "== 1. M0 exit test, out/ in rfsd, lazy replay"
mount_rfsd upper --out-store "$STORE"
sh_ SRC=/rfs/src/proj B=/rfs/src/out/build WORK="$WORK/m0" RFS_TRACER="${RFS_TRACER:-ptrace}" \
  "$ROOT/tests/m0/exit-test.sh"
python3 - "$STORE/log/exec.jsonl" <<'P' || fail "no lazy outputs in the exit test"
import json, sys
lazy = sum(json.loads(l).get("prof", {}).get("lazy", 0) for l in open(sys.argv[1]))
print(f"lazy outputs linked: {lazy}"); assert lazy > 0
P
pass "M0 exit test passes with out/ in rfsd and lazy outputs"

echo "== 2. clean lazy rebuild, empty hash cache"
rm -rf "$STORE/hashindex" "$STORE/hashindex.old" "$STORE/hashcache"
M=$(wc -l < "$STORE/log/exec.jsonl")
sh_ RFS_STORE="$STORE" RFS_ROOT=/rfs/src/proj:/rfs/src/out/build bash -c \
  "rm -rf /rfs/src/out/build && cmake -S /rfs/src/proj -B /rfs/src/out/build -G Ninja -DCMAKE_MAKE_PROGRAM=$NINJA >/dev/null &&
   NINJA_ACTION_WRAPPER=$ROOT/target/release/rfs-exec $NINJA -C /rfs/src/out/build >/dev/null"
tail -n +$((M + 1)) "$STORE/log/exec.jsonl" | python3 -c '
import json, sys
n = hits = lazy = files = oid = by = 0
for l in sys.stdin:
    e = json.loads(l); p = e["prof"]; n += 1; hits += e["result"] == "hit"
    lazy += p.get("lazy", 0); files += p.get("files", 0)
    for k, c in p["verify_hc"].items():
        oid += c.get("oid", 0)
        if k == "out": by += c.get("bytes", 0)
print(f"{hits}/{n} hits, {lazy}/{files} outputs lazy, {oid} checks answered by rfsd, {by} out/ bytes hashed")
assert n > 0 and hits == n and lazy > 0 and by == 0' || fail "lazy rebuild"
APP=$(du -s --apparent-size -B1 "$UP/out/build" | cut -f1); REAL=$(du -s -B1 "$UP/out/build" | cut -f1)
echo "upper out/build: apparent $APP B, on disk $REAL B"
count_lazy() { python3 - "$UP/out/build" <<'P'
import os, sys
n = 0
for d, _, fs in os.walk(sys.argv[1]):
    for f in fs:
        try: os.getxattr(os.path.join(d, f), "trusted.rfs.blob", follow_symlinks=False); n += 1
        except OSError: pass
print(n)
P
}
NL=$(count_lazy)
[ "$NL" -gt 0 ] || fail "no lazy placeholders in the upper layer"
pass "all hits, out/ checks from rfsd xattrs (0 bytes hashed), $NL lazy placeholders"

echo "== 2b. Ninja patch 0002: lock file and replayed depfiles off out/"
# deps per target, order-independent (the log is in build order)
depsof() { sh_ bash -c "$NINJA -C /rfs/src/out/build -t deps" | sed 's/, deps mtime [0-9]*//' |
  python3 -c 'import sys; print("\n".join(sorted(b.strip() for b in sys.stdin.read().split("\n\n") if b.strip())))'; }
D0=$(depsof); [ -n "$D0" ] || fail "no deps recorded"
HD=/dev/shm/rfs-w1-handoff; LD=/dev/shm/rfs-w1-lock; LK=$LD/.ninja_lock
rm -rf "$HD" "$LD"; mkdir -p "$HD" "$LD"; touch -d @1 "$LD"   # Ninja deletes the lock at exit; the dir mtime shows it was there
M=$(wc -l < "$STORE/log/exec.jsonl")
sh_ RFS_STORE="$STORE" RFS_ROOT=/rfs/src/proj:/rfs/src/out/build bash -c \
  "rm -rf /rfs/src/out/build && cmake -S /rfs/src/proj -B /rfs/src/out/build -G Ninja -DCMAKE_MAKE_PROGRAM=$NINJA >/dev/null &&
   rm -f /rfs/src/out/build/.ninja_lock &&
   NINJA_LOCK_FILE=$LK NINJA_DEPFILE_DIR=$HD NINJA_ACTION_WRAPPER=$ROOT/target/release/rfs-exec $NINJA -C /rfs/src/out/build >/dev/null"
tail -n +$((M + 1)) "$STORE/log/exec.jsonl" | python3 -c '
import json, sys
es = [json.loads(l) for l in sys.stdin]
h = sum(e["prof"].get("handoff", 0) for e in es); print(f"{h} depfiles handed over")
assert es and all(e["result"] == "hit" for e in es) and h > 0' || fail "handoff rebuild"
[ "$(stat -c %Y "$LD")" != 1 ] && [ ! -e "$MNT/out/build/.ninja_lock" ] || fail "lock file not moved"
[ -z "$(ls -A "$HD")" ] || fail "handoff dir not emptied: $(ls "$HD")"
find "$MNT/out/build" -name '*.d' | grep -q . && fail "depfile left in out/: $(find "$MNT/out/build" -name '*.d')"
D1=$(depsof); [ "$D1" = "$D0" ] || { diff <(echo "$D0") <(echo "$D1") >&2; fail "deps differ with handoff"; }
sh_ bash -c "$NINJA -C /rfs/src/out/build" | grep -q "no work to do" || fail "rebuild after handoff not a no-op"
rm -rf "$HD" "$LD"
pass "NINJA_LOCK_FILE and NINJA_DEPFILE_DIR: all hits, same deps, no-op after, nothing left in out/"

echo "== 3. one lazy output"
O=$(cd "$UP" && find out/build -name '*.o' -size +0 | head -1)
[ -n "$O" ] && lazy_in_upper "$O" || fail "no lazy .o"
F=$MNT/$O
xhex() { python3 -c 'import os,sys; print(os.getxattr(sys.argv[1], "user.rfs.blake3").hex())' "$1"; }
H=$(xhex "$F"); BLOB=$STORE/cas/${H:0:2}/${H:2}
cmp -s "$F" "$BLOB" || fail "lazy content differs from its blob"
[ "$(stat -c %s "$F")" = "$(stat -c %s "$BLOB")" ] || fail "lazy size"
[ "$(stat -c %b "$F")" -gt 0 ] || fail "st_blocks 0 on a lazy file (F4)"
[ "$(du -B1 "$UP/$O" | cut -f1)" = 0 ] || fail "placeholder has data blocks"
# utimensat by path (touch(1) opens for write first, which realizes).
chmod 640 "$F"; python3 -c 'import os,sys; os.utime(sys.argv[1], (978307200, 978307200))' "$F"; mv "$F" "$F.mv"; mv "$F.mv" "$F"; ln "$F" "$F.hl"
lazy_in_upper "$O" && [ "$(stat -c %a "$F")" = 640 ] && [ "$(stat -c %Y "$F")" = 978307200 ] \
  && [ "$(stat -c %h "$F")" = 2 ] && cmp -s "$F.hl" "$BLOB" || fail "chmod/touch/rename/link must keep it lazy"
pass "content = blob, st_blocks reported, 0 blocks in upper; chmod/utimes/rename/hard link keep it lazy"
# Write paths (F2): each on a fresh lazy copy; afterwards real, right bytes,
# no digest, and the hard-linked case keeps the link shared.
fresh() { sh_ python3 - "$1" "$H" "$STORE" <<'P'
import os, sys, ctypes
dest, h, store = sys.argv[1], sys.argv[2], sys.argv[3]
if os.path.lexists(dest): os.unlink(dest)
tmp = dest + ".t"
os.mknod(tmp, 0o100644)
os.setxattr(tmp, "user.rfs.link", bytes.fromhex(h))
os.rename(tmp, dest)
P
}
check_real() { # path expected-file what
  python3 -c 'import os,sys
try: os.getxattr(sys.argv[1], "user.rfs.blake3"); sys.exit(1)
except OSError: pass' "$1" || fail "$3: still answers the blob digest"
  cmp -s "$1" "$2" || fail "$3: wrong content"
  ! lazy_in_upper "${1#$MNT/}" || fail "$3: placeholder still lazy"
}
L=out/w.o; E=$WORK/expect
fresh "/rfs/src/$L"; lazy_in_upper "$L" || fail "link protocol"
{ cat "$BLOB"; echo tail; } > "$E"; echo tail >> "$MNT/$L"; check_real "$MNT/$L" "$E" "append (O_APPEND)"
fresh "/rfs/src/$L"; echo x > "$E"; echo x > "$MNT/$L"; check_real "$MNT/$L" "$E" "O_TRUNC write"
fresh "/rfs/src/$L"; : > "$E"; truncate -s 0 "$MNT/$L"; check_real "$MNT/$L" "$E" "truncate(path)"
fresh "/rfs/src/$L"; head -c 10 "$BLOB" > "$E"; truncate -s 10 "$MNT/$L"; check_real "$MNT/$L" "$E" "truncate to 10"
fresh "/rfs/src/$L"; python3 -c 'import sys; d=bytearray(open(sys.argv[1],"rb").read()); d[0:3]=b"XYZ"; open(sys.argv[2],"wb").write(d)' "$BLOB" "$E"
python3 -c 'import sys; f=open(sys.argv[1],"r+b"); f.write(b"XYZ"); f.close()' "$MNT/$L"; check_real "$MNT/$L" "$E" "O_RDWR write"
fresh "/rfs/src/$L"; python3 -c 'import sys,mmap; f=open(sys.argv[1],"r+b"); m=mmap.mmap(f.fileno(),0); m[0:3]=b"XYZ"; m.flush(); m.close(); f.close()' "$MNT/$L"
check_real "$MNT/$L" "$E" "mmap write"
printf XYZ > "$MNT/out/xyz"; fresh "/rfs/src/$L"; python3 -c 'import sys,os
s=os.open(sys.argv[1],os.O_RDONLY); d=os.open(sys.argv[2],os.O_WRONLY)
assert os.copy_file_range(s, d, 3) == 3; os.close(s); os.close(d)' "$MNT/out/xyz" "$MNT/$L"
check_real "$MNT/$L" "$E" "copy_file_range into it"
{ cat "$BLOB"; echo hl; } > "$E"; echo hl >> "$F.hl"
check_real "$F.hl" "$E" "append via hard link"; cmp -s "$F" "$E" || fail "hard link not shared after realize"
[ "$(stat -c %h "$F")" = 2 ] || fail "hard link count after realize"
python3 -c 'import os,sys,errno
try: os.setxattr(sys.argv[1], "user.rfs.link", bytes(32)); sys.exit(1)
except OSError as e: sys.exit(e.errno not in (errno.EPERM, errno.ENOENT))' "$F" || fail "link onto a non-empty file must fail"
pass "append, O_TRUNC, truncate, O_RDWR, mmap, copy_file_range, write via hard link: real file, right bytes, no digest"
# F3: upper file attrs are cached by the kernel; every change must show.
key() { stat -c '%s %.9Y %.9Z %h' "$1"; }
fresh "/rfs/src/out/f3.o"; [ "$(stat -c %s "$MNT/out/f3.o")" = "$(stat -c %s "$BLOB")" ] || fail "F3: size after lazy link"
printf 'abcdefgh' > "$MNT/out/f3.txt"; K0=$(key "$MNT/out/f3.txt"); sleep 0.05
python3 -c 'import sys,mmap; f=open(sys.argv[1],"r+b"); m=mmap.mmap(f.fileno(),0); m[0:3]=b"XYZ"; m.flush(); m.close(); f.close()' "$MNT/out/f3.txt"
[ "$(key "$MNT/out/f3.txt")" != "$K0" ] && [ "$(cat "$MNT/out/f3.txt")" = XYZdefgh ] || fail "F3: mmap write not visible in stat"
K0=$(key "$MNT/out/f3.txt"); sleep 0.05; printf 'Q' | dd of="$MNT/out/f3.txt" bs=1 seek=7 conv=notrunc status=none
[ "$(key "$MNT/out/f3.txt")" != "$K0" ] || fail "F3: write not visible in stat"
K0=$(key "$MNT/out/f3.txt"); sleep 0.05
python3 -c 'import sys,mmap,os,time; f=open(sys.argv[1],"r+b"); m=mmap.mmap(f.fileno(),0); f.close(); time.sleep(0.05); m[0:1]=b"W"; m.flush(); m.close()' "$MNT/out/f3.txt"
[ "$(key "$MNT/out/f3.txt")" != "$K0" ] && [ "$(head -c1 "$MNT/out/f3.txt")" = W ] || fail "F3: write through an mmap kept after close not visible"
ln "$MNT/out/f3.txt" "$MNT/out/f3.hl"; [ "$(stat -c %h "$MNT/out/f3.txt")" = 2 ] || fail "F3: nlink after ln"
echo more >> "$MNT/out/f3.hl"; [ "$(stat -c %s "$MNT/out/f3.txt")" = "$(stat -c %s "$MNT/out/f3.hl")" ] || fail "F3: size via other hard link"
rm "$MNT/out/f3.hl"; [ "$(stat -c %h "$MNT/out/f3.txt")" = 1 ] || fail "F3: nlink after unlink"
pass "F3: attr cache shows lazy link size, write, mmap write (also after close), hard link changes"

# Backing cache: rfsd keeps passthrough backings registered after the last
# close, keyed by what they read. Every way a name gets new content must
# be seen by the next read, also by a reader that opened before.
B=$MNT/out/bc.txt; printf 'one' > "$B"; cat "$B" >/dev/null; cat "$B" >/dev/null
printf 'two!' > "$B.n"; mv "$B.n" "$B"; [ "$(cat "$B")" = 'two!' ] || fail "backing cache: rename over"
rm "$B"; printf 'three' > "$B"; [ "$(cat "$B")" = three ] || fail "backing cache: unlink + create"
printf 'four' > "$B"; [ "$(cat "$B")" = four ] || fail "backing cache: O_TRUNC rewrite"
fresh /rfs/src/out/bc.txt; cmp -s "$B" "$BLOB" || fail "backing cache: lazy link over a cached real file"
printf 'five' > "$B"; [ "$(cat "$B")" = five ] || fail "backing cache: realize after a cached blob read"
fresh /rfs/src/out/bc.txt; cat "$B" >/dev/null; ln "$B" "$B.hl"; echo six >> "$B.hl"
cmp -s "$B" "$B.hl" && [ "$(tail -c4 "$B")" = "six" ] || fail "backing cache: in-place realize via hard link"
python3 - "$B" <<'P' || fail "backing cache: reader open across a rewrite"
import os, sys
p = sys.argv[1]
with open(p, "w") as f: f.write("seven")
r = open(p, "rb"); assert r.read() == b"seven"
with open(p, "r+") as f: f.write("EIGHT")
r.seek(0); assert r.read() == b"EIGHT", "same inode, shared backing"
r.close()
P
rm -f "$B" "$B.hl"
pass "backing cache: rename over, unlink+create, O_TRUNC, lazy link, realize, hard link, open reader all see new content"

echo "== 4. FIFO, remount, fallback"
mkfifo "$MNT/out/.ninja_fifo"; [ -p "$MNT/out/.ninja_fifo" ] || fail mkfifo
(echo through > "$MNT/out/.ninja_fifo" &) ; [ "$(cat "$MNT/out/.ninja_fifo")" = through ] || fail "fifo i/o"
NL=$(count_lazy); SUM=$(cd "$MNT/out/build" && find . -type f -print0 | sort -z | xargs -0 sha256sum)
unmount; mount_rfsd upper --out-store "$STORE"
[ "$SUM" = "$(cd "$MNT/out/build" && find . -type f -print0 | sort -z | xargs -0 sha256sum)" ] || fail "content changed across remount"
[ "$NL" -gt 0 ] && [ "$(count_lazy)" = "$NL" ] || fail "lazy state lost across remount"
[ ! -e "$MNT/.rfs-work" ] && ! ls -a "$MNT" | grep -q rfs-work || fail "work dir visible"
unmount; mount_rfsd upper-nostore
M=$(wc -l < "$STORE/log/exec.jsonl")
sh_ RFS_STORE="$STORE" RFS_ROOT=/rfs/src/proj:/rfs/src/out/build bash -c \
  "cmake -S /rfs/src/proj -B /rfs/src/out/build -G Ninja -DCMAKE_MAKE_PROGRAM=$NINJA >/dev/null &&
   NINJA_ACTION_WRAPPER=$ROOT/target/release/rfs-exec $NINJA -C /rfs/src/out/build >/dev/null"
tail -n +$((M + 1)) "$STORE/log/exec.jsonl" | python3 -c '
import json, sys
es = [json.loads(l) for l in sys.stdin]
# A fresh upper has the original sources (edits by the exit test are in the
# other upper), so main.c.o and demo may miss; hits must not be lazy.
hits = [e for e in es if e["result"] == "hit"]
assert len(hits) >= 5 and sum(e["prof"]["lazy"] for e in hits) == 0' \
  || fail "fallback when rfsd cannot see the blobs"
pass "FIFO works, lazy files survive a remount, work dir hidden, fallback to materializing"
echo "PASS: M4 W1"
