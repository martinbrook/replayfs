#!/bin/bash
# M3 V1 (docs/m3-design.md): rfsd virtual checkout of a synthetic repo
# client, no AOSP needed. Runs as root (FUSE passthrough, mount namespace).
#
#  1. import a 3-project client (nested project, copyfile, linkfile,
#     symlink, exec bit, .gitattributes eol=crlf and ident) -> tree and
#     content identical to a `git clone` checkout of each project
#  2. user.rfs.blake3 answers without storing the blob, and names the CAS
#     blob an open later fetches (design E1)
#  3. upper layer: append, unlink, rename, mkdir, rmdir + recreate (opaque),
#     chmod, truncate; directory mtime moves (E5); edited files lose the
#     xattr (E2); state survives a remount; every change is logged
#  4. --strict-ro refuses writes with EROFS and logs them
#  5. the M0 exit test, run in `rfsd shell` on the checkout at /rfs/src
#     (records and replays bit-identical; source edits go to the upper layer;
#     unchanged-source checks answered from OIDs)
#
# Usage: sudo tests/m3/v1-test.sh   (RFS_TRACER=ptrace|ebpf|dual for step 5;
#        RFSD_ARGS=--no-passthrough tests the daemon read/write path, which
#        is what kernels before 6.9 get)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${WORK:-/tmp/rfs-m3-v1}
RFSD=$ROOT/target/release/rfsd
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
(cd "$ROOT" && cargo build --release -q -p rfsd -p rfs-exec)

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
rm -rf "$WORK"; mkdir -p "$WORK"

echo "== 1. synthetic client, import, tree vs git archive"
C=$WORK/client
G="git -c user.name=t -c user.email=t@t -c init.defaultBranch=main"
mkproj() { # path source-dir
  local g=$C/.repo/projects/$1.git
  $G init -q --bare "$g"
  $G --git-dir="$g" --work-tree="$2" add -A
  $G --git-dir="$g" --work-tree="$2" commit -q -m init
  echo "$1" >> "$C/.repo/project.list"
}
mkdir -p "$C/.repo/projects" "$WORK/s/lib/dir" "$WORK/s/nested"
cp -r "$ROOT/tests/m0/proj" "$WORK/s/proj"
echo alpha > "$WORK/s/lib/a.txt"; echo bee > "$WORK/s/lib/dir/b.txt"; echo sea > "$WORK/s/lib/dir/c.txt"
printf '#!/bin/sh\necho run\n' > "$WORK/s/lib/run.sh"; chmod +x "$WORK/s/lib/run.sh"
ln -s a.txt "$WORK/s/lib/link"
head -c 3000000 /dev/urandom > "$WORK/s/lib/big.bin"
echo n > "$WORK/s/nested/n.txt"
# Checkout conversions (V2 found 617 eol=crlf files in AOSP 16).
printf '*.bat eol=crlf\n*.id ident\n*.txt text=auto\n' > "$WORK/s/lib/.gitattributes"
printf 'echo one\necho two\n' > "$WORK/s/lib/dir/w.bat"
printf 'rev $Id$ end\n' > "$WORK/s/lib/v.id"
mkproj proj "$WORK/s/proj"; mkproj extra/lib "$WORK/s/lib"; mkproj extra/lib/nested "$WORK/s/nested"
cat > "$WORK/manifest.xml" <<X
<manifest><default revision="main"/>
  <project name="m0/proj" path="proj"/>
  <project name="extra/lib" path="extra/lib">
    <copyfile src="a.txt" dest="COPIED"/>
    <linkfile src="dir" dest="links/dir"/>
  </project>
  <project name="extra/nested" path="extra/lib/nested"/>
  <project name="not/synced" path="not/synced"/>
</manifest>
X
"$RFSD" import --top "$C" --manifest "$WORK/manifest.xml" --index "$WORK/index" --store "$WORK/store" -j 4
REF=$WORK/ref   # what repo sync would check out: real git checkouts
for p in proj extra/lib extra/lib/nested; do
  mkdir -p "$REF/$p"; (umask 022; git -c core.autocrlf=false clone -q "$C/.repo/projects/$p.git" "$REF/$p")
done
cp "$REF/extra/lib/a.txt" "$REF/COPIED"; chmod a-w "$REF/COPIED"
mkdir -p "$REF/links"; ln -s ../extra/lib/dir "$REF/links/dir"; mkdir "$REF/out"
grep -q $'\r' "$REF/extra/lib/dir/w.bat" || fail "test setup: git did not convert w.bat"
mount_rfsd upper --uid 4242 --gid 4243
listing() { (cd "$1" && find . \( -name .git -o -name .repo \) -prune -o -printf '%P %y %l\n' | sort
             cd "$1" && find . \( -name .git -o -name .repo \) -prune -o -type f -printf '%P %s %m\n' | sort); }
diff <(listing "$REF") <(listing "$MNT") || fail "tree differs from a git checkout"
[ "$(readlink "$MNT/proj/.git")" = "$C/.repo/projects/proj.git" ] || fail ".git symlink"
[ "$(readlink "$MNT/.repo")" = "$C/.repo" ] || fail ".repo symlink"
pass "tree identical to git checkouts ($(listing "$MNT" | wc -l) lines, incl. eol=crlf, ident, read-only copyfile)"
# Listing cache: a re-import reuses unchanged projects and gives the same index.
same_index() { python3 - "$1" "$2" <<'P'
import sys
def norm(f):
    # Blank the import time: header bytes 24..32 and (RFSIDX03, M5) the
    # mtime table, whose slot 0 is the import time.
    a = bytearray(open(f, "rb").read())
    a[24:32] = bytes(8)
    if a[:8] == b"RFSIDX03":
        off, n = int.from_bytes(a[64:72], "little"), int.from_bytes(a[72:80], "little")
        a[off:off + 8 * n] = bytes(8 * n)
    return bytes(a)
sys.exit(0 if norm(sys.argv[1]) == norm(sys.argv[2]) else 1)
P
}
imp() { "$RFSD" import --top "$C" --manifest "$WORK/manifest.xml" --store "$WORK/store" -j 4 --index "$@"; }
imp "$WORK/index.b" | grep -q '3 unchanged from the listing cache' || fail "re-import did not use the listing cache"
same_index "$WORK/index" "$WORK/index.b" || fail "cached re-import differs"
imp "$WORK/index.c" --no-cache | grep -q '0 unchanged' || fail "--no-cache"
same_index "$WORK/index" "$WORK/index.c" || fail "uncached re-import differs"
mkdir -p "$WORK/s2"; echo new > "$WORK/s2/m.txt"; cp "$WORK/s/nested/n.txt" "$WORK/s2/"
g=$C/.repo/projects/extra/lib/nested.git
$G --git-dir="$g" --work-tree="$WORK/s2" add -A; $G --git-dir="$g" --work-tree="$WORK/s2" commit -q -m two
imp "$WORK/index.d" | grep -q '2 unchanged' || fail "moved project not relisted"
imp "$WORK/index.e" --no-cache >/dev/null
same_index "$WORK/index.d" "$WORK/index.e" || fail "cached import after a commit differs from an uncached one"
$G --git-dir="$g" update-ref refs/heads/main HEAD~1
pass "listing cache: re-import reuses unchanged projects, same index as without it"

echo "== 2. OID hash xattr"
xhex() { python3 -c 'import os,sys; print(os.getxattr(sys.argv[1], "user.rfs.blake3").hex())' "$1"; }
H=$(xhex "$MNT/extra/lib/dir/c.txt")
[ ! -e "$WORK/store/cas/${H:0:2}/${H:2}" ] || fail "xattr stored the blob"
[ "$(cat "$MNT/extra/lib/dir/c.txt")" = sea ] || fail "content"
cmp -s "$WORK/store/cas/${H:0:2}/${H:2}" "$REF/extra/lib/dir/c.txt" || fail "xattr hash does not name the served blob"
[ "$(stat -c %u:%g "$MNT")" = 4242:4243 ] || fail "checkout top not owned by --uid/--gid"
for f in "$WORK/store" "$WORK/store/gitbridge" "$WORK/store/cas" "$WORK/store/cas/${H:0:2}" "$WORK/store/cas/${H:0:2}/${H:2}"; do
  [ "$(stat -c %u:%g "$f")" = 4242:4243 ] || fail "store file not owned by --uid/--gid: $f"
done
python3 -c 'import os,sys; assert os.listxattr(sys.argv[1]) == []' "$MNT/extra/lib/a.txt" || fail "xattr listed"
cmp -s "$MNT/extra/lib/big.bin" "$REF/extra/lib/big.bin" || fail "big blob"
H=$(xhex "$MNT/extra/lib/dir/w.bat")
cmp -s "$WORK/store/cas/${H:0:2}/${H:2}" "$REF/extra/lib/dir/w.bat" || fail "xattr of a converted file must name its checked-out bytes"
pass "user.rfs.blake3 = BLAKE3 of the served blob, computed without storing it; not listed"
(cd "$REF" && find . \( -name .git -o -name .repo \) -prune -o -type f -print0 | sort -z | xargs -0 sha256sum) > "$WORK/ref.sha"
(cd "$MNT" && find . \( -name .git -o -name .repo \) -prune -o -type f -print0 | sort -z | xargs -0 sha256sum) > "$WORK/mnt.sha"
diff "$WORK/ref.sha" "$WORK/mnt.sha" || fail "content differs from a git checkout"
pass "content of every file identical to the git checkouts (eol=crlf and ident converted)"

echo "== 3. upper layer"
B0=$(stat -c %Y "$MNT/extra/lib")
sleep 1.1
echo more >> "$MNT/extra/lib/a.txt"
[ "$(cat "$MNT/extra/lib/a.txt")" = "$(printf 'alpha\nmore')" ] || fail "append"
[ "$(cat "$REF/extra/lib/a.txt")" = alpha ] || fail "append leaked into the source"
python3 -c 'import os,sys
try: os.getxattr(sys.argv[1], "user.rfs.blake3"); sys.exit(1)
except OSError: pass' "$MNT/extra/lib/a.txt" || fail "edited file still has the base hash"
rm "$MNT/extra/lib/dir/b.txt"
[ ! -e "$MNT/extra/lib/dir/b.txt" ] && [ "$(ls "$MNT/extra/lib/dir" | tr '\n' ' ')" = "c.txt w.bat " ] || fail "unlink"
mv "$MNT/extra/lib/run.sh" "$MNT/extra/lib/run2.sh"
[ ! -e "$MNT/extra/lib/run.sh" ] && [ "$("$MNT/extra/lib/run2.sh")" = run ] || fail "rename"
mkdir "$MNT/extra/new"; echo x > "$MNT/extra/new/f"; [ "$(cat "$MNT/extra/new/f")" = x ] || fail "mkdir/create"
mv "$MNT/extra/new" "$MNT/extra/new2"; [ "$(cat "$MNT/extra/new2/f")" = x ] || fail "rename new dir"
rmdir "$MNT/proj" 2>/dev/null && fail "rmdir of a non-empty dir"
python3 -c 'import os,sys,errno
try: os.rename(sys.argv[1], sys.argv[1] + "2"); sys.exit(1)
except OSError as e: sys.exit(e.errno != errno.EXDEV)' "$MNT/proj" || fail "base dir rename must be EXDEV"
rm -r "$MNT/extra/lib/nested"; mkdir "$MNT/extra/lib/nested"
[ -z "$(ls -A "$MNT/extra/lib/nested")" ] || fail "recreated dir must be empty (opaque)"
chmod 600 "$MNT/proj/VERSION"; [ "$(stat -c %a "$MNT/proj/VERSION")" = 600 ] || fail chmod
truncate -s 0 "$MNT/COPIED"; [ ! -s "$MNT/COPIED" ] || fail truncate
ln -s new2/f "$MNT/extra/sl"; [ "$(cat "$MNT/extra/sl")" = x ] || fail symlink
[ "$(stat -c %Y "$MNT/extra/lib")" -gt "$B0" ] || fail "directory mtime did not move (E5)"
BEFORE=$(listing "$MNT"; cat "$MNT/extra/lib/a.txt")
unmount; mount_rfsd upper
[ "$BEFORE" = "$(listing "$MNT"; cat "$MNT/extra/lib/a.txt")" ] || fail "state lost across remount"
for op in copy_up unlink rename mkdir rmdir create setattr symlink; do
  grep -q "\"op\":\"$op\"" "$WORK/upper.state/changes.jsonl" || fail "no $op in changes.jsonl"
done
pass "copy-up, unlink, rename, mkdir, opaque rmdir+mkdir, chmod, truncate, symlink; dir mtime; remount; logged"
unmount

echo "== 4. --strict-ro"
mount_rfsd upper-ro --strict-ro
touch "$MNT/proj/VERSION" 2>"$WORK/ro.err" && fail "strict-ro allowed a write"
grep -q "Read-only file system" "$WORK/ro.err" || fail "expected EROFS: $(cat "$WORK/ro.err")"
grep -q '"op":"refused:' "$WORK/upper-ro.state/changes.jsonl" || fail "refusal not logged"
pass "writes refused with EROFS and logged"
unmount

echo "== 5. M0 exit test at /rfs/src (RFS_TRACER=${RFS_TRACER:-ptrace})"
mount_rfsd upper-m0
"$RFSD" shell --mnt "$MNT" --out "$WORK/out" --uid 0 --gid 0 -- env SRC=/rfs/src/proj B=/rfs/src/out/build \
  WORK="$WORK/m0" PATH="$PATH" HOME="$HOME" RFS_TRACER="${RFS_TRACER:-ptrace}" "$ROOT/tests/m0/exit-test.sh"
# Input checks of unchanged sources come from OIDs: with the hash cache
# emptied, a clean rebuild must replay everything without reading sources.
rm -rf "$WORK/m0/store/hashindex" "$WORK/m0/store/hashindex.old" "$WORK/m0/store/hashcache"
M=$(wc -l < "$WORK/m0/store/log/exec.jsonl")
"$RFSD" shell --mnt "$MNT" --out "$WORK/out" --uid 0 --gid 0 -- env PATH="$PATH" RFS_STORE="$WORK/m0/store" \
  RFS_ROOT=/rfs/src/proj:/rfs/src/out/build \
  bash -c "rm -rf /rfs/src/out/build && cmake -S /rfs/src/proj -B /rfs/src/out/build -G Ninja \
    -DCMAKE_MAKE_PROGRAM=$ROOT/third_party/ninja/out/ninja >/dev/null &&
    NINJA_ACTION_WRAPPER=$ROOT/target/release/rfs-exec $ROOT/third_party/ninja/out/ninja -C /rfs/src/out/build >/dev/null"
tail -n +$((M + 1)) "$WORK/m0/store/log/exec.jsonl" | python3 -c '
import json, sys
n = hits = oid = srcbytes = 0
for l in sys.stdin:
    e = json.loads(l); n += 1; hits += e["result"] == "hit"
    for c in [e["prof"]["key0_hc"], *e["prof"]["verify_hc"].values()]:
        oid += c.get("oid", 0)
print(f"clean rebuild, empty hash cache: {hits}/{n} hits, {oid} source checks answered from OIDs")
assert n > 0 and hits == n and oid > 0' || fail "OID-answered rebuild"
grep -q '"path":"proj/include/config.h"' "$WORK/upper-m0.state/changes.jsonl" || fail "header edit not in the upper layer"
[ -z "$(ls -A "$WORK/upper-m0/out" 2>/dev/null)" ] || fail "out/ writes leaked into the upper layer"
pass "M0 exit test passes on the virtual checkout"
echo "PASS: M3 V1"
