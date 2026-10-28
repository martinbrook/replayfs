#!/bin/bash
# M1: JVM actions are cacheable under rfs-exec, and real network use is not.
#
#  1. javac, record            -> miss (recorded), no uncacheable reasons
#  2. javac again while other JVMs churn /tmp/hsperfdata_<user> -> hit,
#                                 output bit-identical
#  3. IP socket created, never used -> cacheable
#  4. connect / sendto / listen / netlink / SIOC* ioctl -> uncacheable
#  5. declared output absent before and after the action -> cacheable, replay
#     leaves it absent; existing and left alone (restat) -> uncacheable
#  6. sbox-style: copy a tool's files into a temp dir, read one through
#     `bin/../lib`, delete the dir -> recorded, and hits on rerun
#  7. scratch dirs: stat a self-made dir through `d/..`; work under a scratch
#     root that existed at record time but not at replay -> hit
#  8. write-if-changed output (`cmp -s new old || mv`), old copy already
#     equal -> cacheable, and hits again with the same old content
#  9. stat of a device node -> cacheable
# 10. undeclared file probed then created whole (rustc's .d.raw), absent at
#     record and present at replay -> hit; appended to instead -> miss
# 11. files that appear under a directory the action renames into place, then
#     read (genrule `mv temp/absl include/`) -> hit on rerun
# 12. undeclared scratch dir the action wipes and recreates (zipsync's
#     aapt2/reszip/<name>.flata), absent at record and left over at replay
#     -> hit. A stale file inside a dir the action made is also a hit: the
#     listing of a self-made dir is not an input, so replay gives the
#     clean-build result (docs/decisions.md C8)
# 13. `ln -sf` of a symlink to a directory outside the tree (microdroid's
#     system/d -> /sys/kernel/debug; replacing a link renames it into
#     place, like toybox ln does): captured as a link, target not listed
#     -> cacheable, and hits on rerun
# 14. output the action leaves unreadable (chmod 000; skipped as root) ->
#     the action still succeeds, record is uncacheable
#
#   JAVA_HOME  JDK to use (default: javac on PATH; on AOSP use prebuilts/jdk/jdk21/linux-x86)
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
RFS_EXEC=$ROOT/target/release/rfs-exec
(cd "$ROOT" && cargo build --release -q -p rfs-exec) || exit 2
W=$(mktemp -d "${TMPDIR:-/tmp}/rfs-jvm.XXXXXX")
trap 'rm -rf "$W"' EXIT
mkdir -p "$W/src" "$W/out"
echo 'public class A { public static void main(String[] a) { System.out.println("hi"); } }' > "$W/src/A.java"
BIN=${JAVA_HOME:+$JAVA_HOME/bin/}
# An AOSP JDK lives in the tree (prebuilts/jdk), so it is a tree root here.
export RFS_STORE=$W/store RFS_ROOT=$W${JAVA_HOME:+:$JAVA_HOME} PATH=${JAVA_HOME:+$JAVA_HOME/bin:}/usr/bin:/bin
FAILS=0
check() { # check NAME WANT: last log line's result
  local got
  got=$(tail -1 "$RFS_STORE/log/exec.jsonl" | python3 -I -c 'import json,sys; e=json.load(sys.stdin); print(e["result"], *e.get("uncacheable") or [])')
  if [ "${got%% *}" = "$2" ]; then echo "ok:   $1: $got"; else echo "FAIL: $1: want $2, got $got"; FAILS=$((FAILS + 1)); fi
}
run() { (cd "$W" && "$RFS_EXEC" --out "$W/out/A.class" -- /bin/sh -c "$1") > /dev/null; }
py() { (cd "$W" && "$RFS_EXEC" -- /bin/sh -c "python3 -I -c '$1'") > /dev/null 2>&1; }

run "${BIN}javac -d out src/A.java"; check "javac record" miss
h1=$(sha256sum < "$W/out/A.class"); rm "$W/out/A.class"
for _ in 1 2 3; do "${BIN}java" -XX:+UsePerfData -cp "$W/src" -version > /dev/null 2>&1 & done
run "${BIN}javac -d out src/A.java"; check "javac replay with concurrent JVMs" hit
wait
[ "$h1" = "$(sha256sum < "$W/out/A.class")" ] && echo "ok:   replayed A.class bit-identical" || { echo "FAIL: A.class differs"; FAILS=$((FAILS + 1)); }

py 'import socket; socket.socket(socket.AF_INET).close()'; check "unused IP socket" miss
py 'import socket
s = socket.socket()
try: s.connect(("127.0.0.1", 9))
except OSError: pass'; check "connect" uncacheable
py 'import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("127.0.0.1", 9))'; check "sendto" uncacheable
py 'import socket; socket.socket().listen()'; check "listen" uncacheable
py 'import socket; socket.if_nameindex()'; check "netlink" uncacheable
py 'import socket, fcntl
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try: fcntl.ioctl(s.fileno(), 0x8915, b"lo" + bytes(254))
except OSError: pass'; check "SIOCGIFADDR ioctl" uncacheable

opt() { (cd "$W" && "$RFS_EXEC" --out "$W/out/B" --out "$W/out/opt" -- /bin/sh -c 'echo b > out/B'); }
opt; check "declared output never written" miss
rm -f "$W/out/B"; opt; check "  replay" hit
[ -e "$W/out/opt" ] && { echo "FAIL: replay created out/opt"; FAILS=$((FAILS + 1)); }
echo stale > "$W/out/opt"; (cd "$W" && "$RFS_EXEC" --out "$W/out/B" --out "$W/out/opt" -- /bin/sh -c 'echo b2 > out/B')
check "declared output left as it was" uncacheable

sbox() { (cd "$W" && "$RFS_EXEC" --out "$W/out/S" -- /bin/sh -c 'mkdir -p t/bin t/lib && cp src/A.java t/lib/x && cat t/bin/../lib/x > out/S && rm -r t'); }
sbox; check "sbox-style self-written read via .." miss
sbox; check "  rerun" hit

dd() { (cd "$W" && "$RFS_EXEC" --out "$W/out/D" -- /bin/sh -c 'mkdir -p t/a/b && test -d t/a/b/.. && echo d > out/D && rm -r t'); }
dd; check "self-made dir read via d/.." miss
dd; check "  rerun" hit
root() { (cd "$W" && "$RFS_EXEC" --out "$W/out/R" -- /bin/sh -c 'mkdir -p T/sbox/h1 && echo r > T/sbox/h1/x && cp T/sbox/h1/x out/R && rm -r T/sbox/h1'); }
mkdir -p "$W/T/sbox"; root; check "scratch root present at record" miss
rm -rf "$W/T"; root; check "  absent at replay" hit

wic() { (cd "$W" && "$RFS_EXEC" --out "$W/out/C" -- /bin/sh -c 'echo c > out/C.tmp && if ! cmp -s out/C.tmp out/C; then mv out/C.tmp out/C; fi'); }
echo c > "$W/out/C"; wic; check "write-if-changed, old copy equal" miss
wic; check "  rerun" hit
rm "$W/out/C"; wic; check "  clean (no old copy)" miss
(cd "$W" && "$RFS_EXEC" -- /bin/sh -c 'test -e /dev/rfs-no-such-dev; test -c /dev/tty0; true'); check "stat of device nodes" miss

draw() { (cd "$W" && "$RFS_EXEC" --out "$W/out/E" -- /bin/sh -c 'rm -f out/E.d.raw; echo e > out/E.d.raw; cp out/E.d.raw out/E'); }
rm -f "$W/out/E.d.raw"; draw; check "undeclared file created whole" miss
rm -f "$W/out/E"; draw; check "  present at replay" hit
app() { (cd "$W" && "$RFS_EXEC" --out "$W/out/G" -- /bin/sh -c 'echo g >> out/G.log; cp out/G.log out/G'); }
rm -f "$W/out/G.log"; app; check "undeclared file appended to" miss
rm -f "$W/out/G"; app; check "  present at replay: must rerun" miss

mvd() { (cd "$W" && "$RFS_EXEC" --out "$W/out/M" -- /bin/sh -c 'mkdir -p sb/tmp/a sb/inc && cp src/A.java sb/tmp/a/x.h && mv sb/tmp/a sb/inc/ && cat sb/inc/a/x.h > out/M && rm -rf sb'); }
mvd; check "file under a renamed dir" miss
mvd; check "  rerun" hit

scr() { (cd "$W" && "$RFS_EXEC" --out "$W/out/N" -- /bin/sh -c 'test -d out/scr; rm -rf out/scr; mkdir out/scr; ls out/scr > out/N'); }
rm -rf "$W/out/scr"; scr; check "scratch dir made by the action" miss
rm -f "$W/out/N"; scr; check "  left over at replay" hit
scrl() { (cd "$W" && "$RFS_EXEC" --out "$W/out/L" -- /bin/sh -c 'mkdir -p out/scl; ls out/scl > out/L'); }
rm -rf "$W/out/scl"; scrl; check "listed scratch dir" miss
echo x > "$W/out/scl/stale"; rm -f "$W/out/L"; scrl; check "  stale file in it at replay (clean-build result)" hit
[ -s "$W/out/L" ] && { echo "FAIL: replayed out/L lists the stale file"; FAILS=$((FAILS + 1)); }

lnk() { (cd "$W" && "$RFS_EXEC" --out "$W/out/K" -- /bin/sh -c 'mkdir -p out/sys && ln -sfn /usr/share out/sys/d && ln -sfn /usr/share out/sys/d && touch out/K'); }
rm -rf "$W/out/sys"; lnk; check "ln -sf to an out-of-tree dir" miss
nw=$(tail -1 "$RFS_STORE/log/exec.jsonl" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["writes"])')
[ "$nw" -le 4 ] || { echo "FAIL: captured $nw writes, link target listed"; FAILS=$((FAILS + 1)); }
rm -rf "$W/out/sys" "$W/out/K"; lnk; check "  rerun" hit
[ "$(readlink "$W/out/sys/d")" = /usr/share ] || { echo "FAIL: replayed link wrong"; FAILS=$((FAILS + 1)); }

if [ "$(id -u)" != 0 ]; then
  (cd "$W" && "$RFS_EXEC" --out "$W/out/U" -- /bin/sh -c 'echo u > out/U; chmod 000 out/U') \
    || { echo "FAIL: unreadable output failed the action"; FAILS=$((FAILS + 1)); }
  check "unreadable output" uncacheable
  chmod 600 "$W/out/U"
fi

[ "$FAILS" = 0 ] && echo PASS || { echo "FAIL ($FAILS)"; exit 1; }
