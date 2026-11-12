#!/bin/bash
# M5 X1 (docs/m5-design.md): Git integration on a synthetic repo client, no
# AOSP needed. Runs as root (FUSE passthrough).
#
#  1. import --virtual-repo + rfsd checkout: per-checkout .repo in the upper
#     layer; the source client is not written (checksummed before/after)
#  2. git status matches a real clone with fsmonitor on and off, reading no
#     file content (no new CAS blobs beyond .gitignore/.gitattributes);
#     ls-files -s equals the real clone's; index == HEAD
#  3. the same edits in the mount and in a real clone (append, delete,
#     rename, chmod, new dir, symlink retarget, touch, mmap write, a write
#     through an fd held open across a git status, rename over): status
#     equal with fsmonitor on, off and in the clone
#  4. add, commit, amend, stash, branch, rebase with a conflict, cherry-pick,
#     reset --hard: same commit ids (fixed dates), trees and status as the
#     real clone
#  5. rfsd sync to new upstream commits: a clean project moves (its
#     uncommitted edit survives, git status equals a clone moved the same
#     way), one with a conflicting edit and one with local commits are kept;
#     no blob fetched; unchanged files keep their mtime, changed ones get a
#     newer one, every ctime is new (risk M1)
#
# Usage: sudo tests/m5/x1-test.sh   (RFSD_ARGS=--no-passthrough also works)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${WORK:-/tmp/rfs-m5-x1}
RFSD=$ROOT/target/release/rfsd
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
(cd "$ROOT" && cargo build --release -q -p rfsd)

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok:   $*"; }
MNT=$WORK/mnt
PID=
unmount() {
  if mountpoint -q "$MNT"; then umount "$MNT" || umount -l "$MNT"; fi
  if [ -n "$PID" ]; then wait "$PID" || true; PID=; fi
}
trap unmount EXIT
mount_rfsd() { # index
  "$RFSD" mount --index "$1" --store "$WORK/store" --upper "$WORK/upper" --mnt "$MNT" --uid 0 --gid 0 \
    --threads 4 ${RFSD_ARGS:-} 2>>"$WORK/rfsd.log" &
  PID=$!
  for _ in $(seq 100); do mountpoint -q "$MNT" && return 0; sleep 0.05; done
  fail "rfsd did not mount (see $WORK/rfsd.log)"
}
unmount
rm -rf "$WORK"; mkdir -p "$WORK"
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t
export GIT_AUTHOR_DATE='2026-11-09T12:00:00Z' GIT_COMMITTER_DATE='2026-11-09T12:00:00Z'
export GIT_CONFIG_GLOBAL=$WORK/gitconfig GIT_CONFIG_NOSYSTEM=1
git config --global init.defaultBranch main
git config --global core.autocrlf false
git config --global advice.detachedHead false

echo "== 1. client, import --virtual-repo, rfsd checkout"
C=$WORK/client
mkproj() { # path source-dir
  local g=$C/.repo/projects/$1.git
  git init -q --bare "$g"
  git --git-dir="$g" --work-tree="$2" add -A
  git --git-dir="$g" --work-tree="$2" commit -q -m init
  echo "$1" >> "$C/.repo/project.list"
}
S=$WORK/s
mkdir -p "$C/.repo/projects" "$S/lib/dir" "$S/nested" "$S/proj/src"
echo alpha > "$S/lib/a.txt"; echo bee > "$S/lib/dir/b.txt"; echo sea > "$S/lib/dir/c.txt"
printf '#!/bin/sh\necho run\n' > "$S/lib/run.sh"; chmod +x "$S/lib/run.sh"
ln -s a.txt "$S/lib/link"
head -c 300000 /dev/urandom > "$S/lib/big.bin"
printf '*.bat eol=crlf\n*.id ident\n' > "$S/lib/.gitattributes"
printf 'echo one\necho two\n' > "$S/lib/dir/w.bat"
printf 'rev $Id$ end\n' > "$S/lib/v.id"
printf '*.o\n' > "$S/lib/.gitignore"
echo n > "$S/nested/n.txt"
echo 'int main(){}' > "$S/proj/src/main.c"; echo 1 > "$S/proj/VERSION"; echo keep > "$S/proj/README"
mkproj proj "$S/proj"; mkproj extra/lib "$S/lib"; mkproj extra/lib/nested "$S/nested"
# A gitlink (submodule entry) in extra/lib, as AOSP has a few.
g=$C/.repo/projects/extra/lib.git
SUB=$(git --git-dir="$C/.repo/projects/proj.git" rev-parse HEAD)
GIT_INDEX_FILE=$WORK/tmpidx git --git-dir="$g" read-tree HEAD
GIT_INDEX_FILE=$WORK/tmpidx git --git-dir="$g" update-index --add --cacheinfo "160000,$SUB,sub"
T=$(GIT_INDEX_FILE=$WORK/tmpidx git --git-dir="$g" write-tree)
git --git-dir="$g" update-ref refs/heads/main "$(git --git-dir="$g" commit-tree "$T" -p HEAD -m sub)"
cat > "$WORK/manifest.xml" <<X
<manifest><default revision="main"/>
  <project name="m0/proj" path="proj"/>
  <project name="extra/lib" path="extra/lib">
    <copyfile src="a.txt" dest="COPIED"/>
    <linkfile src="dir" dest="links/dir"/>
  </project>
  <project name="extra/nested" path="extra/lib/nested"/>
</manifest>
X
# A manifests repo, as repo keeps one.
mkdir -p "$S/manifests"; cp "$WORK/manifest.xml" "$S/manifests/default.xml"
git init -q --bare "$C/.repo/manifests.git"
git --git-dir="$C/.repo/manifests.git" --work-tree="$S/manifests" add -A
git --git-dir="$C/.repo/manifests.git" --work-tree="$S/manifests" commit -q -m m
echo '<manifest><include name="default.xml"/></manifest>' > "$C/.repo/manifest.xml"
# Objects are shared with the checkouts (G2), so commits made in a checkout
# add objects there; everything else must stay untouched.
csum() { (cd "$C" && find . -path '*/objects' -prune -o -printf '%P %y %s %T@\n' | sort
          find . -path '*/objects' -prune -o -type f -print0 | sort -z | xargs -0 sha256sum); }
csum > "$WORK/client.before"

"$RFSD" import --top "$C" --manifest "$WORK/manifest.xml" --index "$WORK/index" --store "$WORK/store" \
  -j 4 --virtual-repo
"$RFSD" checkout --index "$WORK/index" --upper "$WORK/upper" --top "$C" --uid 0 --gid 0
mount_rfsd "$WORK/index"
REF=$WORK/ref
for p in proj extra/lib extra/lib/nested; do
  mkdir -p "$REF/$p"; (umask 022; git clone -q "$C/.repo/projects/$p.git" "$REF/$p"
  git -C "$REF/$p" checkout -q --detach)
done
[ "$(readlink "$MNT/extra/lib/nested/.git")" = ../../../.repo/projects/extra/lib/nested.git ] || fail ".git symlink"
[ -f "$MNT/.repo/projects/extra/lib/nested.git/index" ] || fail "no generated index"
[ "$(git -C "$MNT/proj" rev-parse HEAD)" = "$(git -C "$REF/proj" rev-parse HEAD)" ] || fail HEAD
[ -f "$MNT/.repo/manifests/default.xml" ] || fail ".repo/manifests not checked out"
[ -z "$(git -C "$MNT/.repo/manifests" status --porcelain)" ] || fail ".repo/manifests not clean"
pass "per-checkout .repo: gitdirs, generated indexes, manifests; .git -> .repo/projects"

echo "== 2. git status without reading content"
ncas() { find "$WORK/store/cas" -type f 2>/dev/null | wc -l; }
N0=$(ncas)
st() { # dir [git -c ...]
  local d=$1; shift
  git "$@" -C "$d" status --porcelain=v2 --untracked-files=all
}
for p in proj extra/lib extra/lib/nested; do
  for fsm in "" "-c core.fsmonitor=false"; do
    # shellcheck disable=SC2086
    diff <(st "$REF/$p") <(st "$MNT/$p" $fsm) || fail "$p: status differs from a clone (${fsm:-fsmonitor on})"
  done
  [ -z "$(git -C "$MNT/$p" diff-index --cached HEAD)" ] || fail "$p: index != HEAD"
  diff <(git -C "$REF/$p" ls-files -s) <(git -C "$MNT/$p" ls-files -s) || fail "$p: ls-files -s differs"
done
N1=$(ncas)
NIGN=$(cd "$REF" && find . -name .git -prune -o \( -name .gitignore -o -name .gitattributes \) -print | wc -l)
[ $((N1 - N0)) -le "$NIGN" ] || fail "git status fetched $((N1 - N0)) blobs (> $NIGN .gitignore/.gitattributes)"
git config --file "$WORK/upper/.repo/projects/proj.git/config" core.fsmonitor | grep -q "fsmonitor --log" || fail "no fsmonitor hook"
TR=$(GIT_TRACE_FSMONITOR=1 git -C "$MNT/proj" status 2>&1 >/dev/null)
grep -q "fsmonitor process.*rfsd.* fsmonitor .*returned success" <<<"$TR" || fail "fsmonitor hook not used: $TR"
pass "status = clone with fsmonitor on and off; ls-files -s equal; $((N1 - N0)) blobs read (only ignore/attributes files)"

echo "== 3. edits: mount vs clone"
edits() { # top
  local L=$1/extra/lib
  echo x >> "$L/a.txt"; rm "$L/dir/b.txt"; mv "$L/run.sh" "$L/run2.sh"; chmod +x "$L/dir/c.txt"
  mkdir "$L/newd"; echo y > "$L/newd/f"; echo junk > "$L/newd/x.o"
  ln -sfn dir/c.txt "$L/link"; touch "$L/v.id"
  python3 -c 'import mmap,sys
with open(sys.argv[1], "r+b") as f:
    m = mmap.mmap(f.fileno(), 0); m[100] = (m[100] + 1) % 256; m.flush(); m.close()' "$L/big.bin"
  echo new > "$L/dir/tmp"; mv -f "$L/dir/tmp" "$L/dir/w.bat"
  echo p > "$1/proj/VERSION"
}
edits "$REF"
# The mount: first a status so the hook has a token, then the edits.
st "$MNT/extra/lib" >/dev/null
edits "$MNT"
for p in proj extra/lib; do
  diff <(st "$REF/$p") <(st "$MNT/$p") || fail "$p: status after edits differs (fsmonitor on)"
  diff <(st "$REF/$p") <(st "$MNT/$p" -c core.fsmonitor=false) || fail "$p: status after edits differs (off)"
done
# A write through an fd opened before a status and still open after it.
exec 7<>"$MNT/proj/README"
st "$MNT/proj" > /dev/null
printf 'KEEP' >&7
grep -q ' README$' <<<"$(st "$MNT/proj")" || fail "write through a held fd not reported while open"
exec 7>&-
grep -q ' README$' <<<"$(st "$MNT/proj")" || fail "write through a held fd not reported after close"
exec 7<>"$REF/proj/README"; printf 'KEEP' >&7; exec 7>&-
diff <(st "$REF/proj") <(st "$MNT/proj") || fail "proj: status after the fd write differs"
pass "status equal to the clone after append/rm/mv/chmod/mkdir/ignored/symlink/touch/mmap/rename-over/held-fd edits"

echo "== 4. git operations"
ops() { # top
  local L=$1/extra/lib
  git -C "$L" add -A -- . ':!nested'; git -C "$L" commit -q -m c1
  echo amend >> "$L/a.txt"; git -C "$L" commit -q -a --amend -m c1b
  echo s >> "$L/dir/c.txt"; git -C "$L" stash -q; git -C "$L" stash pop -q
  git -C "$L" commit -q -am c2
  local base; base=$(git -C "$L" rev-parse HEAD)
  git -C "$L" checkout -q -b b1; echo one > "$L/a.txt"; git -C "$L" commit -q -am b1
  git -C "$L" checkout -q --detach "$base"; git -C "$L" checkout -q -b b2
  echo two > "$L/a.txt"; echo extra > "$L/e.txt"; git -C "$L" add e.txt; git -C "$L" commit -q -am b2
  git -C "$L" rebase -q b1 >/dev/null 2>&1 && return 1
  git -C "$L" status --porcelain=v2 > "$1.conflict"
  echo merged > "$L/a.txt"; git -C "$L" add a.txt; GIT_EDITOR=true git -C "$L" rebase --continue >/dev/null
  git -C "$L" checkout -q --detach "$base"; git -C "$L" cherry-pick b1 >/dev/null
  echo dirty >> "$L/e.txt" 2>/dev/null || true; echo dirt >> "$L/a.txt"; git -C "$L" reset -q --hard
  git -C "$L" log --format='%H %T %s' --all
}
ops "$REF" > "$WORK/ops.ref" || fail "rebase in the clone did not conflict"
ops "$MNT" > "$WORK/ops.mnt" || fail "rebase in the mount did not conflict"
diff "$REF.conflict" "$MNT.conflict" || fail "conflict status differs"
diff "$WORK/ops.ref" "$WORK/ops.mnt" || fail "commit ids differ"
for p in proj extra/lib; do
  diff <(st "$REF/$p") <(st "$MNT/$p") || fail "$p: status after git ops differs"
done
git -C "$MNT/extra/lib" fsck --no-progress --no-dangling --connectivity-only || fail fsck
diff "$WORK/client.before" <(csum) >/dev/null || fail "the source client changed"
pass "source client unchanged by checkout, status and git ops (objects aside)"
pass "commit/amend/stash/branch/rebase+conflict/cherry-pick/reset: same commits ($(wc -l < "$WORK/ops.mnt")) and status as the clone"

echo "== 5. rfsd sync"
# Uncommitted, non-conflicting edit in proj (README, held-fd test above) and
# VERSION; conflicting edit in nested; extra/lib has local commits (step 4).
echo local > "$MNT/extra/lib/nested/n.txt"
M_SRC=$(stat -c %y "$MNT/proj/src/main.c"); C_SRC=$(stat -c %z "$MNT/proj/src/main.c")
M_DIR=$(stat -c %y "$MNT/proj/src")
"$RFSD" sync --index "$WORK/index" --new-index "$WORK/index.x" --manifest "$WORK/manifest.xml" --top "$C" \
  --store "$WORK/store" --upper "$WORK/upper" 2>"$WORK/sync-mounted.err" && fail "sync ran while mounted"
grep -q 'in use' "$WORK/sync-mounted.err" || fail "sync while mounted: $(cat "$WORK/sync-mounted.err")"
unmount
up() { # project file content
  local g=$C/.repo/projects/$1.git w=$WORK/w-$RANDOM
  git clone -q "$g" "$w"; mkdir -p "$(dirname "$w/$2")"; echo "$3" > "$w/$2"
  git -C "$w" add -A; GIT_COMMITTER_DATE='2026-11-10T12:00:00Z' git -C "$w" commit -q -m up
  git -C "$w" push -q origin HEAD:main
}
sleep 1.1
up proj src/new.c 'int x;'; up proj VERSION2 2
up extra/lib/nested n.txt upstream
up extra/lib dir/c.txt upstream
NC0=$(ncas)
"$RFSD" sync --index "$WORK/index" --new-index "$WORK/index2" --manifest "$WORK/manifest.xml" --top "$C" \
  --store "$WORK/store" --upper "$WORK/upper" --uid 0 --gid 0 -j 4 | tee "$WORK/sync.out"
grep -q '1 projects moved, 0 unchanged, 2 kept' "$WORK/sync.out" || fail "sync decision"
python3 - "$WORK/upper.state/sync.json" <<'P' || fail "sync.json"
import json, sys
j = json.load(open(sys.argv[1]))
k = {x["path"]: x["reason"] for x in j["kept"]}
assert j["swapped"] == ["proj"], j
assert "HEAD" in k["extra/lib"] and "n.txt" in k["extra/lib/nested"], k
P
[ "$(ncas)" = "$NC0" ] || fail "sync fetched blobs"
mount_rfsd "$WORK/index2"
NEW=$(git --git-dir="$C/.repo/projects/proj.git" rev-parse main)
[ "$(git -C "$MNT/proj" rev-parse HEAD)" = "$NEW" ] || fail "proj HEAD not moved"
git -C "$REF/proj" fetch -q origin main; git -C "$REF/proj" checkout -q --detach FETCH_HEAD
diff <(st "$REF/proj") <(st "$MNT/proj") || fail "proj: status after sync differs from a clone moved the same way"
[ "$(cat "$MNT/proj/src/new.c")" = 'int x;' ] || fail "new upstream file"
[ "$(cat "$MNT/proj/README")" = "$(cat "$REF/proj/README")" ] || fail "uncommitted edit lost"
[ "$(cat "$MNT/extra/lib/nested/n.txt")" = local ] || fail "kept project lost its edit"
[ "$(git -C "$MNT/extra/lib" log -1 --format=%s)" = b1 ] || fail "kept project lost its local commits"
grep -q '^ M n.txt' <<<"$(git -C "$MNT/extra/lib/nested" status --porcelain)" || fail "kept project status"
[ "$(stat -c %y "$MNT/proj/src/main.c")" = "$M_SRC" ] || fail "unchanged file lost its mtime"
[ "$(stat -c %y "$MNT/proj/src")" != "$M_DIR" ] || fail "dir with a new file kept its mtime"
[ "$(stat -c %Y "$MNT/proj/src/new.c")" -gt "$(date -d "$M_SRC" +%s)" ] || fail "new file mtime"
[ "$(stat -c %z "$MNT/proj/src/main.c")" != "$C_SRC" ] || fail "ctime not renewed (risk M1)"
python3 - "$WORK/index" "$WORK/index2" <<'P' || fail "a ctime of the new index is not newer than every time of the old one"
import sys
def times(f):
    a = open(f, "rb").read()
    off, n = int.from_bytes(a[64:72], "little"), int.from_bytes(a[72:80], "little")
    return int.from_bytes(a[24:32], "little"), [int.from_bytes(a[off+8*i:off+8*i+8], "little") for i in range(n)]
c1, m1 = times(sys.argv[1]); c2, m2 = times(sys.argv[2])
assert c2 > max([c1] + m1), (c1, m1, c2)
P
pass "sync refused while mounted"
pass "sync: proj moved (edits kept, status = moved clone), 2 projects kept; 0 blobs; mtimes kept/renewed; all ctimes new"
unmount

echo "== 6. blobless, depth-1 object store (G2) and sync with it"
# A store per project as `git clone --bare --filter=blob:none --depth 1`
# makes it from a server; the client stands in for the server.
OBJ=$WORK/objects
names() { python3 - "$1" <<'P'
import json, sys
for p in json.load(open(sys.argv[1])): print(p["name"], p["path"])
P
}
names "$WORK/index2.projects.json" > "$WORK/names"
while read -r name path; do
  git -C "$C/.repo/projects/$path.git" config uploadpack.allowFilter true
  git -C "$C/.repo/projects/$path.git" config uploadpack.allowAnySHA1InWant true
  git clone -q --bare --filter=blob:none --depth 1 --no-tags "file://$C/.repo/projects/$path.git" "$OBJ/$name.git"
done < "$WORK/names"
# Fresh checkout at index2 (where sync kept two projects at older commits,
# which the depth-1 store lacks: Git fetches them from the promisor).
rm -rf "$WORK/upper" "$WORK/upper.state"
"$RFSD" checkout --index "$WORK/index2" --upper "$WORK/upper" --top "$C" --objects "$OBJ" --uid 0 --gid 0 >/dev/null
for p in proj extra/lib/nested; do
  [ -f "$WORK/upper/.repo/projects/$p.git/shallow" ] || fail "$p: shallow list not taken from the store"
done
[ "$(git --git-dir="$WORK/upper/.repo/projects/proj.git" config remote.origin.promisor)" = true ] || fail "promisor config"
mount_rfsd "$WORK/index2"
NB=$(find "$OBJ" -path '*/objects/*' -type f | wc -l)
for p in proj extra/lib/nested; do
  [ -z "$(st "$MNT/$p")" ] || fail "$p: status not clean on the blobless store: $(st "$MNT/$p")"
done
git -C "$MNT/proj" log --oneline | grep -q . || fail "log on a shallow store"
[ "$(git -C "$MNT/proj" show HEAD:VERSION2)" = 2 ] || fail "blob fetched on demand from the promisor"
echo edit >> "$MNT/proj/README"; git -C "$MNT/proj" commit -qam local-in-blobless
[ "$(git -C "$MNT/proj" log -1 --format=%s)" = local-in-blobless ] || fail "commit on a blobless store"
git -C "$MNT/proj" reset -q --hard HEAD~1
unmount
up proj src/third.c 'int y;'
H2=$(git --git-dir="$C/.repo/projects/proj.git" rev-parse main)
S0=$(du -sb "$OBJ/m0/proj.git" | cut -f1)
git --git-dir="$OBJ/m0/proj.git" fetch -q --filter=blob:none --depth 1 origin "+$H2:refs/rfs/new"
S1=$(du -sb "$OBJ/m0/proj.git" | cut -f1)
"$RFSD" sync --index "$WORK/index2" --new-index "$WORK/index3" --manifest "$WORK/manifest.xml" --top "$C" \
  --store "$WORK/store" --upper "$WORK/upper" --objects "$OBJ" --uid 0 --gid 0 -j 4 | tee "$WORK/sync3.out"
grep -q '3 projects moved, 0 unchanged, 0 kept' "$WORK/sync3.out" || fail "sync with the blobless store"
mount_rfsd "$WORK/index3"
[ "$(git -C "$MNT/proj" rev-parse HEAD)" = "$H2" ] || fail "HEAD after sync on the blobless store"
[ -z "$(st "$MNT/proj")" ] || fail "status after sync on the blobless store: $(st "$MNT/proj")"
[ "$(cat "$MNT/proj/src/third.c")" = 'int y;' ] || fail "new file after sync"
git -C "$MNT/proj" log --oneline -1 >/dev/null || fail "log after sync (shallow list refreshed?)"
pass "blobless depth-1 store: clean status, log, on-demand blob, commit; fetch of $((S1 - S0)) bytes (commits+trees) then sync"
unmount

echo "== 7. no client on this host (M6 B2): reads go through the checkout's gitdirs"
# The "server" moves elsewhere and the client's gitdirs vanish, as on a host
# that only has the index, the blobless store and a checkout. A fresh rfsd
# store, so every byte read comes through Git.
SRV=$WORK/server; mv "$C/.repo/projects" "$SRV"
for g in "$WORK"/upper/.repo/projects/*.git "$WORK"/upper/.repo/projects/*/*.git "$WORK"/upper/.repo/projects/*/*/*.git; do
  [ -d "$g" ] || continue
  u=$(git --git-dir="$g" config remote.origin.url 2>/dev/null) || continue
  git --git-dir="$g" config remote.origin.url "${u/$C\/.repo\/projects/$SRV}"
done
for o in "$OBJ"/*.git "$OBJ"/*/*.git "$OBJ"/*/*/*.git; do
  [ -d "$o" ] || continue
  u=$(git --git-dir="$o" config remote.origin.url 2>/dev/null) || continue
  git --git-dir="$o" config remote.origin.url "${u/$C\/.repo\/projects/$SRV}"
done
"$RFSD" mount --index "$WORK/index3" --store "$WORK/store7" --upper "$WORK/upper" --mnt "$MNT" --uid 0 --gid 0 \
  --threads 4 ${RFSD_ARGS:-} 2>>"$WORK/rfsd7.log" &
PID=$!
for _ in $(seq 100); do mountpoint -q "$MNT" && break; sleep 0.05; done
grep -q 'read through the checkout' "$WORK/rfsd7.log" || fail "rfsd did not fall back to the checkout's gitdirs: $(cat "$WORK/rfsd7.log")"
n=0
while read -r mode type oid path; do
  [ "$type" = blob ] || continue
  [ "$mode" = 120000 ] && continue
  cmp -s <(git --git-dir="$SRV/proj.git" cat-file blob "$oid") "$MNT/proj/$path" || fail "proj/$path differs without a client"
  n=$((n + 1))
done < <(git --git-dir="$SRV/proj.git" ls-tree -r "$H2")
[ "$n" -gt 0 ] || fail "no files compared"
unmount
mv "$SRV" "$C/.repo/projects"
pass "no client gitdirs: $n files of proj read through the checkout's blobless gitdir, identical"
echo "PASS: M5 X1"
