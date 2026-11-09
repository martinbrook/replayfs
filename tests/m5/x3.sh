#!/bin/bash
# M5 X3 (docs/m5-design.md): a checkout on a blobless, depth-1 object store,
# moved from one AOSP release tag to the next with `rfsd sync`. For the build
# VM; needs network to the Git server.
#
#   sudo TOP=<repo client> STORE=<rfsd store> WORK=<work dir> \
#        OLD=android-16.0.0_r3 NEW=android-16.0.0_r4 tests/m5/x3.sh
#
# Optional: URL (default https://android.googlesource.com), MNT (default
# /rfs/mnt/m5), J (parallel fetches, default 8).
#
# The source client must already be at NEW (it supplies blob sizes, design
# M5-C2). X3 adds the OLD tag and its objects to the client's object stores;
# the client's worktree, HEADs and branches are not touched.
#
#  1. OLD and NEW manifests from the client's manifest repo (tag fetch)
#  2. fetch OLD into the client's project gitdirs (objects + tag only)
#  3. blobless depth-1 store at OLD: time and size
#  4. import OLD, rfsd checkout on the store, mount: every project's status
#     clean (tracked files; nested projects show as untracked, as in a real
#     client), HEAD = OLD
#  5. fetch NEW into the store (commits + trees only): time and bytes
#  6. rfsd sync to NEW: time, projects moved, entries with mtime kept
#  7. mount: HEAD = NEW, ls-files -s identical to the real client, status
#     clean everywhere, blobs fetched
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
: "${TOP:?}" "${STORE:?}" "${WORK:?}" "${OLD:?}" "${NEW:?}"
URL=${URL:-https://android.googlesource.com}
MNT=${MNT:-/rfs/mnt/m5}
J=${J:-8}
RFSD=$ROOT/target/release/rfsd
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
U=${SUDO_USER:?run with sudo from the user who owns TOP}
UHOME=$(getent passwd "$U" | cut -d: -f6)
PATH=$UHOME/.cargo/bin:$UHOME/bin:$PATH
asuser() { sudo -u "$U" -H env PATH="$PATH" "$@"; }
[ "${SKIP_BUILD:-0}" = 1 ] || (cd "$ROOT" && asuser cargo build --release -q -p rfsd)
mkdir -p "$WORK"; chown "$U": "$WORK"
OUT=$WORK/x3-summary.txt
: > "$OUT"
say() { echo "$*" | tee -a "$OUT"; }
now() { date +%s.%N; }
since() { python3 -c "print(f'{$(now) - $1:.1f}')"; }
PID=
unmount() {
  if mountpoint -q "$MNT"; then umount "$MNT" || umount -l "$MNT"; fi
  if [ -n "$PID" ]; then wait "$PID" || true; PID=; fi
}
trap unmount EXIT
unmount
mount_idx() {
  mkdir -p "$MNT"
  "$RFSD" mount --index "$1" --store "$STORE" --upper "$WORK/upper" --mnt "$MNT" 2>>"$WORK/rfsd.log" &
  PID=$!
  for _ in $(seq 400); do mountpoint -q "$MNT" && return 0; sleep 0.05; done
  echo "rfsd did not mount" >&2; exit 1
}
OBJ=$WORK/objects
rm -rf "$WORK/upper" "$WORK/upper.state" "$WORK"/index.*

echo "== 1. manifests"
MG=$TOP/.repo/manifests.git
for t in "$OLD" "$NEW"; do
  asuser git --git-dir="$MG" rev-parse -q --verify "refs/tags/$t" >/dev/null ||
    asuser git --git-dir="$MG" fetch -q origin "+refs/tags/$t:refs/tags/$t"
  asuser git --git-dir="$MG" show "refs/tags/$t:default.xml" > "$WORK/$t.xml"
done
plist() { python3 - "$1" <<'P'
import sys, xml.etree.ElementTree as ET
for p in ET.parse(sys.argv[1]).getroot().iter("project"):
    print(p.get("name"), p.get("path") or p.get("name"))
P
}
plist "$WORK/$OLD.xml" > "$WORK/old.list"; plist "$WORK/$NEW.xml" > "$WORK/new.list"
say "projects: $OLD $(wc -l < "$WORK/old.list"), $NEW $(wc -l < "$WORK/new.list")"

echo "== 2. fetch $OLD into the client's gitdirs"
B0=$(du -sb "$TOP/.repo" | cut -f1); S=$(now)
# shellcheck disable=SC2016
# Through the client's own remote, at depth 1 and with its partial-clone
# filter: a plain URL fetch ignores both and pulls OLD's whole history with
# every blob (the first X3 attempt filled the client's disk that way).
# Stops when the client's disk falls below MIN_FREE_GB.
MIN_FREE_GB=${MIN_FREE_GB:-60}
awk '{print $1, $2}' "$WORK/old.list" | asuser env TOP="$TOP" OLD="$OLD" MIN="$MIN_FREE_GB" xargs -P "$J" -n 2 sh -c '
  g=$TOP/.repo/projects/$1.git
  [ -d "$g" ] || exit 0
  git --git-dir="$g" rev-parse -q --verify "refs/tags/$OLD" >/dev/null && exit 0
  free=$(df -BG --output=avail "$g" | tail -1 | tr -dc 0-9)
  [ "$free" -ge "$MIN" ] || { echo "fetch skipped (disk below ${MIN}G): $0" >&2; exit 0; }
  r=$(git --git-dir="$g" config --get-regexp "^remote\..*\.promisor$" | sed -n "s/^remote\.\(.*\)\.promisor true$/\1/p" | head -1)
  [ -n "$r" ] || r=$(git --git-dir="$g" remote | head -1)
  f=$(git --git-dir="$g" config "remote.$r.partialclonefilter" || true)
  git --git-dir="$g" fetch -q --no-tags --depth 1 ${f:+--filter=$f} "$r" "+refs/tags/$OLD:refs/tags/$OLD" ||
    echo "fetch failed: $0" >&2' \
  2> >(tee "$WORK/fetch-old.err" >&2)
grep -q 'fetch skipped' "$WORK/fetch-old.err" && { echo "stopped: client disk below ${MIN_FREE_GB}G" >&2; exit 1; }
B1=$(du -sb "$TOP/.repo" | cut -f1)
say "client: fetched $OLD in $(since "$S") s, .repo grew by $(( (B1 - B0) / 1048576 )) MiB; failures: $(grep -c 'fetch failed' "$WORK/fetch-old.err" || true)"

echo "== 3. blobless depth-1 store at $OLD"
mkdir -p "$OBJ"; chown "$U": "$OBJ"; S=$(now)
clone_store() { # list tag
  # shellcheck disable=SC2016
  awk '{print $1}' "$1" | asuser env OBJ="$OBJ" URL="$URL" T="$2" xargs -P "$J" -n 1 sh -c '
    d=$OBJ/$0.git
    [ -d "$d" ] && exit 0
    mkdir -p "$(dirname "$d")"
    git clone -q --bare --filter=blob:none --depth 1 --no-tags --branch "$T" "$URL/$0" "$d" || echo "clone failed: $0" >&2'
}
clone_store "$WORK/old.list" "$OLD" 2> >(tee "$WORK/clone-old.err" >&2)
say "store at $OLD: $(since "$S") s, $(du -sh "$OBJ" | cut -f1); failures: $(grep -c 'clone failed' "$WORK/clone-old.err" || true)"

echo "== 4. checkout at $OLD on the store"
S=$(now)
asuser "$RFSD" import --top "$TOP" --manifest "$WORK/$OLD.xml" --index "$WORK/index.old" --store "$STORE" -j 8 \
  --virtual-repo 2>"$WORK/import-old.log" | tee -a "$OUT" || { tail -20 "$WORK/import-old.log" >&2; exit 1; }
"$RFSD" checkout --index "$WORK/index.old" --upper "$WORK/upper" --top "$TOP" --objects "$OBJ" | tee -a "$OUT"
say "import + checkout at $OLD: $(since "$S") s"
mount_idx "$WORK/index.old"
check_all() { # label -> counts dirty projects and HEAD mismatches against index.projects.json
  python3 - "$2" > "$WORK/check.list" <<'P'
import json, sys
for p in json.load(open(sys.argv[1])): print(p["path"], p["commit"])
P
  local dirty=0 badhead=0 S; S=$(now)
  while read -r p c; do
    [ "$(asuser git -C "$MNT/$p" rev-parse HEAD 2>/dev/null)" = "$c" ] || { badhead=$((badhead + 1)); echo "HEAD $p" >> "$WORK/$1.bad"; }
    [ -z "$(asuser git -C "$MNT/$p" status --porcelain --untracked-files=no 2>&1)" ] || { dirty=$((dirty + 1)); echo "dirty $p" >> "$WORK/$1.bad"; }
  done < "$WORK/check.list"
  say "$1: $(wc -l < "$WORK/check.list") projects, $dirty not clean, $badhead HEAD mismatches ($(since "$S") s; list $WORK/$1.bad)"
}
check_all at-old "$WORK/index.old.projects.json"
unmount

echo "== 5. fetch $NEW into the store"
A0=$(du -sb "$OBJ" | cut -f1); S=$(now)
# shellcheck disable=SC2016
awk '{print $1}' "$WORK/new.list" | asuser env OBJ="$OBJ" URL="$URL" T="$NEW" xargs -P "$J" -n 1 sh -c '
  d=$OBJ/$0.git
  if [ -d "$d" ]; then
    git --git-dir="$d" fetch -q --filter=blob:none --depth 1 --no-tags origin "+refs/tags/$T:refs/tags/$T" || echo "fetch failed: $0" >&2
  else
    mkdir -p "$(dirname "$d")"
    git clone -q --bare --filter=blob:none --depth 1 --no-tags --branch "$T" "$URL/$0" "$d" || echo "clone failed: $0" >&2
  fi' 2> >(tee "$WORK/fetch-new.err" >&2)
A1=$(du -sb "$OBJ" | cut -f1)
say "store: fetched $NEW in $(since "$S") s, +$(( (A1 - A0) / 1024 )) KiB (commits + trees, no blobs); failures: $(grep -c failed "$WORK/fetch-new.err" || true)"

echo "== 6. rfsd sync $OLD -> $NEW"
S=$(now)
"$RFSD" sync --index "$WORK/index.old" --new-index "$WORK/index.new" --manifest "$WORK/$NEW.xml" --top "$TOP" \
  --store "$STORE" --upper "$WORK/upper" --objects "$OBJ" -j 8 2>"$WORK/sync.log" | tee -a "$OUT"
say "sync: $(since "$S") s; kept projects: $(grep -c 'kept .* at its old commit' "$WORK/sync.log" || true)"

echo "== 7. after the sync"
mount_idx "$WORK/index.new"
check_all at-new "$WORK/index.new.projects.json"
BAD=0; NP=0
while read -r p _; do
  NP=$((NP + 1))
  cmp -s <(asuser git -C "$TOP/$p" ls-files -s 2>/dev/null) <(asuser git -C "$MNT/$p" ls-files -s) ||
    { BAD=$((BAD + 1)); echo "$p" >> "$WORK/lsfiles-new.diff"; }
done < "$WORK/check.list"
say "ls-files -s after sync: $((NP - BAD))/$NP projects identical to the real client at $NEW"
unmount
say "rfsd mounts: $(grep 'unmounted; fetched' "$WORK/rfsd.log" | tr '\n' ' ')"
echo "summary: $OUT"
