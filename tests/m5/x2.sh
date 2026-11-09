#!/bin/bash
# M5 X2 (docs/m5-design.md): rfsd checkout of a full AOSP client, then Git
# on it vs the real client. For the build VM; nothing here is AOSP-specific.
#
#   sudo TOP=<repo client> STORE=<rfsd store> WORK=<work dir> tests/m5/x2.sh
#
# Optional: MANIFEST=<resolved manifest> (default: repo manifest -r),
# MNT (default /rfs/mnt/m5), PROJ (status timing project, default
# frameworks/base), DROP=1 (drop the page cache before the cold runs),
# REUSE=1 (keep WORK's index/upper from an earlier run).
#
# Steps: import --virtual-repo; rfsd checkout (time, size); mount;
# ls-files -s of every project vs the real client; git status in PROJ cold
# and warm, fsmonitor on and off, vs the real client; repo status (if repo
# is on PATH); blobs fetched during all of it. Results in $WORK/x2-summary.txt.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
: "${TOP:?set TOP to the repo client}" "${STORE:?set STORE}" "${WORK:?set WORK}"
MNT=${MNT:-/rfs/mnt/m5}
PROJ=${PROJ:-frameworks/base}
RFSD=$ROOT/target/release/rfsd
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
U=${SUDO_USER:?run with sudo from the user who owns TOP}
# sudo resets PATH; the user's cargo usually lives in ~/.cargo/bin.
UHOME=$(getent passwd "$U" | cut -d: -f6)
PATH=$UHOME/.cargo/bin:$UHOME/bin:$PATH
asuser() { sudo -u "$U" -H env PATH="$PATH" "$@"; }
[ "${SKIP_BUILD:-0}" = 1 ] || (cd "$ROOT" && asuser cargo build --release -q -p rfsd)
mkdir -p "$WORK"
chown "$U": "$WORK"   # import and repo manifest run as the user
OUT=$WORK/x2-summary.txt
: > "$OUT"
say() { echo "$*" | tee -a "$OUT"; }
t() { # outfile cmd... : run cmd with stdout to outfile, print seconds
  local o=$1 s; shift; s=$(date +%s.%N); "$@" > "$o"; python3 -c "print(f'{$(date +%s.%N) - $s:.2f}')"; }
PID=
unmount() {
  if mountpoint -q "$MNT"; then umount "$MNT" || umount -l "$MNT"; fi
  if [ -n "$PID" ]; then wait "$PID" || true; PID=; fi
}
trap unmount EXIT
unmount
drop() { [ "${DROP:-0}" = 1 ] && { sync; echo 3 > /proc/sys/vm/drop_caches; } || true; }

if [ "${REUSE:-0}" != 1 ]; then
  rm -rf "$WORK/upper" "$WORK/upper.state" "$WORK/index" "$WORK/index.projects.json"
  M=${MANIFEST:-$WORK/manifest.xml}
  [ -n "${MANIFEST:-}" ] || (cd "$TOP" && asuser repo manifest -r -o "$M")
  S=$(date +%s.%N)
  asuser "$RFSD" import --top "$TOP" --manifest "$M" --index "$WORK/index" --store "$STORE" -j 8 --virtual-repo \
    2>"$WORK/import.log" | tee -a "$OUT" || { tail -20 "$WORK/import.log" >&2; exit 1; }
  S2=$(date +%s.%N)
  "$RFSD" checkout --index "$WORK/index" --upper "$WORK/upper" --top "$TOP" | tee -a "$OUT"
  S3=$(date +%s.%N)
  say "import $(python3 -c "print(f'{$S2-$S:.1f}')") s, checkout $(python3 -c "print(f'{$S3-$S2:.1f}')") s, .repo in upper: $(du -sh "$WORK/upper/.repo" | cut -f1)"
fi
mkdir -p "$MNT"
"$RFSD" mount --index "$WORK/index" --store "$STORE" --upper "$WORK/upper" --mnt "$MNT" 2>>"$WORK/rfsd.log" &
PID=$!
for _ in $(seq 200); do mountpoint -q "$MNT" && break; sleep 0.05; done
mountpoint -q "$MNT" || { echo "rfsd did not mount" >&2; exit 1; }

# ls-files -s of every project against the real client.
python3 - "$WORK/index.projects.json" > "$WORK/projects.txt" <<'P'
import json, sys
for p in json.load(open(sys.argv[1])): print(p["path"])
P
NP=$(wc -l < "$WORK/projects.txt"); BAD=0
while read -r p; do
  if ! cmp -s <(asuser git -C "$TOP/$p" ls-files -s) <(asuser git -C "$MNT/$p" ls-files -s); then
    BAD=$((BAD + 1)); echo "ls-files differs: $p" >> "$WORK/lsfiles-diffs.txt"
  fi
done < "$WORK/projects.txt"
say "ls-files -s: $((NP - BAD))/$NP projects identical to the real client (differences: $WORK/lsfiles-diffs.txt)"

st() { asuser git "${@:2}" -C "$1" status --porcelain=v2 --untracked-files=all; }
drop
say "git status $PROJ, mount, fsmonitor, cold: $(t "$WORK/st.mnt1" st "$MNT/$PROJ") s ($(wc -l < "$WORK/st.mnt1") lines)"
say "git status $PROJ, mount, fsmonitor, warm: $(t "$WORK/st.mnt2" st "$MNT/$PROJ") s"
say "git status $PROJ, mount, fsmonitor, warm: $(t /dev/null st "$MNT/$PROJ") s"
say "git status $PROJ, mount, no fsmonitor, warm: $(t "$WORK/st.mnt3" st "$MNT/$PROJ" -c core.fsmonitor=false) s"
say "git status $PROJ, real client, warm: $(t "$WORK/st.top" st "$TOP/$PROJ") s ($(wc -l < "$WORK/st.top") lines)"
say "git status $PROJ, real client, warm: $(t /dev/null st "$TOP/$PROJ") s"
TR=$(asuser env GIT_TRACE_FSMONITOR=1 git -C "$MNT/$PROJ" status 2>&1 >/dev/null || true)
echo "$TR" > "$WORK/fsmonitor-trace.txt"
if grep -q 'fsmonitor process.*returned success' <<<"$TR"; then say "fsmonitor hook used by git status"
else say "fsmonitor hook NOT used (see $WORK/fsmonitor-trace.txt)"; fi
grep -q 'incompatible with fsmonitor' <<<"$TR" && say "git warns: $(grep -m1 'incompatible with fsmonitor' <<<"$TR")" || true
cmp -s "$WORK/st.mnt2" "$WORK/st.mnt3" && say "status with and without fsmonitor: same" || say "status with and without fsmonitor: DIFFERENT"
cmp -s "$WORK/st.mnt2" "$WORK/st.top" && say "status vs real client: same" || say "status vs real client: different (local edits in the client?)"
if command -v repo >/dev/null; then
  say "repo status, mount, first: $(cd "$MNT" && t "$WORK/repo-status.mnt" asuser repo status -j 8) s"
  say "repo status, mount, again: $(cd "$MNT" && t /dev/null asuser repo status -j 8) s"
  say "repo status, real client: $(cd "$TOP" && t "$WORK/repo-status.top" asuser repo status -j 8) s"
  say "repo status lines: mount $(wc -l < "$WORK/repo-status.mnt"), real $(wc -l < "$WORK/repo-status.top")"
else
  say "repo not on PATH: repo status skipped"
fi
NSRC=$(grep -vc '"path":"\.repo/' "$WORK/upper.state/changes.jsonl" | tr -d ' ' || true)
say "change-log lines outside .repo/: $NSRC (expect 1: the mount marker)"
unmount
say "rfsd: $(grep 'unmounted; fetched' "$WORK/rfsd.log" | tail -1)"
echo "summary: $OUT"
