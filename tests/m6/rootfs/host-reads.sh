#!/bin/bash
# M6 D18: which Debian packages own the out-of-tree files recorded actions
# read, so the build image can carry them. Read-only; needs zstd.
#   tests/m6/rootfs/host-reads.sh <store> [tree-root, default /rfs/src] [sample, default 20000]
# Prints "count package" (count = distinct paths), then paths no package owns.
set -euo pipefail
S=${1:?store}; TREE=${2:-/rfs/src}; N=${3:-20000}
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
find "$S/ac" -name '*.json.zst' | shuf -n "$N" --random-source=<(yes) > "$T/recs"
xargs -a "$T/recs" zstd -qdc | python3 -c '
import json,sys
tree=sys.argv[1]; dec=json.JSONDecoder(); buf=sys.stdin.read(); i=0; out=set()
while i < len(buf):
    while i < len(buf) and buf[i].isspace(): i += 1
    if i >= len(buf): break
    d, i = dec.raw_decode(buf, i)
    for r in d.get("reads", []):
        p = r.get("path", "")
        if p.startswith("/") and not p.startswith((tree, "/proc/", "/sys/", "/dev/", "/tmp/")):
            out.add(p)
print("\n".join(sorted(out)))' "$TREE" > "$T/paths"
echo "# $(wc -l < "$T/paths") distinct out-of-tree paths in $(wc -l < "$T/recs") records"
while read -r p; do
  o=$(dpkg -S "$p" 2>/dev/null | head -1 | cut -d: -f1) || true
  [ -n "$o" ] && echo "$o" || echo "?? $p" >> "$T/unowned"
done < "$T/paths" | sort | uniq -c | sort -rn
[ ! -s "$T/unowned" ] || { echo "# not owned by any package:"; cat "$T/unowned"; }
