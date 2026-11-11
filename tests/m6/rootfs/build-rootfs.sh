#!/bin/bash
# M6 D18: build the fixed root filesystem image `rfsd shell --rootfs` runs
# builds in. Run as root on a host with network; touches nothing outside OUT
# (no host packages are installed: apt runs inside the image's chroot).
#
#   OUT=<dir> BASE=<image ref> SNAP=<YYYYmmddTHHMMSSZ> tests/m6/rootfs/build-rootfs.sh
#
#   BASE  Docker Hub library/debian manifest digest (sha256:...) or tag; a tag
#         is resolved and the digest printed, pin the digest in lock.env
#   SNAP  snapshot.debian.org timestamp; apt sees the archive as it was then
#   BUILD_UID/BUILD_GID  the build user inside (default 1000)
#
# Output: OUT/rootfs (the image), OUT/rootfs.tar (sorted, fixed mtimes),
# OUT/rootfs.sha256 and OUT/tree.sha256 (hash of every file's path, mode and
# content: equal on two builds = same image).
#
# Replay-divergence risk: the image IS the build's userspace; every host gets
# the same tarball (compare rootfs.sha256), never a rebuild of its own.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
[ -f "$HERE/lock.env" ] && . "$HERE/lock.env"
: "${OUT:?set OUT}" "${BASE:?set BASE}" "${SNAP:?set SNAP}"
BUILD_UID=${BUILD_UID:-1000}; BUILD_GID=${BUILD_GID:-1000}
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 1; }
R=$OUT/rootfs
[ ! -e "$R" ] || { echo "$R exists; remove it first" >&2; exit 1; }
mkdir -p "$OUT/dl" "$R"
REG=https://registry-1.docker.io/v2/library/debian
TOK=$(curl -fsS "https://auth.docker.io/token?service=registry.docker.io&scope=repository:library/debian:pull" \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
H=(-H "Authorization: Bearer $TOK")
ACC='application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json,application/vnd.oci.image.manifest.v1+json,application/vnd.docker.distribution.manifest.v2+json'
get() { curl -fsSL "${H[@]}" -H "Accept: $ACC" "$@"; }
get -D "$OUT/dl/index.hdr" "$REG/manifests/$BASE" -o "$OUT/dl/index.json"
DIGEST=$(grep -i '^docker-content-digest:' "$OUT/dl/index.hdr" | tr -d '\r' | awk '{print $2}')
echo "base $BASE = $DIGEST"
case $BASE in sha256:*) [ "$BASE" = "$DIGEST" ] || { echo "digest mismatch" >&2; exit 1; } ;; esac
# amd64 manifest -> its single layer
MAN=$(python3 - "$OUT/dl/index.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1]))
for m in d.get("manifests",[]):
    p=m.get("platform",{})
    if p.get("architecture")=="amd64" and p.get("os")=="linux" and not p.get("variant"):
        print(m["digest"]); break
PY
)
get "$REG/manifests/$MAN" -o "$OUT/dl/manifest.json"
LAYERS=$(python3 -c 'import json,sys; [print(l["digest"]) for l in json.load(open(sys.argv[1]))["layers"]]' "$OUT/dl/manifest.json")
for L in $LAYERS; do
  get "$REG/blobs/$L" -o "$OUT/dl/layer.tgz"
  echo "${L#sha256:}  $OUT/dl/layer.tgz" | sha256sum -c --quiet
  tar -xzf "$OUT/dl/layer.tgz" -C "$R" --numeric-owner
done

# apt from the snapshot, inside the image only
cat > "$R/etc/apt/sources.list.d/debian.sources" <<SRC
Types: deb
URIs: http://snapshot.debian.org/archive/debian/$SNAP/
Suites: trixie trixie-updates
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg

Types: deb
URIs: http://snapshot.debian.org/archive/debian-security/$SNAP/
Suites: trixie-security
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
SRC
cp /etc/resolv.conf "$R/etc/resolv.conf"
PKGS=$(grep -v '^#' "$HERE/packages.txt" | xargs)
unshare -m --propagation private sh -c "
  mount --bind /proc '$R/proc' && mount --bind /dev '$R/dev' &&
  chroot '$R' /bin/sh -c '
    export DEBIAN_FRONTEND=noninteractive LC_ALL=C
    apt-get -o Acquire::Check-Valid-Until=false update -q &&
    apt-get install -y -q --no-install-recommends $PKGS &&
    apt-get clean'"
rm -rf "$R"/var/lib/apt/lists/* "$R"/var/log/* "$R"/var/cache/* "$R/etc/resolv.conf"
: > "$R/etc/resolv.conf"
grep -q ":$BUILD_UID:" "$R/etc/passwd" || echo "build:x:$BUILD_UID:$BUILD_GID::/rfs/home:/bin/bash" >> "$R/etc/passwd"
grep -q ":$BUILD_GID:" "$R/etc/group" || echo "build:x:$BUILD_GID:" >> "$R/etc/group"
mkdir -p "$R"/{proc,dev,sys,tmp,run,rfs}
dpkg-query --admindir="$R/var/lib/dpkg" -W -f '${Package}=${Version}\n' | sort > "$OUT/packages.lock"
(cd "$R" && find . -xdev \( -type f -o -type l \) -printf '%p %m\n' | LC_ALL=C sort |
  while read -r p m; do
    if [ -L "$p" ]; then echo "$p $m -> $(readlink "$p")"; else echo "$p $m $(sha256sum < "$p" | cut -c1-64)"; fi
  done) | sha256sum | cut -c1-64 > "$OUT/tree.sha256"
SDE=$(date -d "${SNAP:0:8}" +%s)
tar -C "$R" --sort=name --mtime=@"$SDE" --numeric-owner --xattrs -cf "$OUT/rootfs.tar" .
sha256sum < "$OUT/rootfs.tar" | cut -c1-64 > "$OUT/rootfs.sha256"
echo "image: $R"
echo "tree.sha256   $(cat "$OUT/tree.sha256")"
echo "rootfs.sha256 $(cat "$OUT/rootfs.sha256")  ($OUT/rootfs.tar)"
echo "packages: $OUT/packages.lock ($(wc -l < "$OUT/packages.lock"))"
