#!/bin/sh
# Build Ninja with the replayfs NINJA_ACTION_WRAPPER patch.
# Output: third_party/ninja/out/ninja
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=v1.13.2
SRC="$ROOT/third_party/ninja/src"
OUT="$ROOT/third_party/ninja/out"
if [ ! -d "$SRC/.git" ]; then
  git -c advice.detachedHead=false clone -q --branch "$VERSION" --depth 1 https://github.com/ninja-build/ninja.git "$SRC"
  git -C "$SRC" -c user.name=replayfs -c user.email=replayfs@localhost \
    am -q "$ROOT"/third_party/ninja/*.patch
else
  # Existing checkout: apply patches added since it was made (by subject).
  for p in "$ROOT"/third_party/ninja/*.patch; do
    subj=$(sed -n 's/^Subject: \[PATCH[^]]*\] //p' "$p" | head -1)
    if ! git -C "$SRC" log --format=%s | grep -qxF "$subj"; then
      git -C "$SRC" -c user.name=replayfs -c user.email=replayfs@localhost am -q "$p"
    fi
  done
fi
cmake -S "$SRC" -B "$OUT" -G "Unix Makefiles" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF >/dev/null
cmake --build "$OUT" --target ninja -j"$(nproc)" >/dev/null
echo "$OUT/ninja"
