#!/bin/sh
# One-time setup of the Buildbarn cache host. Run from this directory.
# Creates the state dirs, starts bb-storage, then preallocates the block files so
# other users of the disk can't eat the cache's space later.
set -eu
: "${BB_STORAGE_DIR:=.}"
mkdir -p "$BB_STORAGE_DIR"/storage-cas/persistent_state "$BB_STORAGE_DIR"/storage-ac/persistent_state
docker compose up -d
sleep 5   # bb-storage creates the (sparse) files on first start
docker run --rm -v "$(realpath "$BB_STORAGE_DIR")/storage-cas:/c" -v "$(realpath "$BB_STORAGE_DIR")/storage-ac:/a" \
  debian:stable-slim sh -c 'for f in /c/blocks /c/key_location_map /a/blocks /a/key_location_map; do fallocate -l "$(stat -c %s "$f")" "$f"; done'
du -sh "$BB_STORAGE_DIR"/storage-cas "$BB_STORAGE_DIR"/storage-ac
