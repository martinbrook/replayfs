#!/bin/sh
# usage: gen_version.sh VERSION_FILE OUT_HEADER
set -e
printf '#define DEMO_VERSION "%s"\n' "$(cat "$1")" > "$2.tmp"
mv "$2.tmp" "$2"
