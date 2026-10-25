#!/bin/sh
# usage: gen_plugins.sh PLUGIN_DIR OUT_HEADER
# Globs PLUGIN_DIR/*.txt inside the action: the file set is not on the command
# line, so only the recorded directory listing can notice a new plugin.
set -e
names=$(cat "$1"/*.txt | tr '\n' ' ')
printf '#define PLUGINS "%s"\n' "${names% }" > "$2.tmp"
mv "$2.tmp" "$2"
