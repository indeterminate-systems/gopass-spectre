#!/bin/sh
# Builds the Firefox version of the extension into a directory (default:
# extension/dist/firefox). Firefox needs background "scripts" instead of a
# service worker and its own add-on ID, so it gets its own manifest.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/dist/firefox}
mkdir -p "$out"
cp "$here"/background.js "$here"/bridge.js "$here"/inject.js "$out"/
cp "$here"/manifest.firefox.json "$out"/manifest.json
echo "$out"
