#!/usr/bin/env bash
# Re-pins gopass and gopass-jsonapi to the current master (or the revs given)
# and fills in the hashes. Usage: nix/update-gopass.sh [gopass-rev] [jsonapi-rev]
set -euo pipefail
cd "$(dirname "$0")/.."
json=nix/gopass-master.json
fake="sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

pin() { # name url rev
  local name=$1 url=$2 rev=${3:-}
  [ -n "$rev" ] || rev=$(git ls-remote "$url" HEAD | cut -f1)
  local tmp; tmp=$(mktemp -d); trap 'rm -rf "$tmp"' RETURN
  git -C "$tmp" init -q && git -C "$tmp" fetch -q --depth 1 "$url" "$rev"
  local date; date=$(git -C "$tmp" log -1 --format=%cs FETCH_HEAD)
  jq --arg n "$name" --arg r "$rev" --arg d "$date" --arg f "$fake" \
    '.[$n].rev=$r | .[$n].date=$d | .[$n].hash=$f | .[$n].vendorHash=$f' "$json" >"$json.tmp" && mv "$json.tmp" "$json"
  for field in hash vendorHash; do
    local got
    got=$(nix-build --no-out-link -A "$name" 2>&1 | sed -n 's/^ *got: *//p' | head -1 || true)
    [ -n "$got" ] || break
    jq --arg n "$name" --arg k "$field" --arg v "$got" '.[$n][$k]=$v' "$json" >"$json.tmp" && mv "$json.tmp" "$json"
  done
  nix-build --no-out-link -A "$name" >/dev/null
  echo "$name pinned to $rev ($date)"
}

pin gopass https://github.com/gopasspw/gopass "${1:-}"
pin gopass-jsonapi https://github.com/gopasspw/gopass-jsonapi "${2:-}"
