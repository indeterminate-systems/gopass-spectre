#!/usr/bin/env bash
# End-to-end test against a real, temporary gopass store (plain crypto, dummy
# secrets only). Needs `gopass` and a built `gopass-spectre` on PATH.
set -euo pipefail

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HOME=$tmp GOPASS_HOMEDIR=$tmp GOPASS_NO_NOTIFY=true
cd "$tmp"

gopass --yes setup --crypto plain --storage fs >/dev/null 2>&1

secret='dummy master secret 0'
fail() { echo "FAIL: $*" >&2; exit 1; }

gopass-spectre config --user dummy-user >/dev/null
gopass-spectre set example.com --type long --counter 2 >/dev/null

a=$(printf '%s\n' "$secret" | gopass-spectre --secret-stdin -p example.com 2>/dev/null)
b=$(printf '%s\n' "$secret" | gopass-spectre --secret-stdin --stateless -u dummy-user -p -t long -c 2 example.com)
[ -n "$a" ] && [ "$a" = "$b" ] || fail "stored settings ($a) and flags ($b) disagree"

# Kaster vector: dummy-user, example.com, maximum, counter 1.
c=$(printf '%s\n' "$secret" | gopass-spectre --secret-stdin --stateless -u dummy-user -p -t maximum -c 1 example.com)
[ "$c" = 'k9#27P)FrkkimU5zfDNt' ] || fail "Kaster vector mismatch: $c"

if printf 'wrong\n' | gopass-spectre --secret-stdin -p example.com >/dev/null 2>&1; then
	fail "a wrong master secret was not caught"
fi

# The plain backend stores entries as readable files, so grep can see them.
grep -rqF 'spectre-v3' "$tmp/.local/share/gopass" || fail "store layout changed; the grep checks below would be vacuous"

if grep -rqF -- "$a" "$tmp/.local/share/gopass" 2>/dev/null; then
	fail "the derived password was written to the store"
fi

if grep -rqF -- "$secret" "$tmp/.local/share/gopass" 2>/dev/null; then
	fail "the master secret was written to the store"
fi

echo "e2e: ok"
