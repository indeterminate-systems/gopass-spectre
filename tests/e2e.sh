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

# spectre-v3-s2: the Python reference's vector (dummy S2, BIP-85 test key).
s2=ea3ceb0b02ee8e587779c63f4b7b3a21e950a213f1ec53cab608d13e8796e6dc
echo "$s2" | gopass-spectre s2 import >/dev/null
gopass-spectre config --user 'Robert Lee Mitchell' >/dev/null
gopass-spectre set s2.example --algorithm s2 >/dev/null
d=$(printf 'banana colored duckling\n' | gopass-spectre --secret-stdin -p -t maximum -c 1 example.com 2>/dev/null)
e=$(printf 'banana colored duckling\n' | gopass-spectre --secret-stdin -p -t maximum -c 1 s2.example 2>/dev/null)
[ "$d" = 'PgrFqj(uPvfwrSibi30.' ] || fail "v3 vector: $d"
f=$(printf 'banana colored duckling\n' | gopass-spectre --secret-stdin -p --stateless -u 'Robert Lee Mitchell' -t maximum -c 1 s2.example)
[ -n "$e" ] && [ "$e" != "$f" ] || fail "spectre-v3-s2 gave the v3 password"
gopass-spectre set example.com --algorithm s2 >/dev/null
g=$(printf 'banana colored duckling\n' | gopass-spectre --secret-stdin -p -t maximum -c 1 example.com 2>/dev/null)
[ "$g" = 'E9_CgUK)ER8JpZKvjATY' ] || fail "spectre-v3-s2 vector: $g"
gopass-spectre config --user dummy-user --reset-key-id >/dev/null

# Browser host: needs gopass-jsonapi (and python3 for message framing).
if command -v gopass-jsonapi >/dev/null && command -v python3 >/dev/null; then
	nm() { python3 -c 'import json,struct,sys
if sys.argv[1] == "-d":
    d = sys.stdin.buffer.read(); n = struct.unpack("<I", d[:4])[0]; print(d[4:4+n].decode())
else:
    b = sys.argv[1].encode(); sys.stdout.buffer.write(struct.pack("<I", len(b)) + b)' "$@"; }
	host() { nm "$1" > req.bin; gopass-spectre jsonapi listen < req.bin | nm -d; }

	printf '%s\n' "$secret" | gopass insert -m personal/spectre-master >/dev/null 2>&1
	gopass-spectre config --secret-entry personal/spectre-master >/dev/null
	gopass-spectre set example.org --username me@example.org >/dev/null
	printf 'pw\nlogin: other\n' | gopass insert -m websites/other.example/me >/dev/null 2>&1

	want=$(printf '%s\n' "$secret" | gopass-spectre --secret-stdin --stateless -u dummy-user -p example.org)

	got=$(host '{"type":"queryHost","host":"example.org"}')
	[ "$got" = '["spectre/sites/example.org"]' ] || fail "queryHost: $got"

	got=$(host '{"type":"getLogin","entry":"spectre/sites/example.org"}')
	[ "$got" = "{\"username\":\"me@example.org\",\"password\":\"$want\"}" ] || fail "derived getLogin: $got"

	got=$(host '{"type":"getLogin","entry":"websites/other.example/me"}')
	[ "$got" = '{"username":"other","password":"pw"}' ] || fail "forwarded getLogin: $got"

	got=$(host '{"type":"passkeyQuery","origin":"https://example.org","options":{"challenge":"c2lnbiBpbg","rpId":"example.org"}}')
	case $got in *'"fallback":true'*) ;; *) fail "forwarded passkeyQuery: $got" ;; esac

	echo "e2e (browser host): ok"
else
	echo "e2e (browser host): skipped, gopass-jsonapi not found"
fi

echo "e2e: ok"
