#!/usr/bin/env python3
"""Reference implementation of spk1 (derived passkeys) and spectre-v3-s2.

Written from the spec, independently of the Go code, to produce
testdata/spk1-vectors.json. Dummy secrets only.

    python3 -m venv .venv && .venv/bin/pip install bipsea cryptography
    .venv/bin/python tools/spk1-ref/spk1.py > testdata/spk1-vectors.json
"""

import hashlib
import hmac
import json
import struct
import subprocess
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519

# --- Spectre v3 -------------------------------------------------------------

SCOPE = b"com.lyndir.masterpassword"
SCOPES = {"Authentication": SCOPE, "Identification": SCOPE + b".login", "Recovery": SCOPE + b".answer"}

TEMPLATES = {
    "Maximum": ["anoxxxxxxxxxxxxxxxxx", "axxxxxxxxxxxxxxxxxno"],
    "Long": [
        "CvcvnoCvcvCvcv", "CvcvCvcvnoCvcv", "CvcvCvcvCvcvno",
        "CvccnoCvcvCvcv", "CvccCvcvnoCvcv", "CvccCvcvCvcvno",
        "CvcvnoCvccCvcv", "CvcvCvccnoCvcv", "CvcvCvccCvcvno",
        "CvcvnoCvcvCvcc", "CvcvCvcvnoCvcc", "CvcvCvcvCvccno",
        "CvccnoCvccCvcv", "CvccCvccnoCvcv", "CvccCvccCvcvno",
        "CvcvnoCvccCvcc", "CvcvCvccnoCvcc", "CvcvCvccCvccno",
        "CvccnoCvcvCvcc", "CvccCvcvnoCvcc", "CvccCvcvCvccno",
    ],
    "PIN": ["nnnn"],
    "Name": ["cvccvcvcv"],
}

CLASSES = {
    "V": "AEIOU",
    "C": "BCDFGHJKLMNPQRSTVWXYZ",
    "v": "aeiou",
    "c": "bcdfghjklmnpqrstvwxyz",
    "A": "AEIOUBCDFGHJKLMNPQRSTVWXYZ",
    "a": "AEIOUaeiouBCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz",
    "n": "0123456789",
    "o": "@&%?,=[]_:-+*$#!'^~;()/.",
    "x": "AEIOUaeiouBCDFGHJKLMNPQRSTVWXYZbcdfghjklmnpqrstvwxyz0123456789!@#$%^&*()",
    " ": " ",
}


def be32(n):
    return struct.pack(">I", n)


def user_key(secret: str, user: str) -> bytes:
    u = user.encode()
    return hashlib.scrypt(secret.encode(), salt=SCOPE + be32(len(u)) + u, n=32768, r=8, p=2, dklen=64, maxmem=2**26)


def spectre_password(ukey: bytes, site: str, counter: int, scope: str, typ: str) -> str:
    s = site.encode()
    salt = SCOPES[scope] + be32(len(s)) + s + be32(counter)
    key = hmac.new(ukey, salt, hashlib.sha256).digest()
    tmpl = TEMPLATES[typ][key[0] % len(TEMPLATES[typ])]
    return "".join(CLASSES[c][key[i + 1] % len(CLASSES[c])] for i, c in enumerate(tmpl))


# --- HKDF (RFC 5869, SHA-256) ------------------------------------------------


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


# --- spk1 -------------------------------------------------------------------

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def s2_id(s2: bytes) -> str:
    return hashlib.sha256(b"spk1 s2-id" + s2).hexdigest()[:8]


def root(ukey: bytes, s2: bytes) -> bytes:
    return hkdf_extract(s2, ukey)


def credential_id(r: bytes, rp_id: str, nonce: bytes, alg: int) -> bytes:
    kid = hkdf_expand(r, b"spk1/credential-id", 32)
    rp_hash = hashlib.sha256(rp_id.encode()).digest()
    tag = hmac.new(kid, rp_hash + struct.pack(">H", alg & 0xFFFF) + nonce, hashlib.sha256).digest()[:16]
    return b"\x01" + nonce + tag


def key_material(r: bytes, rp_id: str, nonce: bytes, alg: int) -> bytes:
    rp_hash = hashlib.sha256(rp_id.encode()).digest()
    info = b"spk1/key" + struct.pack(">H", alg & 0xFFFF) + rp_hash + nonce
    if alg == -7:
        okm = hkdf_expand(r, info, 48)
        d = int.from_bytes(okm, "big") % (P256_N - 1) + 1
        return d.to_bytes(32, "big")
    if alg == -8:
        return hkdf_expand(r, info, 32)
    raise ValueError(alg)


def public_key(priv: bytes, alg: int) -> bytes:
    if alg == -7:
        k = ec.derive_private_key(int.from_bytes(priv, "big"), ec.SECP256R1())
        pub = k.public_key()
        msg = b"spk1 vector check"
        pub.verify(k.sign(msg, ec.ECDSA(hashes.SHA256())), msg, ec.ECDSA(hashes.SHA256()))
        return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    k = ed25519.Ed25519PrivateKey.from_private_bytes(priv)
    pub = k.public_key()
    pub.verify(k.sign(b"spk1 vector check"), b"spk1 vector check")
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def password_s2(ukey: bytes, s2: bytes, site: str, counter: int, scope: str, typ: str) -> str:
    ukey2 = hkdf_expand(root(ukey, s2), b"spectre-v3-s2/user-key", 64)
    return spectre_password(ukey2, site, counter, scope, typ)


# --- vectors ----------------------------------------------------------------

# The BIP-85 test master key (from the BIP). Dummy: never holds funds.
BIP85_TEST_XPRV = "xprv9s21ZrQH143K2LBWUUQRFXhucrQqBpKdRRxNVq2zBqsx8HVqFk2uYo8kmbaLLHRdqtQpUm98uKfu3vca1LqdGhUtyoFnCNkfmXRyPXLjbKb"


def bip85_hex32(xprv: str, index: int) -> bytes:
    out = subprocess.run(
        ["bipsea", "derive", "-a", "hex", "-n", "32", "-i", str(index), "-x", xprv],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    return bytes.fromhex(out)


def self_check():
    # The Python Spectre code must reproduce Kaster's vectors before it is trusted.
    with open("testdata/kaster-vectors.json") as f:
        vectors = json.load(f)
    checked = 0
    for v in vectors:
        # Skip the documented Kaster differences: non-ASCII names and user names of 128+ bytes.
        if v["type"] not in TEMPLATES or v["scope"] not in SCOPES or len(v["user"]) >= 128:
            continue
        if not (0 <= v["counter"] < 2**32) or not all(ord(ch) < 128 for ch in v["user"] + v["site"]):
            continue
        pw = spectre_password(user_key(v["secret"], v["user"]), v["site"], v["counter"], v["scope"], v["type"])
        assert pw == v["password"], (v, pw)
        checked += 1
    assert checked >= 10, checked
    return checked


def main():
    checked = self_check()
    secret, user = "banana colored duckling", "Robert Lee Mitchell"
    ukey = user_key(secret, user)
    s2s = {i: bip85_hex32(BIP85_TEST_XPRV, i) for i in (0, 1)}
    nonces = [bytes(range(16)), bytes([0xFF] * 16)]
    rp_ids = ["example.com", "localhost", "xn--bcher-kva.example"]

    passkeys = []
    for idx, s2 in s2s.items():
        r = root(ukey, s2)
        for rp in rp_ids:
            for nonce in nonces:
                for alg in (-7, -8):
                    priv = key_material(r, rp, nonce, alg)
                    passkeys.append({
                        "s2_index": idx, "rp_id": rp, "nonce": nonce.hex(), "alg": alg,
                        "credential_id": credential_id(r, rp, nonce, alg).hex(),
                        "private": priv.hex(), "public": public_key(priv, alg).hex(),
                    })

    passwords = []
    for idx, s2 in s2s.items():
        for site, counter, scope, typ in [
            ("example.com", 1, "Authentication", "Maximum"),
            ("example.com", 2, "Authentication", "Maximum"),
            ("github.com", 1, "Authentication", "Long"),
            ("github.com", 1, "Identification", "Name"),
            ("bank.example", 1, "Authentication", "PIN"),
        ]:
            passwords.append({
                "s2_index": idx, "site": site, "counter": counter, "scope": scope, "type": typ,
                "password": password_s2(ukey, s2, site, counter, scope, typ),
                "v3_password": spectre_password(ukey, site, counter, scope, typ),
            })

    json.dump({
        "scheme": "spk1",
        "note": "Generated by tools/spk1-ref/spk1.py (Python reference, bipsea for BIP-85). Dummy secrets only. "
                f"Its Spectre v3 code matched {checked} Kaster vectors first.",
        "secret": secret, "user": user, "key_id": hashlib.sha256(ukey).hexdigest(),
        "bip85_xprv": BIP85_TEST_XPRV,
        "s2": {str(i): {"hex": s.hex(), "s2_id": s2_id(s), "path": f"m/83696968'/128169'/32'/{i}'"} for i, s in s2s.items()},
        "passkeys": passkeys, "passwords": passwords,
    }, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
