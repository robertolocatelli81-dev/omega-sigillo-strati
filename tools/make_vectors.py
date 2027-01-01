# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Write vectors/oss-0.1.0.json: deterministic TEST keys (derived from a published rule, never stored), seals of every
profile and container, and negative cases with the expected reason. ML-DSA and SLH-DSA signing is hedged (random), so
the signatures are fixed by this file, not by the rule: run once, commit, then tests/test_vectors.py checks them.

Usage: python tools/make_vectors.py vectors/oss-0.1.0.json
"""
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from sigillo_strati import core as C  # noqa: E402
from sigillo_strati._nucleo.arguments import KEY_AS_ARGUMENT, private_keys  # noqa: E402
from sigillo_strati.containers import sign_cose, sign_jws  # noqa: E402

DATA = b"OSS test vector 0.1.0: not a real document"
RULE = "private key bytes of algorithm A in profile P = SHA-512(ASCII('OSS-v0.1.0 TEST KEY ' + P + ' ' + A))[:n]; " \
       "n = 32 (ed25519, ml-dsa seed); slh-dsa-sha2-128s: SK.seed, SK.prf, PK.seed = bytes 0-15, 16-31, 32-47, PK.root computed"


def test_keys(profile):
    priv = {}
    for a in C._profile_algs(profile):
        h = hashlib.sha512(f"OSS-v0.1.0 TEST KEY {profile} {a}".encode()).digest()
        priv[a] = C.slh_keypair_from_seeds(h[:16], h[16:32], h[32:48]) if a.startswith("slh") else h[:32]
    return C._keys_from_private(profile, priv)


def rebuild(pid, layers, n=None):
    out = bytearray(b"OSS\x01" + bytes([pid, len(layers) if n is None else n]))
    for a, sig in layers:
        out += bytes([a]) + struct.pack(">H", len(sig)) + sig
    return bytes(out)


def main(path):
    out = {"spec": "omega-sigillo-strati SPEC.md v0.1.0", "warning": "TEST KEYS ONLY: derivable by anyone from the rule",
           "key_rule": RULE, "data_hex": DATA.hex(), "profiles": {}, "negative": []}
    keys = {p: test_keys(p) for p in ("base", "medio", "lungo")}
    for p, k in keys.items():
        seal = C.sign(DATA, k)
        e = {"public_keys": json.loads(k.public.to_json()), "binding_hex": C.binding(k.public).hex(),
             "native_hex": seal.hex(), "native_sha256": hashlib.sha256(seal).hexdigest()}
        if p != "lungo":
            e["jws"] = sign_jws(DATA, k)
            e["cose_hex"] = sign_cose(DATA, k).hex()
        out["profiles"][p] = e
    sb = bytes.fromhex(out["profiles"]["base"]["native_hex"])
    _, L = C.parse_seal(sb)
    flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]  # noqa: E731
    neg = [
        ("data changed", "base", DATA + b"!", sb, "LAYER_INVALID"),
        ("ed25519 layer bit flip", "base", DATA, flip(sb, 6 + 3 + 10), "LAYER_INVALID"),
        ("ml-dsa-44 layer bit flip", "base", DATA, flip(sb, 6 + 3 + 64 + 3 + 100), "LAYER_INVALID"),
        ("layers swapped", "base", DATA, rebuild(1, L[::-1]), "LAYER_ORDER"),
        ("ml-dsa layer stripped", "base", DATA, rebuild(1, L[:1]), "BAD_LAYER_COUNT"),
        ("trailing byte", "base", DATA, sb + b"\x00", "TRAILING_BYTES"),
        ("truncated", "base", DATA, sb[:-1], "TRUNCATED"),
        ("base seal, medio keys", "medio", DATA, sb, "PROFILE_MISMATCH"),
        ("profile byte relabelled to medio", "medio", DATA, sb[:4] + b"\x02" + sb[5:], "LAYER_ORDER"),
        ("unknown version", "base", DATA, sb[:3] + b"\x02" + sb[4:], "BAD_VERSION"),
    ]
    sl = bytes.fromhex(out["profiles"]["lungo"]["native_hex"])
    _, LL = C.parse_seal(sl)
    neg.append(("lungo stripped of SLH, relabelled medio, same keys", "medio-from-lungo", DATA, rebuild(2, LL[:2]),
                "LAYER_INVALID"))
    medio_from_lungo = C.PublicKeys("medio", {a: keys["lungo"].public.keys[a] for a in ("ed25519", "ml-dsa-65")})
    out["extra_public_keys"] = {"medio-from-lungo": json.loads(medio_from_lungo.to_json())}
    for what, kp, data, seal, code in neg:
        pub = medio_from_lungo if kp == "medio-from-lungo" else keys[kp].public
        r = C.verify(data, seal, pub)
        assert r.code == code, (what, r.code, r.reason)
        out["negative"].append({"what": what, "keys": kp, "data_hex": data.hex(), "seal_hex": seal.hex(), "code": code})
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"wrote {path}: 3 profiles, {len(neg)} negative cases")


if __name__ == "__main__":
    if private_keys(sys.argv[1:]):
        print(KEY_AS_ARGUMENT, file=sys.stderr)
        sys.exit(2)
    main(sys.argv[1])
