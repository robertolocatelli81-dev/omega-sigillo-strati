# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Write vectors/oss-0.2.0.json: what SPEC v0.2.0 added to the native form, in the shape of oss-0.1.0.json, for both
verifiers. Keys of small or mixed order, signatures whose R is outside the subgroup, stamped seals whose token is not read.
The test keys are derived from published strings. ML-DSA signing is hedged: run once, commit, then the tests read the file.

Usage: python tools/make_refusals.py vectors/oss-0.2.0.json
"""
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from sigillo_strati import core as C  # noqa: E402
from sigillo_strati._nucleo import ed25519_order as E  # noqa: E402
from sigillo_strati.stamp import MAGIC_STAMPED, verify_stamped  # noqa: E402

DATA = b"OSS test vector 0.2.0: not a real document"
B = E.decode((4 * pow(5, E.p - 2, E.p) % E.p).to_bytes(32, "little"))                             # the base point
T8 = E.decode(bytes.fromhex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"))   # a point of order 8
SECRET = int.from_bytes(hashlib.sha512(b"OSS-v0.2.0 TEST SCALAR").digest(), "little") % E.L
SEED = hashlib.sha512(b"OSS-v0.2.0 TEST SEED ml-dsa-44").digest()[:32]


def ed_sign(pk, msg, r, torsion=E.NEUTRAL):
    """S = r + k * SECRET with R = [r]B + torsion: valid on the cofactored equation for a pk = [SECRET]B + torsion."""
    R = E.encode(E.add(E.scalar_mul(r, B), torsion))
    k = int.from_bytes(hashlib.sha512(R + pk + msg).digest(), "little") % E.L
    return R + ((r + k * SECRET) % E.L).to_bytes(32, "little"), k


def main(path):
    ml = C._keys_from_private("base", {"ed25519": bytes(32), "ml-dsa-44": SEED})
    good = E.encode(E.scalar_mul(SECRET, B))
    pks = {"good": good, "mixed": E.encode(E.add(E.decode(good), T8)), "small": E.encode(E.NEUTRAL),
           "not canonical": (E.p + 1).to_bytes(32, "little")}
    pub = {n: C.PublicKeys("base", {"ed25519": pk, "ml-dsa-44": ml.public.keys["ml-dsa-44"]}) for n, pk in pks.items()}
    second = {n: C._sign1("ml-dsa-44", ml.key_object("ml-dsa-44"), C.signed_bytes(p, 1, DATA)) for n, p in pub.items()}

    def seal(n, sig):
        return b"OSS\x01\x01\x02" + b"\x01" + struct.pack(">H", 64) + sig + b"\x02" + struct.pack(">H", len(second[n])) + second[n]

    def first(n, want):   # the first r whose k is, or is not, a multiple of 8: then a mixed-order key passes both equations
        m = C.signed_bytes(pub[n], 0, DATA)
        return next(s for s, k in (ed_sign(pks[n], m, r) for r in range(1, 1000)) if (k % 8 == 0) == want)
    m = C.signed_bytes(pub["good"], 0, DATA)
    ok = seal("good", ed_sign(good, m, 1)[0])
    stamped = lambda token, s=ok, n=None: MAGIC_STAMPED + struct.pack(">I", len(token) if n is None else n) + token + s   # noqa: E731
    cases = [
        ("positive control: a good seal", "good", ok, "OK"),
        ("mixed-order key, valid on both equations", "mixed", seal("mixed", first("mixed", True)), "BAD_KEYS"),
        ("mixed-order key, valid on the cofactored equation only", "mixed", seal("mixed", first("mixed", False)), "BAD_KEYS"),
        ("small-order key, R = identity and S = 0", "small", seal("small", pks["small"] + bytes(32)), "BAD_KEYS"),
        ("the identity as y = p + 1", "not canonical", seal("not canonical", pks["small"] + bytes(32)), "BAD_KEYS"),
        ("R of mixed order", "good", seal("good", ed_sign(good, m, 1, T8)[0]), "LAYER_INVALID"),
        ("R of small order", "good", seal("good", ed_sign(good, m, 0)[0]), "LAYER_INVALID"),
        ("R of order 8", "good", seal("good", ed_sign(good, m, 0, T8)[0]), "LAYER_INVALID"),
        ("stamped seal, token not read", "good", stamped(b"token"), "TIME_NOT_CHECKED"),
        ("stamped seal, the seal inside is altered", "good", stamped(b"token", ok[:-1] + bytes([ok[-1] ^ 1])), "LAYER_INVALID"),
        ("stamped seal, token cut short", "good", stamped(b"token", b""), "TRUNCATED"),
        ("stamped seal, 7 bytes", "good", stamped(b"")[:7], "TRUNCATED"),
        ("stamped seal, token of 0 bytes", "good", stamped(b""), "TIME_INVALID"),
        ("stamped seal, token over 1 MiB", "good", stamped(b"token", n=(1 << 20) + 1), "TIME_INVALID"),
        ("stamped seal, version 2", "good", b"OST\x02" + stamped(b"token")[4:], "BAD_MAGIC")]
    out = {"spec": "omega-sigillo-strati SPEC.md v0.2.0", "warning": "TEST KEYS ONLY: derivable by anyone", "data_hex": DATA.hex(),
           "profiles": {}, "extra_public_keys": {n: json.loads(p.to_json()) for n, p in pub.items()}, "negative": []}
    for what, n, blob, code in cases:
        got = verify_stamped(DATA, blob, pub[n].to_json()).code
        assert got == code, (what, got)
        out["negative"].append({"what": what, "keys": n, "data_hex": DATA.hex(), "seal_hex": blob.hex(), "code": code})
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"wrote {path}: {len(cases)} cases")


if __name__ == "__main__":
    main(sys.argv[1])
