# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Write vectors/oss-0.2.0.json: what SPEC v0.2.0 added to the native form, in the shape of oss-0.1.0.json, for both
verifiers. Keys of small or mixed order, signatures whose R is outside the subgroup, stamped seals whose token is not read,
and what the two verifiers answered differently before: containers, contents and key files that anyone can write.
The test keys are derived from published strings. ML-DSA signing is hedged: run once, commit, then the tests read the file.

Usage: python tools/make_refusals.py vectors/oss-0.2.0.json
"""
import hashlib
import json
import os
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from sigillo_strati import cbor, containers as K, core as C  # noqa: E402
from sigillo_strati._nucleo import ed25519_order as E  # noqa: E402
from sigillo_strati._nucleo.arguments import KEY_AS_ARGUMENT, private_keys  # noqa: E402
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
        ("stamped seal, 5 bytes of a token of 9", "good", stamped(b"token", b"", 9), "TRUNCATED"),
        ("stamped seal, token of 0 bytes", "good", stamped(b""), "TIME_INVALID"),
        ("stamped seal, token over 1 MiB", "good", stamped(b"token", n=(1 << 20) + 1), "TIME_INVALID"),
        ("stamped seal, version 2", "good", b"OST\x02" + stamped(b"token")[4:], "BAD_MAGIC")]
    cases = [(what, n, "native", DATA, blob, code) for what, n, blob, code in cases]
    keys = C._keys_from_private("base", {"ed25519": hashlib.sha512(b"OSS-v0.2.0 TEST SEED ed25519").digest()[:32], "ml-dsa-44": SEED})
    texts = {n: json.loads(p.to_json()) for n, p in pub.items()}
    texts["containers"], texts["spelling"] = json.loads(keys.public.to_json()), json.loads(keys.public.to_json())
    last = texts["spelling"]["keys"]["ed25519"]   # the bits after the last byte are not zero: the same 32 bytes, another text
    texts["spelling"]["keys"]["ed25519"] = last[:-1] + chr(ord(last[-1]) + 1)
    jws = K.sign_jws(DATA, keys)
    both = json.loads(jws)
    both["signatures"][0]["header"] = {"alg": "Ed25519"}
    body, _, _, sigs = cbor.loads(K.sign_cose(DATA, keys)).value

    def cose(s, unprotected=None):
        return cbor.dumps(cbor.Tag(98, [body, unprotected or {}, DATA, s]))

    def resigned(protected):
        s = keys.key_object("ed25519").sign(K._sig_structure(body, protected, DATA))
        return cose([[protected, {}, s], sigs[1]])

    def forced(data):   # a seal that sign() refuses to make
        s = [C._sign1(a, keys.key_object(a), C.signed_bytes(keys.public, i, data)) for i, a in enumerate(("ed25519", "ml-dsa-44"))]
        return b"OSS\x01\x01\x02" + b"".join(bytes([i]) + struct.pack(">H", len(x)) + x for i, x in zip((1, 2), s))
    own, der = keys.public.to_json().encode(), bytes.fromhex("302a300506032b6570032100") + keys.public.keys["ed25519"]
    cases += [("positive control: a good JWS", "containers", "jws", DATA, jws.encode(), "OK"),
              ("JWS, payload given twice", "containers", "jws", DATA, jws[:-1].encode() + b',"payload":"' + C.b64u(DATA).encode() + b'"}', "MALFORMED_JWS"),
              ("JWS, alg in the unprotected header too", "containers", "jws", DATA, json.dumps(both).encode(), "MALFORMED_JWS"),
              ("positive control: a good COSE_Sign", "containers", "cose", DATA, cose(sigs), "OK"),
              ("COSE_Sign, an unprotected header that is not a map", "containers", "cose", DATA, cose([[sigs[0][0], 1, sigs[0][2]], sigs[1]]), "MALFORMED_COSE"),
              ("COSE_Sign, crit in the unprotected header of a signature", "containers", "cose", DATA, cose([[sigs[0][0], {2: ["oss"]}, sigs[0][2]], sigs[1]]), "MALFORMED_COSE"),
              ("COSE_Sign, alg under the label true", "containers", "cose", DATA, resigned(b"\xa1\xf5\x32"), "MALFORMED_COSE"),
              ("a seal over a key file of this format", "containers", "native", own, forced(own), "CONTENT_REFUSED"),
              ("a seal over a SubjectPublicKeyInfo and other bytes", "containers", "native", der + b"tail", forced(der + b"tail"), "CONTENT_REFUSED"),
              ("a key whose base64url is not canonical", "spelling", "native", DATA, forced(DATA), "BAD_KEYS")]
    out = {"spec": "omega-sigillo-strati SPEC.md v0.2.0", "warning": "TEST KEYS ONLY: derivable by anyone", "data_hex": DATA.hex(),
           "profiles": {}, "extra_public_keys": texts, "negative": []}
    check = {"native": verify_stamped, "jws": K.verify_jws, "cose": K.verify_cose}
    for what, n, form, data, blob, code in cases:
        got = check[form](data, blob, json.dumps(texts[n])).code
        assert got == code, (what, got)
        out["negative"].append({"what": what, "keys": n, "form": form, "data_hex": data.hex(), "seal_hex": blob.hex(), "code": code})
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(out, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"wrote {path}: {len(cases)} cases")


if __name__ == "__main__":
    if private_keys(sys.argv[1:]):
        print(KEY_AS_ARGUMENT, file=sys.stderr)
        sys.exit(2)
    main(sys.argv[1])
