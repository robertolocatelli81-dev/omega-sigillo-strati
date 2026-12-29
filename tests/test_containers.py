# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""JWS General JSON (RFC 7515 §7.2.1) and COSE_Sign (RFC 9052 §4.1) containers of SPEC §8."""
import json
import os
import random
import unittest

import _util  # noqa: F401

from sigillo_strati import cbor, generate, sign_cose, sign_jws, verify_cose, verify_jws
from sigillo_strati import containers as K
from sigillo_strati import core as C

DATA = b"container payload 2026-12-11"
RND = random.Random(7515)


def resign_jws(keys, headers, payload=DATA):
    """Build a JWS with arbitrary protected headers, correctly signed (the attacker / a foreign tool)."""
    p = C.b64u(payload)
    sigs = []
    for a, h in headers:
        prot = C.b64u(json.dumps(h, separators=(",", ":")).encode())
        sigs.append({"protected": prot, "signature": C.b64u(K._sign_raw(a, keys.private[a], f"{prot}.{p}".encode()))})
    return {"payload": p, "signatures": sigs}


def hdr(keys, a, **over):
    o = K._oss(keys.public)
    h = {"alg": K.JOSE_ALG[a], "crit": ["oss"], "oss": {"bind": C.b64u(o["bind"]), "profile": o["profile"], "v": o["v"]}}
    h.update(over)
    return h


class TestJWS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k = generate("base")
        cls.k2 = generate("base")
        cls.j = sign_jws(DATA, cls.k)
        cls.d = json.loads(cls.j)

    def v(self, obj, keys=None, data=DATA):
        return verify_jws(data, obj if isinstance(obj, str) else json.dumps(obj), (keys or self.k).public)

    def test_valid(self):
        r = self.v(self.j)
        self.assertEqual((r.ok, r.code, r.profile), (True, "OK", "base"))
        self.assertEqual(len(self.d["signatures"]), 2)

    def test_order_free(self):
        d = json.loads(self.j)
        d["signatures"].reverse()
        self.assertTrue(self.v(d).ok)

    def test_strip_each_signature(self):
        for i in range(2):
            d = json.loads(self.j)
            del d["signatures"][i]
            self.assertEqual(self.v(d).code, "BAD_LAYER_COUNT")

    def test_duplicate_signature(self):
        d = json.loads(self.j)
        d["signatures"].append(d["signatures"][0])
        self.assertEqual(self.v(d).code, "BAD_LAYER_COUNT")

    def test_foreign_signature_swapped_in(self):
        d, d2 = json.loads(self.j), json.loads(sign_jws(DATA, self.k2))
        for i in range(2):
            e = json.loads(json.dumps(d))
            e["signatures"][i] = d2["signatures"][i]
            self.assertEqual(self.v(e).code, "BINDING_MISMATCH")

    def test_payload_changed(self):
        self.assertEqual(self.v(self.j, data=DATA + b"x").code, "PAYLOAD_MISMATCH")
        d = json.loads(self.j)
        d["payload"] = C.b64u(DATA + b"x")
        self.assertEqual(self.v(d, data=DATA + b"x").code, "LAYER_INVALID")

    def test_unknown_crit_refused(self):
        d = resign_jws(self.k, [(a, hdr(self.k, a, crit=["oss", "exp"], exp=1)) for a in ("ed25519", "ml-dsa-44")])
        self.assertEqual(self.v(d).code, "UNKNOWN_CRITICAL")

    def test_binding_not_critical_refused(self):
        d = resign_jws(self.k, [(a, hdr(self.k, a, crit=["x"])) for a in ("ed25519", "ml-dsa-44")])
        self.assertEqual(self.v(d).code, "UNKNOWN_CRITICAL")
        h = [(a, {k: v for k, v in hdr(self.k, a).items() if k != "crit"}) for a in ("ed25519", "ml-dsa-44")]
        self.assertEqual(self.v(resign_jws(self.k, h)).code, "BINDING_MISSING")

    def test_unknown_noncritical_ignored_and_reported(self):
        """RFC 7515: unknown non-critical parameters are ignored. We follow it and report them."""
        d = resign_jws(self.k, [(a, hdr(self.k, a, kid="k1", x5u="https://example.invalid/x"))
                                for a in ("ed25519", "ml-dsa-44")])
        d["extra"] = 1
        d["signatures"][0]["header"] = {"foo": "bar"}
        r = self.v(d)
        self.assertTrue(r.ok, r)
        self.assertTrue(any("kid" in n for n in r.notes) and any("foo" in n for n in r.notes)
                        and any("extra" in n for n in r.notes), r.notes)

    def test_header_in_both_places_refused(self):
        d = json.loads(self.j)
        d["signatures"][0]["header"] = {"alg": "Ed25519"}
        self.assertEqual(self.v(d).code, "MALFORMED_JWS")

    def test_profile_and_bind_tampering(self):
        d = resign_jws(self.k, [(a, hdr(self.k, a, oss={"bind": "AA", "profile": "base", "v": "0.1.0"}))
                                for a in ("ed25519", "ml-dsa-44")])
        self.assertEqual(self.v(d).code, "BINDING_MISMATCH")
        d = resign_jws(self.k, [(a, hdr(self.k, a, oss={"bind": "AA", "profile": "medio", "v": "0.1.0"}))
                                for a in ("ed25519", "ml-dsa-44")])
        self.assertEqual(self.v(d).code, "PROFILE_MISMATCH")
        for bad in ({"bind": "AA", "profile": "base"}, {"bind": "AA", "profile": "base", "v": "0.2.0"},
                    {"bind": "AA", "profile": "base", "v": "0.1.0", "x": 1}, "str", None):
            d = resign_jws(self.k, [(a, hdr(self.k, a, oss=bad)) for a in ("ed25519", "ml-dsa-44")])
            self.assertEqual(self.v(d).code, "BINDING_MISSING", bad)

    def test_alg_swapped_or_unknown(self):
        d = resign_jws(self.k, [("ed25519", hdr(self.k, "ed25519", alg="ML-DSA-44")), ("ml-dsa-44", hdr(self.k, "ml-dsa-44"))])
        self.assertFalse(self.v(d).ok)
        for alg in ("EdDSA", "ES256", "none", "ML-DSA-65", None, 1):
            d = resign_jws(self.k, [("ed25519", hdr(self.k, "ed25519", alg=alg)), ("ml-dsa-44", hdr(self.k, "ml-dsa-44"))])
            self.assertEqual(self.v(d).code, "UNKNOWN_ALG", alg)

    def test_duplicate_member_refused(self):
        self.assertEqual(self.v(self.j[:-1] + ',"payload":"AA"}').code, "MALFORMED_JWS")

    def test_generative_structure(self):
        junk = [None, 1, 1.5, True, [], {}, "", "x", "A=", [1], {"a": 1}]
        n = 0
        for _ in range(300):
            d = json.loads(self.j)
            op = RND.randrange(6)
            if op == 0:
                d[RND.choice(["payload", "signatures"])] = RND.choice(junk)
            elif op == 1:
                d["signatures"][RND.randrange(2)][RND.choice(["protected", "signature"])] = RND.choice(junk)
            elif op == 2:
                del d[RND.choice(["payload", "signatures"])]
            elif op == 3:
                s = d["signatures"][RND.randrange(2)]
                k = RND.choice(["protected", "signature"])
                s[k] = s[k][:RND.randrange(len(s[k]))]
            elif op == 4:
                s = d["signatures"][RND.randrange(2)]
                k = RND.choice(["protected", "signature", "payload"])
                tgt = d if k == "payload" else s
                t = list(tgt[k])
                if t:
                    i = RND.randrange(len(t))
                    t[i] = RND.choice("ABCDEFabcdef0123-_+/=")
                tgt[k] = "".join(t)
            else:
                d["signatures"][RND.randrange(2)]["protected"] = C.b64u(RND.choice([b"{}", b"[]", b"null", b"{\"alg\":1}"]))
            if d == json.loads(self.j):   # the mutation drew the same character: not a mutant
                continue
            r = self.v(d)
            self.assertFalse(r.ok, d)
            n += 1
        self.assertGreater(n, 250)

    def test_lungo_has_no_container(self):
        pub = C.PublicKeys("lungo", {"ed25519": bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), "ml-dsa-65": b"\x00" * 1952,
                                     "slh-dsa-sha2-128s": b"\x00" * 32})
        self.assertEqual(verify_jws(DATA, self.j, pub).code, "NO_IANA_ID")
        self.assertEqual(verify_cose(DATA, b"\x80", pub).code, "NO_IANA_ID")


class TestCOSE(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k = generate("medio")
        cls.k2 = generate("medio")
        cls.c = sign_cose(DATA, cls.k)

    def v(self, b, keys=None, data=DATA):
        return verify_cose(data, b, (keys or self.k).public)

    def parts(self):
        return cbor.loads(self.c).value

    def enc(self, parts, tag=True):
        return cbor.dumps(cbor.Tag(98, parts) if tag else parts)

    def test_valid_and_deterministic_cbor(self):
        r = self.v(self.c)
        self.assertEqual((r.ok, r.profile), (True, "medio"))
        self.assertEqual(cbor.dumps(cbor.loads(self.c)), self.c)
        self.assertEqual(self.c[:2], b"\xd8\x62")

    def test_untagged_accepted_with_note(self):
        r = self.v(self.enc(self.parts(), tag=False))
        self.assertTrue(r.ok)
        self.assertTrue(any("untagged" in n for n in r.notes))

    def test_strip_dup_swap(self):
        p = self.parts()
        for i in range(2):
            q = self.parts()
            del q[3][i]
            self.assertEqual(self.v(self.enc(q)).code, "BAD_LAYER_COUNT")
        q = self.parts()
        q[3].append(q[3][0])
        self.assertEqual(self.v(self.enc(q)).code, "BAD_LAYER_COUNT")
        q = self.parts()
        q[3].reverse()
        self.assertTrue(self.v(self.enc(q)).ok)
        p2 = cbor.loads(sign_cose(DATA, self.k2)).value
        q = self.parts()
        q[3][0] = p2[3][0]
        self.assertEqual(self.v(self.enc(q)).code, "LAYER_INVALID")
        q = self.parts()
        q[0] = p2[0]
        self.assertEqual(self.v(self.enc(q)).code, "BINDING_MISMATCH")
        del p

    def test_every_truncation_and_flips(self):
        for n in range(0, len(self.c), 7):
            self.assertFalse(self.v(self.c[:n]).ok, n)
        for _ in range(300):
            m = bytearray(self.c)
            m[RND.randrange(len(m))] ^= 1 << RND.randrange(8)
            self.assertFalse(self.v(bytes(m)).ok)
        self.assertEqual(self.v(self.c + b"\x00").code, "MALFORMED_COSE")

    def test_indefinite_length_and_duplicates(self):
        self.assertEqual(self.v(b"\xd8\x62\x9f\xff").code, "UNSUPPORTED_CBOR")
        self.assertEqual(self.v(b"\xd8\x62\x84\x41\xa0\xa2\x01\x01\x01\x02\x40\x80").code, "MALFORMED_COSE")

    def test_crit_rules(self):
        p = self.parts()
        body = cbor.loads(p[0])
        for crit, code in ((["oss", 99], "UNKNOWN_CRITICAL"), ([], "BINDING_MISSING"), (["x"], "BINDING_MISSING"),
                           ("oss", "BINDING_MISSING")):
            b2 = dict(body)
            b2[2] = crit
            self.assertEqual(self.v(self._resign(cbor.dumps(b2))).code, code, crit)

    def _resign(self, body_prot, sign_prots=None, unprot=None):
        sigs = []
        for i, a in enumerate(("ed25519", "ml-dsa-65")):
            sp = (sign_prots or {}).get(a, cbor.dumps({1: K.COSE_ALG[a]}))
            sigs.append([sp, (unprot or {}).get(a, {}),
                         K._sign_raw(a, self.k.private[a], K._sig_structure(body_prot, sp, DATA))])
        return self.enc([body_prot, {}, DATA, sigs])

    def test_unknown_noncritical_labels_ignored_and_reported(self):
        body = cbor.loads(self.parts()[0])
        body[4] = b"kid"
        body["note"] = "x"
        c = self._resign(cbor.dumps(body), {"ed25519": cbor.dumps({1: -19, 4: b"k"})}, {"ml-dsa-65": {33: b"x"}})
        r = self.v(c)
        self.assertTrue(r.ok, r)
        self.assertGreaterEqual(len(r.notes), 3, r.notes)

    def test_alg_unprotected_or_wrong(self):
        body = self.parts()[0]
        c = self._resign(body, {"ed25519": cbor.dumps({})}, {"ed25519": {1: -19}})
        self.assertEqual(self.v(c).code, "BINDING_MISSING")
        for alg in (-8, -7, -48, -50, True, "Ed25519"):
            c = self._resign(body, {"ed25519": cbor.dumps({1: alg})})
            self.assertEqual(self.v(c).code, "UNKNOWN_ALG", alg)

    def test_cross_container_layer_refused(self):
        """An ML-DSA layer moved from JWS to COSE (same keys, same empty context) does not verify."""
        kb = generate("base")
        j = json.loads(sign_jws(DATA, kb))
        c = cbor.loads(sign_cose(DATA, kb)).value
        mldsa_j = [s for s in j["signatures"] if b"ML-DSA" in C.unb64u(s["protected"], "p")][0]
        for s in c[3]:
            if cbor.loads(s[0])[1] == -48:
                s[2] = C.unb64u(mldsa_j["signature"], "s")
        self.assertEqual(verify_cose(DATA, cbor.dumps(cbor.Tag(98, c)), kb.public).code, "LAYER_INVALID")


class TestCBOR(unittest.TestCase):
    def test_roundtrip_generative(self):
        def rnd(d):
            t = RND.randrange(7 if d < 3 else 4)
            if t == 0:
                return RND.randrange(-2 ** 64, 2 ** 64)
            if t == 1:
                return os.urandom(RND.randrange(40))
            if t == 2:
                return "".join(chr(RND.randrange(32, 0x2000)) for _ in range(RND.randrange(10)))
            if t == 3:
                return RND.choice([True, False, None])
            if t == 4:
                return [rnd(d + 1) for _ in range(RND.randrange(5))]
            if t == 5:
                return {RND.choice([RND.randrange(-50, 50), "k%d" % RND.randrange(50)]): rnd(d + 1) for _ in range(4)}
            return cbor.Tag(RND.randrange(200), rnd(d + 1))
        for _ in range(500):
            x = rnd(0)
            b = cbor.dumps(x)
            self.assertEqual(cbor.loads(b), x)
            self.assertEqual(cbor.dumps(cbor.loads(b)), b)

    def test_refusals(self):
        for b, code in ((b"\x5f\x41a\xff", "UNSUPPORTED_CBOR"), (b"\xf9\x00\x00", "UNSUPPORTED_CBOR"),
                        (b"\x1c", "UNSUPPORTED_CBOR"), (b"\xa2\x01\x01\x01\x01", "DUPLICATE_KEY"),
                        (b"\x62\xff\xfe", "BAD_CBOR"), (b"\x43ab", "TRUNCATED"), (b"\x01\x01", "TRAILING_BYTES"),
                        (b"\x81" * 40 + b"\x01", "CBOR_DEPTH"), (b"\xa1\x40\x01", "BAD_CBOR")):
            with self.assertRaises(cbor.CBORError, msg=b) as e:
                cbor.loads(b)
            self.assertEqual(e.exception.code, code, b)


if __name__ == "__main__":
    unittest.main()
