# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Native format: unit tests and generative tests over the input space (SPEC §4–§7)."""
import base64
import json
import os
import random
import struct
import unittest

from _util import HAVE_SLH, REQUIRE_SLH

from sigillo_strati import core as C
from sigillo_strati import generate, sign, verify

DATA = b"evidence: sha256 of package 2026-12-11"
RND = random.Random(20261211)


def layers_of(seal):
    return C.parse_seal(seal)[1]


def build(pid, layers, n=None):
    out = bytearray(b"OSS\x01" + bytes([pid, len(layers) if n is None else n]))
    for a, sig in layers:
        out += bytes([a]) + struct.pack(">H", len(sig)) + sig
    return bytes(out)


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k = generate("base")
        cls.s = sign(DATA, cls.k)
        cls.k2 = generate("base")          # another signer, same profile
        cls.s2 = sign(DATA, cls.k2)
        cls.km = generate("medio")
        cls.sm = sign(DATA, cls.km)


class TestUnit(Base):
    def test_valid_and_result_fields(self):
        r = verify(DATA, self.s, self.k.public)
        self.assertTrue(r.ok)
        self.assertEqual((r.code, r.profile), ("OK", "base"))
        self.assertEqual(r.layers, [("ed25519", True), ("ml-dsa-44", True)])
        self.assertTrue(verify(DATA, self.sm, self.km.public).ok)

    def test_sizes_are_fixed(self):
        self.assertEqual(len(self.s), 6 + 3 * 2 + 64 + 2420)
        self.assertEqual(len(self.sm), 6 + 3 * 2 + 64 + 3309)

    def test_data_changed(self):
        r = verify(DATA + b"!", self.s, self.k.public)
        self.assertEqual(r.code, "LAYER_INVALID")
        self.assertEqual(r.layers, [("ed25519", False), ("ml-dsa-44", False)])   # every layer reported

    def test_other_signer_keys(self):
        self.assertEqual(verify(DATA, self.s, self.k2.public).code, "LAYER_INVALID")

    def test_profile_mismatch(self):
        self.assertEqual(verify(DATA, self.s, self.km.public).code, "PROFILE_MISMATCH")

    def test_one_layer_broken_is_enough_to_refuse(self):
        for i in range(2):
            L = layers_of(self.s)
            sig = bytearray(L[i][1])
            sig[5] ^= 1
            L[i] = (L[i][0], bytes(sig))
            r = verify(DATA, build(1, L), self.k.public)
            self.assertEqual(r.code, "LAYER_INVALID")
            self.assertEqual([v for _, v in r.layers].count(False), 1)

    def test_layer_is_not_a_signature_of_the_bare_data(self):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
        L = layers_of(self.s)
        with self.assertRaises(InvalidSignature):
            ed25519.Ed25519PublicKey.from_public_bytes(self.k.public.keys["ed25519"]).verify(L[0][1], DATA)
        pk = mldsa.MLDSA44PublicKey.from_public_bytes(self.k.public.keys["ml-dsa-44"])
        for ctx in (b"", b"OSS-v1/ml-dsa-44"):
            with self.assertRaises(InvalidSignature):
                pk.verify(L[1][1], DATA, ctx)
        with self.assertRaises(InvalidSignature):     # right bytes, empty context (the JOSE/COSE context)
            pk.verify(L[1][1], C.signed_bytes(self.k.public, 1, DATA), b"")
        # positive control of this test: the right bytes and context verify
        pk.verify(L[1][1], C.signed_bytes(self.k.public, 1, DATA), b"OSS-v1/ml-dsa-44")

    def test_break_one_family_forgery_refused(self):
        """Attacker holds the private key of the broken family and forges that layer on new data."""
        forged = b"forged statement"
        for broken in ("ed25519", "ml-dsa-44"):
            L = []
            for i, a in enumerate((1, 2)):
                name = C.ALGS[a][0]
                if name == broken:
                    sk = C._private_from_bytes(name, self.k.private[name])[0]
                    L.append((a, C._sign1(name, sk, C.signed_bytes(self.k.public, i, forged))))
                else:
                    L.append((a, os.urandom(C.ALGS[a][2])))
            r = verify(forged, build(1, L), self.k.public)
            self.assertEqual(r.code, "LAYER_INVALID")
            self.assertIn((broken, True), r.layers)   # positive control: the forged layer itself does verify

    def test_downgrade_strip_and_relabel(self):
        """Strip the ML-DSA-65 layer of a medio seal, relabel as a 1-layer... not allowed; relabel as base: refused."""
        L = layers_of(self.sm)
        self.assertEqual(verify(DATA, build(2, L[:1], 1), self.km.public).code, "BAD_LAYER_COUNT")
        self.assertEqual(verify(DATA, build(1, L), self.k.public).code, "LAYER_ORDER")

    def test_secret_never_in_outputs(self):
        for k, s in ((self.k, self.s), (self.km, self.sm)):
            for raw in k.private.values():
                self.assertNotIn(raw, s)
                self.assertNotIn(C.b64u(raw), k.public.to_json())
            self.assertNotIn("private", repr(k).replace("private=<hidden>", ""))

    def test_api_type_errors_are_named(self):
        self.assertEqual(verify("text", self.s, self.k.public).code, "MALFORMED_INPUT")
        self.assertEqual(verify(DATA, "seal", self.k.public).code, "MALFORMED_INPUT")
        self.assertEqual(verify(DATA, self.s, {"x": 1}).code, "BAD_KEYS")
        with self.assertRaises(C.SealError) as e:
            generate("strong")
        self.assertEqual(e.exception.code, "UNKNOWN_PROFILE")
        with self.assertRaises(C.SealError) as e:
            sign("text", self.k)
        self.assertEqual(e.exception.code, "MALFORMED_INPUT")

    def test_key_files_roundtrip(self):
        k = C.load_keys(self.k.to_json())
        self.assertEqual(k.public, self.k.public)
        self.assertTrue(verify(DATA, sign(DATA, k), self.k.public.to_json()).ok)

    def test_self_check_catches_a_broken_signer(self):
        real = C._sign1
        C._sign1 = lambda name, sk, msg: real(name, sk, msg + b"x")
        try:
            with self.assertRaises(C.SealError) as e:
                sign(DATA, self.k)
            self.assertEqual(e.exception.code, "SELF_CHECK_FAILED")
        finally:
            C._sign1 = real


class TestContentRule(Base):
    """SPEC §1.1: never seal certificates or public keys (where recognisable)."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        import datetime
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization as S
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        k = ec.generate_private_key(ec.SECP256R1())
        n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
        t = datetime.datetime(2026, 12, 11, tzinfo=datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1)
                .not_valid_before(t).not_valid_after(t + datetime.timedelta(days=1)).sign(k, hashes.SHA256()))
        csr = x509.CertificateSigningRequestBuilder().subject_name(n).sign(k, hashes.SHA256())
        spki = k.public_key().public_bytes(S.Encoding.DER, S.PublicFormat.SubjectPublicKeyInfo)
        cls.refused = {
            "der cert": cert.public_bytes(S.Encoding.DER), "pem cert": cert.public_bytes(S.Encoding.PEM),
            "der csr": csr.public_bytes(S.Encoding.DER), "pem csr": csr.public_bytes(S.Encoding.PEM),
            "der spki": spki, "pem spki": k.public_key().public_bytes(S.Encoding.PEM, S.PublicFormat.SubjectPublicKeyInfo),
            "pem rsa pub": b"-----BEGIN RSA PUBLIC KEY-----\nMAo=\n-----END RSA PUBLIC KEY-----\n",
            "jwk": json.dumps({"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}).encode(),
            "jwks": json.dumps({"keys": [{"kty": "EC"}]}).encode(),
            "ssh": b"ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(32)) + b" user@host\n",
            "own pub file": cls.k.public.to_json().encode(),
        }

    def test_sign_refuses(self):
        for what, blob in self.refused.items():
            with self.assertRaises(C.SealError, msg=what) as e:
                sign(blob, self.k)
            self.assertEqual(e.exception.code, "CONTENT_REFUSED", what)

    def test_verify_refuses_even_a_valid_signature(self):
        blob = self.refused["der cert"]
        L = []
        for i, a in enumerate((1, 2)):
            name = C.ALGS[a][0]
            sk = C._private_from_bytes(name, self.k.private[name])[0]
            L.append((a, C._sign1(name, sk, C.signed_bytes(self.k.public, i, blob))))
        r = verify(blob, build(1, L), self.k.public)
        self.assertEqual(r.code, "CONTENT_REFUSED")

    def test_ordinary_data_not_refused(self):
        for blob in (b"", b"\x30\x03\x02\x01\x05", b'{"a": 1}', b'{"keys": [1, 2]}', b"ssh-ed25519 is a word", b"ssh-ed25519 AAAAB3NzaC1yc2E=",
                     b"-----BEGIN PGP SIGNED MESSAGE-----\n", os.urandom(4096)):
            self.assertIsNone(C.content_refusal(blob), blob[:40])
            self.assertTrue(verify(blob, sign(blob, self.k), self.k.public).ok)


class TestGenerative(Base):
    def test_every_truncation(self):
        for n in range(len(self.s)):
            r = verify(DATA, self.s[:n], self.k.public)
            self.assertFalse(r.ok, n)
            self.assertIn(r.code, {"TRUNCATED"}, n)

    def test_every_header_byte_value(self):
        for pos in range(6):
            for v in range(256):
                if v == self.s[pos]:
                    continue
                m = bytearray(self.s)
                m[pos] = v
                r = verify(DATA, bytes(m), self.k.public)
                self.assertFalse(r.ok, (pos, v))
                exp = {0: {"BAD_MAGIC"}, 1: {"BAD_MAGIC"}, 2: {"BAD_MAGIC"}, 3: {"BAD_VERSION"},
                       4: {"UNKNOWN_PROFILE", "LAYER_ORDER", "BAD_LAYER_COUNT"}, 5: {"BAD_LAYER_COUNT"}}[pos]
                self.assertIn(r.code, exp, (pos, v, r.code))

    def test_every_layer_header_byte_value(self):
        offs = [6, 6 + 3 + 64]
        for o in offs:
            for d in range(3):
                for v in range(256):
                    if v == self.s[o + d]:
                        continue
                    m = bytearray(self.s)
                    m[o + d] = v
                    r = verify(DATA, bytes(m), self.k.public)
                    self.assertFalse(r.ok, (o, d, v))
                    self.assertIn(r.code, {"UNKNOWN_ALG", "LAYER_ORDER", "BAD_SIG_LENGTH"}, (o, d, v, r.code))

    def test_random_bit_flips(self):
        for _ in range(400):
            m = bytearray(self.s)
            p = RND.randrange(len(m))
            m[p] ^= 1 << RND.randrange(8)
            self.assertFalse(verify(DATA, bytes(m), self.k.public).ok, p)

    def test_appended_bytes(self):
        for n in (1, 2, 3, 64, 2420):
            self.assertEqual(verify(DATA, self.s + os.urandom(n), self.k.public).code, "TRAILING_BYTES")

    def test_layer_surgery(self):
        L, L2, Lm = layers_of(self.s), layers_of(self.s2), layers_of(self.sm)
        cases = {
            "removed 0": build(1, L[1:], 2), "removed 1": build(1, L[:1], 2),
            "removed + count fixed": build(1, L[:1]), "swapped": build(1, L[::-1]), "duplicated": build(1, [L[0], L[0]]),
            "added": build(1, L + [L[0]], 2), "added + count fixed": build(1, L + [L[0]]),
            "foreign layer 0": build(1, [L2[0], L[1]]), "foreign layer 1": build(1, [L[0], L2[1]]),
            "other profile layer": build(1, [Lm[0], L[1]]),
        }
        for what, seal in cases.items():
            self.assertFalse(verify(DATA, seal, self.k.public).ok, what)

    def test_key_substitution_each_layer(self):
        for name in ("ed25519", "ml-dsa-44"):
            keys = dict(self.k.public.keys)
            keys[name] = self.k2.public.keys[name]
            pub = C.PublicKeys("base", keys)
            r = verify(DATA, self.s, pub)
            self.assertEqual(r.code, "LAYER_INVALID", name)
            self.assertEqual([v for _, v in r.layers], [False, False], name)   # B changed: both layers fail

    def test_seal_of_other_data(self):
        for _ in range(20):
            d = os.urandom(RND.randrange(0, 300))
            self.assertEqual(verify(d, self.s, self.k.public).code, "LAYER_INVALID")

    def test_random_data_roundtrip_and_one_bit(self):
        for _ in range(40):
            d = bytearray(os.urandom(RND.randrange(1, 5000)))
            s = sign(bytes(d), self.k)
            self.assertTrue(verify(bytes(d), s, self.k.public).ok)
            d[RND.randrange(len(d))] ^= 1 << RND.randrange(8)
            self.assertEqual(verify(bytes(d), s, self.k.public).code, "LAYER_INVALID")

    def test_random_garbage_seals(self):
        for _ in range(500):
            n = RND.randrange(0, 3000)
            g = bytes(RND.randrange(256) for _ in range(n))
            if RND.random() < 0.5:
                g = b"OSS\x01" + g
            self.assertFalse(verify(DATA, g, self.k.public).ok)


class TestKeyFiles(Base):
    """Closed JSON key files (SPEC §6): every level, every type, encodings."""

    def mutants(self, text):
        d = json.loads(text)
        junk = [None, 1, 1.5, True, [], {}, "", "x", [1], {"a": 1}]
        out = []
        for k in list(d) + ["new"]:
            for j in junk:
                e = json.loads(text)
                e[k] = j
                out.append(e)
            e = json.loads(text)
            e.pop(k, None)
            out.append(e)
        for a in list(d["keys"]) + ["new", "ed448"]:
            for j in junk + ["AAAA", "AA==", d["keys"].get(a, "A") + "=", "+/+/", d["keys"].get(a, "AA")[:-1]]:
                e = json.loads(text)
                e["keys"][a] = j
                out.append(e)
            e = json.loads(text)
            e["keys"].pop(a, None)
            out.append(e)
        for p in ("medio", "lungo", "BASE", "", "base "):
            e = json.loads(text)
            e["profile"] = p
            out.append(e)
        for v in ("0.1", "0.1.1", "1.0.0"):
            e = json.loads(text)
            e["version"] = v
            out.append(e)
        e = json.loads(text)
        e["format"] = "oss-private-keys" if e["format"] == "oss-public-keys" else "oss-public-keys"
        out.append(e)
        return [json.dumps(x) for x in out]

    def test_public_file_mutants(self):
        good = self.k.public.to_json()
        n = 0
        for t in self.mutants(good):
            if json.loads(t) == json.loads(good):
                continue
            r = verify(DATA, self.s, t)
            self.assertEqual(r.code, "BAD_KEYS", t[:200])
            n += 1
        self.assertGreater(n, 100)

    def test_private_file_mutants(self):
        good = self.k.to_json()
        for t in self.mutants(good):
            if json.loads(t) == json.loads(good):
                continue
            with self.assertRaises(C.SealError, msg=t[:200]) as e:
                C.load_keys(t)
            self.assertEqual(e.exception.code, "BAD_KEYS")

    def test_duplicate_member_and_non_json(self):
        good = self.k.public.to_json()
        for t in (good[:-1] + ',"profile":"base"}', good[:-1] + ',"keys":{}}', "[]", "null", "NaN", '{"a":NaN}',
                  b"\xff\xfe", good.encode("utf-16"), good + "x", ""):
            self.assertEqual(verify(DATA, self.s, t).code, "BAD_KEYS", t[:60])

    def test_wrong_length_keys(self):
        d = json.loads(self.k.public.to_json())
        for n in (0, 31, 33, 1311, 1313):
            e = json.loads(json.dumps(d))
            e["keys"]["ed25519" if n < 100 else "ml-dsa-44"] = C.b64u(os.urandom(n))
            self.assertEqual(verify(DATA, self.s, json.dumps(e)).code, "BAD_KEYS")

    def test_standard_base64_rejected(self):
        d = json.loads(self.k.public.to_json())
        raw = self.k.public.keys["ml-dsa-44"]
        d["keys"]["ml-dsa-44"] = base64.b64encode(raw).decode()
        if d["keys"]["ml-dsa-44"] != C.b64u(raw):
            self.assertEqual(verify(DATA, self.s, json.dumps(d)).code, "BAD_KEYS")


    def test_non_canonical_trailing_bits_rejected(self):
        """Same bytes, other text: the unused low bits of the last base64url character set (RFC 4648 §3.5)."""
        A = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        d = json.loads(self.k.public.to_json())
        s = d["keys"]["ed25519"]
        alt = s[:-1] + A[A.index(s[-1]) ^ 1]
        self.assertEqual(C.unb64u(s, "k"), base64.urlsafe_b64decode(alt + "="))   # positive control: same bytes
        d["keys"]["ed25519"] = alt
        r = verify(DATA, self.s, json.dumps(d))
        self.assertEqual(r.code, "BAD_KEYS")
        self.assertIn("non-canonical", r.reason)


class TestLungo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not HAVE_SLH:
            if REQUIRE_SLH:
                raise AssertionError("OSS_REQUIRE_SLH=1 but the slh-dsa package is not importable")
            raise unittest.SkipTest("optional slh-dsa not installed (profile lungo)")
        cls.k = generate("lungo")
        cls.s = sign(DATA, cls.k)

    def test_valid(self):
        r = verify(DATA, self.s, self.k.public)
        self.assertEqual((r.ok, r.profile), (True, "lungo"))
        self.assertEqual(len(r.layers), 3)
        self.assertEqual(len(self.s), 6 + 9 + 64 + 3309 + 7856)

    def test_two_families_broken_slh_holds(self):
        forged = b"forged 2"
        L = []
        for i, a in enumerate((1, 3, 5)):
            name = C.ALGS[a][0]
            if a in (1, 3):
                sk = C._private_from_bytes(name, self.k.private[name])[0]
                L.append((a, C._sign1(name, sk, C.signed_bytes(self.k.public, i, forged))))
            else:
                L.append((a, layers_of(self.s)[2][1]))   # replay the real SLH layer from another data
        r = verify(forged, build(3, L), self.k.public)
        self.assertEqual(r.code, "LAYER_INVALID")
        self.assertEqual(r.layers, [("ed25519", True), ("ml-dsa-65", True), ("slh-dsa-sha2-128s", False)])

    def test_strip_slh_and_downgrade_to_medio(self):
        L = layers_of(self.s)
        medio_pub = C.PublicKeys("medio", {a: self.k.public.keys[a] for a in ("ed25519", "ml-dsa-65")})
        r = verify(DATA, build(2, L[:2]), medio_pub)
        self.assertEqual(r.code, "LAYER_INVALID")    # B and M_i carry profile and n: both layers fail
        self.assertEqual([v for _, v in r.layers], [False, False])
        self.assertEqual(verify(DATA, build(3, L[:2], 3), self.k.public).code, "TRUNCATED")
        self.assertEqual(verify(DATA, build(2, L[:2]), self.k.public).code, "PROFILE_MISMATCH")

    def test_slh_private_key_root_checked(self):
        d = json.loads(self.k.to_json())
        raw = bytearray(C.unb64u(d["keys"]["slh-dsa-sha2-128s"], "k"))
        raw[-1] ^= 1
        d["keys"]["slh-dsa-sha2-128s"] = C.b64u(bytes(raw))
        with self.assertRaises(C.SealError) as e:
            C.load_keys(json.dumps(d))
        self.assertEqual(e.exception.code, "BAD_KEYS")


class TestStrictJson(unittest.TestCase):
    def test_the_same_limits_on_every_python(self):
        for text in ("[" * 513 + "]" * 513, "[" * 100000, '{"a":1,"a":2}', "NaN", "1e400", "1" * 4301, '"\\ud800"', '"\\ufffe"', "\ufeff{}",
                     b"\xef\xbb\xbf{}", b"\xff", "", "{} x", None, 7):
            with self.assertRaises(C.SealError) as e:
                C.strict_json(text, "BAD_KEYS")
            self.assertEqual(e.exception.code, "BAD_KEYS")
        self.assertEqual(C.strict_json(b'{"a":[1,2.5,null]}', "X"), {"a": [1, 2.5, None]})
        C.strict_json("[" * 512 + "]" * 512, "X")
        jwk = lambda n: b'{"kty":"OKP","x":' + b"[" * n + b"]" * n + b"}"   # noqa: E731
        self.assertEqual([C.content_refusal(jwk(n)) for n in (1, 511, 512, 100000)], ["JWK (SPEC \u00a71.1)"] * 2 + [None] * 2)


class TestBackendMissing(unittest.TestCase):
    def test_slh_missing_is_not_valid_and_not_invalid(self):
        import sys
        saved = sys.modules.get("slhdsa")
        sys.modules["slhdsa"] = None     # import fails
        saved_env = os.environ.get("OSS_SLH_BACKEND")
        os.environ["OSS_SLH_BACKEND"] = "pure"   # and liboqs, if present, is not used
        try:
            pub = C.PublicKeys("lungo", {"ed25519": bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"), "ml-dsa-65": b"\x00" * 1952,
                                         "slh-dsa-sha2-128s": b"\x00" * 32})
            seal = build(3, [(1, b"\x00" * 64), (3, b"\x00" * 3309), (5, b"\x00" * 7856)])
            r = verify(DATA, seal, pub)
            self.assertEqual(r.code, "LAYER_INVALID")   # a failing layer decides before the missing one
            if not HAVE_SLH:
                with self.assertRaises(C.SealError) as e:
                    generate("lungo")
                self.assertEqual(e.exception.code, "BACKEND_UNAVAILABLE")
            r = C.check_layers(pub, [("slh-dsa-sha2-128s", b"m", b"\x00" * 7856, None)])
            self.assertEqual((r.ok, r.code), (False, "BACKEND_UNAVAILABLE"))
            self.assertEqual(r.layers, [("slh-dsa-sha2-128s", None)])
        finally:
            if saved_env is None:
                del os.environ["OSS_SLH_BACKEND"]
            else:
                os.environ["OSS_SLH_BACKEND"] = saved_env
            if saved is None:
                del sys.modules["slhdsa"]
            else:
                sys.modules["slhdsa"] = saved


if __name__ == "__main__":
    unittest.main()
