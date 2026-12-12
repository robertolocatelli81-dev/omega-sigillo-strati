# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""SLH-DSA-SHA2-128s on both backends: liboqs (C, through ctypes) and slh-dsa (pure Python).
NIST ACVP vectors on each backend present, signatures crossed between them, backend choice closed."""
import json
import os
import unittest
from unittest import mock

from _util import HAVE_SLH, ROOT

from sigillo_strati import core as C
from sigillo_strati import generate, sign, verify

HAVE_LIBOQS = C._load_liboqs() is not None
# In CI the job "veloce" sets OSS_REQUIRE_LIBOQS=1: a missing liboqs is then a failure, not a skip.
REQUIRE_LIBOQS = os.environ.get("OSS_REQUIRE_LIBOQS") == "1"
with open(os.path.join(ROOT, "vectors", "nist-acvp-slh-dsa-sha2-128s.json")) as f:
    NIST = json.load(f)
h = bytes.fromhex
SLH = "slh-dsa-sha2-128s"


class _Backend:
    def __init__(self, name):
        self.name = name

    def __enter__(self):
        self.saved = os.environ.get("OSS_SLH_BACKEND")
        os.environ["OSS_SLH_BACKEND"] = self.name

    def __exit__(self, *a):
        if self.saved is None:
            del os.environ["OSS_SLH_BACKEND"]
        else:
            os.environ["OSS_SLH_BACKEND"] = self.saved


def backends():
    out = []
    if HAVE_LIBOQS:
        out.append("liboqs")
    elif REQUIRE_LIBOQS:
        raise AssertionError("OSS_REQUIRE_LIBOQS=1 but liboqs was not found (OSS_LIBOQS or the system search)")
    if HAVE_SLH:
        out.append("pure")
    return out


class TestNistVectors(unittest.TestCase):
    def test_vector_file_is_whole(self):
        self.assertEqual((len(NIST["keyGen"]), len(NIST["sigGen"]), len(NIST["sigVer"])), (10, 14, 14))
        self.assertEqual(sum(not t["testPassed"] for t in NIST["sigVer"]), 12)

    def test_sigver_and_siggen_on_every_backend(self):
        bs = backends()
        if not bs:
            raise unittest.SkipTest("no SLH-DSA backend here")
        for b in bs:
            with _Backend(b):
                for t in NIST["sigVer"]:
                    got = C.verify1(SLH, h(t["pk"]), h(t["message"]), h(t["signature"]), h(t["context"]))
                    self.assertEqual(got, t["testPassed"], f"{b} sigVer tcId {t['tcId']} {t['reason']}")
                for t in NIST["sigGen"]:
                    self.assertIs(C.verify1(SLH, h(t["pk"]), h(t["message"]), h(t["signature"]), h(t["context"])),
                                  True, f"{b} sigGen tcId {t['tcId']}")

    def test_positive_control_the_bench_can_fail(self):
        """A verifier that always says yes disagrees with NIST on the 12 negative cases."""
        with mock.patch.object(C, "verify1", lambda *a: True):
            agree = sum(C.verify1(SLH, b"", b"", b"", b"") == t["testPassed"] for t in NIST["sigVer"])
        self.assertEqual(agree, 2)

    def test_keygen_from_seeds(self):
        if not HAVE_SLH:
            raise unittest.SkipTest("deriving from seeds needs slh-dsa")
        for t in NIST["keyGen"]:
            sk = C.slh_keypair_from_seeds(h(t["skSeed"]), h(t["skPrf"]), h(t["pkSeed"]))
            self.assertEqual((sk, sk[32:]), (h(t["sk"]), h(t["pk"])), t["tcId"])


class TestCrossed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (HAVE_LIBOQS and HAVE_SLH):
            if REQUIRE_LIBOQS and HAVE_SLH:
                raise AssertionError("OSS_REQUIRE_LIBOQS=1 but liboqs was not found")
            raise unittest.SkipTest("needs both liboqs and slh-dsa")

    def test_seal_made_by_one_verifies_with_the_other(self):
        for maker, checker in (("liboqs", "pure"), ("pure", "liboqs")):
            with _Backend(maker):
                k = generate("lungo")
                s = sign(b"data", k)
            with _Backend(checker):
                self.assertTrue(verify(b"data", s, k.public).ok, f"{maker} -> {checker}")
                r = verify(b"date", s, k.public)
                self.assertEqual((r.ok, r.code), (False, "LAYER_INVALID"))
                self.assertEqual(r.layers[2], (SLH, False))
                # the same private key file is read by the other backend
                self.assertTrue(verify(b"x", sign(b"x", C.load_keys(k.to_json())), k.public).ok)

    def test_root_flip_refused_by_both(self):
        with _Backend("liboqs"):
            d = json.loads(generate("lungo").to_json())
        raw = bytearray(C.unb64u(d["keys"][SLH], "k"))
        raw[-1] ^= 1
        d["keys"][SLH] = C.b64u(bytes(raw))
        for b in ("liboqs", "pure"):
            with _Backend(b), self.assertRaises(C.SealError) as e:
                C.load_keys(json.dumps(d))
            self.assertEqual(e.exception.code, "BAD_KEYS", b)


class TestChoiceClosed(unittest.TestCase):
    def test_unknown_choice_refused(self):
        for v in ("", "LIBOQS", "c", "auto "):
            with _Backend(v):
                with self.assertRaises(C.SealError) as e:
                    C._slh_backend()
                self.assertEqual(e.exception.code, "BACKEND_UNAVAILABLE", repr(v))

    def test_forced_liboqs_absent_is_not_executable(self):
        with _Backend("liboqs"), mock.patch.dict(os.environ, {"OSS_LIBOQS": os.path.join(ROOT, "no-such-liboqs")}):
            with self.assertRaises(C.SealError) as e:
                C._slh_backend()
            self.assertEqual(e.exception.code, "BACKEND_UNAVAILABLE")
            r = C.check_layers(C.PublicKeys("lungo", {"ed25519": b"\x02" + b"\x00" * 31, "ml-dsa-65": b"\x00" * 1952,
                                                      SLH: b"\x00" * 32}), [(SLH, b"m", b"\x00" * 7856, None)])
            self.assertEqual((r.ok, r.code, r.layers), (False, "BACKEND_UNAVAILABLE", [(SLH, None)]))

    def test_liboqs_that_fails_the_nist_answer_is_not_used(self):
        """A liboqs that computes SLH-DSA wrong (as one built on Windows without its toolchain file did) is refused:
        auto falls back to the pure backend, forced liboqs is not executable."""
        if not HAVE_LIBOQS:
            raise unittest.SkipTest("needs liboqs")
        lib = C._load_liboqs()
        self.assertTrue(C._kat_ok(lib))
        with mock.patch.object(C, "_oqs_verify", lambda *a: False):
            self.assertFalse(C._kat_ok(lib))
        with mock.patch.object(C, "_oqs_verify", lambda *a: True):
            self.assertFalse(C._kat_ok(lib))
        with mock.patch.dict(C._LIBOQS, clear=True), mock.patch.object(C, "_kat_ok", lambda lib: False):
            with _Backend("liboqs"), self.assertRaises(C.SealError) as e:
                C._slh_backend()
            self.assertEqual(e.exception.code, "BACKEND_UNAVAILABLE")
            if HAVE_SLH:
                with _Backend("auto"):
                    self.assertEqual(C._slh_backend()[0], "pure")

    def test_a_signature_that_does_not_verify_never_leaves(self):
        """Signing verifies its own output: a fault (simulated) gives BACKEND_UNAVAILABLE, not a seal."""
        bs = backends()
        if not bs:
            raise unittest.SkipTest("no SLH-DSA backend here")
        for b in bs:
            with _Backend(b):
                k = generate("lungo")
                key = k.key_object(SLH)
                if b == "liboqs":
                    with mock.patch.object(C, "_oqs_verify", lambda *a: False), self.assertRaises(C.SealError) as e:
                        C._sign1(SLH, key, b"m")
                else:
                    with mock.patch.object(type(key.pubkey), "verify_pure", lambda *a, **k: False), \
                            self.assertRaises(C.SealError) as e:
                        C._sign1(SLH, key, b"m")
                self.assertEqual(e.exception.code, "BACKEND_UNAVAILABLE", b)


if __name__ == "__main__":
    unittest.main()
