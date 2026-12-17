# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Review of 2026-12-12: NIST keyGen on liboqs, bytes-like inputs on both backends, OSS_LIBOQS that is not a file."""
import ctypes
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from _util import HAVE_SLH, ROOT

from sigillo_strati import core as C
from sigillo_strati import generate, sign

HAVE_LIBOQS = C._load_liboqs() is not None
REQUIRE_LIBOQS = os.environ.get("OSS_REQUIRE_LIBOQS") == "1"
SLH = "slh-dsa-sha2-128s"
h = bytes.fromhex
with open(os.path.join(ROOT, "vectors", "nist-acvp-slh-dsa-sha2-128s.json")) as f:
    NIST = json.load(f)


def _env(**kw):
    e = dict(os.environ)
    e.update(kw)
    return e


class TestKeyGenOnLiboqs(unittest.TestCase):
    def test_nist_keygen_with_the_seeds_fed_as_randomness(self):
        """liboqs has no keygen-from-seeds call: its randombytes is replaced for the 10 NIST cases, then restored."""
        if not HAVE_LIBOQS:
            if REQUIRE_LIBOQS:
                raise AssertionError("OSS_REQUIRE_LIBOQS=1 but liboqs was not found")
            raise unittest.SkipTest("needs liboqs")
        lib = C._load_liboqs()
        rb_t = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
        lib.OQS_randombytes_custom_algorithm.argtypes, lib.OQS_randombytes_custom_algorithm.restype = [rb_t], None
        lib.OQS_randombytes_switch_algorithm.argtypes = [ctypes.c_char_p]
        lib.OQS_randombytes_switch_algorithm.restype = ctypes.c_int
        feed = bytearray()

        def give(p, n):
            for i in range(n):
                p[i] = feed.pop(0) if feed else 0

        cb = rb_t(give)
        lib.OQS_randombytes_custom_algorithm(cb)
        try:
            for t in NIST["keyGen"]:
                feed[:] = h(t["skSeed"]) + h(t["skPrf"]) + h(t["pkSeed"])
                with mock.patch.dict(os.environ, {"OSS_SLH_BACKEND": "liboqs"}):
                    sk = C._new_private(SLH)
                self.assertEqual((sk, sk[32:], len(feed)), (h(t["sk"]), h(t["pk"]), 0), t["tcId"])
        finally:
            self.assertEqual(lib.OQS_randombytes_switch_algorithm(b"system"), 0)
        self.assertNotEqual(C._new_private(SLH), C._new_private(SLH))   # system randomness is back


class TestBytesLike(unittest.TestCase):
    def test_verify1_takes_bytes_like_and_never_raises(self):
        k = generate("medio")
        cases = [("ed25519", k.public.keys["ed25519"]), ("ml-dsa-65", k.public.keys["ml-dsa-65"])]
        msg = C.signed_bytes(k.public, 0, b"d")
        seal = sign(b"d", k)
        sigs = {a: s for a, s in zip(("ed25519", "ml-dsa-65"), (seal[9:9 + 64], seal[9 + 64 + 3:]))}
        msgs = {"ed25519": msg, "ml-dsa-65": C.signed_bytes(k.public, 1, b"d")}
        runs = [(a, pk, msgs[a], sigs[a], None) for a, pk in cases]
        backends = (["liboqs"] if HAVE_LIBOQS else []) + (["pure"] if HAVE_SLH else [])
        from sigillo_strati._slh_kat import CTX, MSG, PK, SIG
        for b in backends:
            runs.append((SLH + "@" + b, PK, MSG, SIG, CTX))
        for name, pk, m, s, cx in runs:
            alg, _, b = name.partition("@")
            with mock.patch.dict(os.environ, {"OSS_SLH_BACKEND": b or "auto"}):
                self.assertIs(C.verify1(alg, pk, m, s, cx), True, name)
                for conv in (bytearray, memoryview):
                    self.assertIs(C.verify1(alg, conv(pk), conv(m), conv(s), None if cx is None else conv(cx)), True,
                                  f"{name} {conv.__name__}")
                for bad in ("x", None, 5, [1]):
                    for i in range(3 if cx is None else 4):
                        args = [pk, m, s, cx]
                        args[i] = bad
                        self.assertIs(C.verify1(alg, *args), False, f"{name} arg {i} = {bad!r}")


class TestLibraryPathNotAFile(unittest.TestCase):
    def _run(self, path):
        code = "from sigillo_strati import core as C; print(C._load_liboqs())"
        p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120,
                           env=_env(OSS_LIBOQS=path, PYTHONPATH=os.path.join(ROOT, "src")))
        self.assertEqual((p.returncode, p.stdout.strip()), (0, "None"), p.stderr)

    def test_directory(self):
        with tempfile.TemporaryDirectory() as d:
            self._run(d)

    def test_fifo_does_not_block(self):
        """POSIX: a FIFO (before the fix dlopen waited for a writer: the timeout failed the test). Windows has no FIFO;
        its equivalent, a named pipe, is checked the same way."""
        if hasattr(os, "mkfifo"):
            with tempfile.TemporaryDirectory() as d:
                f = os.path.join(d, "liboqs.so")
                os.mkfifo(f)
                self._run(f)
        else:
            from multiprocessing.connection import Listener
            with Listener(family="AF_PIPE") as pipe:
                self._run(pipe.address)


class _FakeLib:
    """A liboqs stand-in that reports success but returns what a broken library could: checks after the C call."""

    def __init__(self, siglen=7856, pk=b"\x01" * 32):
        self.siglen, self.pk = siglen, pk

    def OQS_SIG_new(self, name):
        return 1

    def OQS_SIG_free(self, h):
        pass

    def OQS_SIG_sign_with_ctx_str(self, h, out, n, *a):
        n._obj.value = self.siglen
        return 0

    def OQS_SIG_keypair(self, h, pk, sk):
        ctypes.memmove(pk, self.pk, 32)
        return 0


class TestAfterTheCall(unittest.TestCase):
    def test_default_is_auto_and_auto_takes_liboqs(self):
        if not HAVE_LIBOQS:
            raise unittest.SkipTest("needs liboqs")
        with mock.patch.dict(os.environ):
            os.environ.pop("OSS_SLH_BACKEND", None)
            self.assertEqual(C._slh_backend()[0], "liboqs")

    def test_wrong_signature_length_is_not_a_signature(self):
        with self.assertRaises(C.SealError) as e:
            C._oqs_sign(_FakeLib(siglen=100), b"\x00" * 64, b"m", b"")
        self.assertEqual(e.exception.code, "BACKEND_UNAVAILABLE")
        self.assertEqual(len(C._oqs_sign(_FakeLib(), b"\x00" * 64, b"m", b"")), 7856)   # control: the fake can pass

    def test_generated_key_whose_public_half_differs_is_refused(self):
        with mock.patch.object(C, "_slh_backend", lambda: ("liboqs", _FakeLib())), self.assertRaises(C.SealError) as e:
            C._new_private(SLH)
        self.assertEqual(e.exception.code, "BACKEND_UNAVAILABLE")
        with mock.patch.object(C, "_slh_backend", lambda: ("liboqs", _FakeLib(pk=b"\x00" * 32))):
            self.assertEqual(len(C._new_private(SLH)), 64)   # control: matching halves pass

    def test_short_private_key_never_reaches_the_library(self):
        if not HAVE_LIBOQS:
            raise unittest.SkipTest("needs liboqs")
        with mock.patch.dict(os.environ, {"OSS_SLH_BACKEND": "liboqs"}), \
                mock.patch.object(C, "_oqs_sign", side_effect=AssertionError("called")):
            for n in (0, 10, 63, 65):
                with self.assertRaises(C.SealError) as e:
                    C._private_from_bytes(SLH, b"\x00" * n)
                self.assertEqual(e.exception.code, "BAD_KEYS", n)


class _Fn:
    def __init__(self, f):
        self.f = f

    def __call__(self, *a):
        return self.f(*a)


class _FakeCDLL:
    """What ctypes.CDLL could open: a liboqs without SLH-DSA (OQS_SIG_new gives NULL) or one older than 0.12."""

    def __init__(self, has_slh=True, has_ctx=True):
        self.calls = 0
        self.OQS_init = _Fn(lambda: None)
        self.OQS_SIG_new = _Fn(lambda name: 1 if has_slh else None)
        self.OQS_SIG_free = _Fn(lambda h: None)
        self.OQS_SIG_keypair = _Fn(lambda *a: -1)
        self.OQS_SIG_verify_with_ctx_str = _Fn(lambda *a: -1)
        if has_ctx:
            self.OQS_SIG_sign_with_ctx_str = _Fn(lambda *a: -1)


class TestLoading(unittest.TestCase):
    def _load(self, fake):
        with mock.patch.dict(C._LIBOQS, clear=True), mock.patch.dict(os.environ, {"OSS_LIBOQS": "liboqs-fake"}), \
                mock.patch("ctypes.CDLL", lambda path: fake):
            lib = C._load_liboqs()
            with mock.patch.dict(os.environ, {"OSS_SLH_BACKEND": "liboqs"}), self.assertRaises(C.SealError) as e:
                C._slh_backend()
            self.assertEqual(e.exception.code, "BACKEND_UNAVAILABLE")
            if HAVE_SLH:
                with mock.patch.dict(os.environ, {"OSS_SLH_BACKEND": "auto"}):
                    self.assertEqual(C._slh_backend()[0], "pure")
        return lib

    def test_liboqs_without_slh_dsa_is_not_used(self):
        self.assertIsNone(self._load(_FakeCDLL(has_slh=False)))

    def test_liboqs_older_than_ctx_functions_is_not_used(self):
        self.assertIsNone(self._load(_FakeCDLL(has_ctx=False)))

    def test_a_bare_library_name_goes_to_the_system_search(self):
        """find_library gives a bare soname on Linux ("liboqs.so.9"): it is not a path, the isfile check must not apply."""
        seen = []

        def cdll(path):
            seen.append(path)
            raise OSError("not here")

        with mock.patch.dict(C._LIBOQS, clear=True), mock.patch.dict(os.environ, {"OSS_LIBOQS": "liboqs.so.9"}), \
                mock.patch("ctypes.CDLL", cdll):
            self.assertIsNone(C._load_liboqs())
        self.assertEqual(seen, ["liboqs.so.9"])

    def test_the_answer_is_checked_once_per_path(self):
        if not HAVE_LIBOQS:
            raise unittest.SkipTest("needs liboqs")
        real = C._kat_ok
        with mock.patch.dict(C._LIBOQS, clear=True), mock.patch.object(C, "_kat_ok", side_effect=real) as k:
            for _ in range(3):
                self.assertIsNotNone(C._load_liboqs())
            self.assertEqual(k.call_count, 1)

    def test_short_public_key_never_reaches_the_library(self):
        if not HAVE_LIBOQS:
            raise unittest.SkipTest("needs liboqs")
        from sigillo_strati._slh_kat import CTX, MSG, PK, SIG
        with mock.patch.dict(os.environ, {"OSS_SLH_BACKEND": "liboqs"}), \
                mock.patch.object(C, "_oqs_verify", side_effect=AssertionError("called")):
            for pk in (PK[:31], b"", PK + b"\x00"):
                self.assertIs(C.verify1(SLH, pk, MSG, SIG, CTX), False, len(pk))

    def test_signature_of_another_length_never_reaches_the_library(self):
        """liboqs 0.16.0 read out of bounds on a short SLH-DSA signature (fixed in 0.17.0, PR #2587): the length is
        checked here first, so no signature but one of 7856 bytes reaches it."""
        if not HAVE_LIBOQS:
            raise unittest.SkipTest("needs liboqs")
        from sigillo_strati._slh_kat import CTX, MSG, PK, SIG
        with mock.patch.dict(os.environ, {"OSS_SLH_BACKEND": "liboqs"}), \
                mock.patch.object(C, "_oqs_verify", side_effect=AssertionError("called")):
            with self.assertRaises(AssertionError):   # positive control: one of 7856 bytes does reach it
                C.verify1(SLH, PK, MSG, SIG, CTX)
            for n in [*range(7856), *range(7857, 7921), 2 * 7856, 17088]:   # every other length up to 7920, and two more
                self.assertIs(C.verify1(SLH, PK, MSG, (SIG * 3)[:n], CTX), False, n)


if __name__ == "__main__":
    unittest.main()
