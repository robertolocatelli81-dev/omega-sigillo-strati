# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Stamped seal of SPEC §10: first what must pass, then each rule broken alone and in pairs. The TSA is made here."""
import contextlib
import hashlib
import io
import json
import os
import random
import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _util as U  # noqa: E402
import tsa_locale as T  # noqa: E402

import sigillo_strati as S  # noqa: E402
from sigillo_strati import cli, core, stamp  # noqa: E402

NOW = 1_798_000_000   # 2026-12-23
DATA = b"invoice 42, total 100.00 EUR\n"


def imprint(data, seal, pub, name="sha512"):
    """T of SPEC §10, written here from its text and not with the functions under test."""
    t = b"\x58\xcb" + b"OSS-v1/time" + core.binding(pub) + hashlib.sha512(data).digest() + hashlib.sha512(seal).digest()
    assert len(t) == 2 + 203
    return hashlib.new(name, t).digest()


class TestWithoutLibrary(unittest.TestCase):
    """What holds without pq-scitt too."""
    @classmethod
    def setUpClass(cls):
        cls.keys = S.generate("base")
        cls.pub, cls.seal = cls.keys.public, S.sign(DATA, cls.keys)

    def test_split_is_closed(self):
        for blob, code in ((b"OST\x01", "TRUNCATED"), (b"OST\x01\0\0\0", "TRUNCATED"), (b"OST\x01" + bytes(4), "TIME_INVALID"),
                           (b"OST\x01\0\x10\0\x01" + b"x" * 9, "TIME_INVALID"), (b"OST\x01\0\0\0\x05abcd", "TRUNCATED"),
                           (b"OST\x02\0\0\0\x01a" + self.seal, "BAD_MAGIC"), (b"OST\x01\0\0\0\x01a", "TRUNCATED"),
                           (b"OST\x01\0\0\0\x01a" + b"OST\x01\0\0\0\x01a" + self.seal, "BAD_MAGIC"), ("text", "MALFORMED_INPUT"),
                           (7, "MALFORMED_INPUT"), (b"", "TRUNCATED")):
            r = stamp.verify_stamped(DATA, blob, self.pub, b"")
            self.assertEqual((r.ok, r.code), (False, code), blob)
        self.assertEqual(stamp.split_stamped(b"OST\x01\0\x10\0\0" + bytes(1 << 20) + b"s"), (bytes(1 << 20), b"s"))

    def test_never_ignored(self):
        some = b"OST\x01\0\0\0\x01a" + self.seal
        r = stamp.verify_stamped(DATA, some, self.pub)
        self.assertEqual((r.ok, r.code, r.time), (False, "TIME_NOT_CHECKED", None))
        r = stamp.verify_stamped(DATA, self.seal, self.pub, b"anchors")
        self.assertEqual((r.ok, r.code), (False, "TIME_MISSING"))
        r = stamp.verify_stamped(DATA, self.seal, self.pub)
        self.assertEqual((r.ok, r.code, r.time, r.tsa), (True, "OK", None, None))
        self.assertEqual(S.verify(DATA, some, self.pub).code, "BAD_MAGIC")          # the native verifier does not read it
        for anchors in (None, b""):          # a seal proved wrong keeps its reason
            self.assertEqual(stamp.verify_stamped(DATA + b"!", some, self.pub, anchors).code, "LAYER_INVALID")

    def test_library_missing(self):
        some = b"OST\x01\0\0\0\x01a" + self.seal
        with mock.patch.dict(sys.modules, {"pq_scitt": None, "pq_scitt.scitt": None}):
            r = stamp.verify_stamped(DATA, some, self.pub, b"")
            self.assertEqual((r.ok, r.code), (False, "BACKEND_UNAVAILABLE"))
            self.assertRaisesRegex(S.SealError, "BACKEND_UNAVAILABLE", stamp.time_request, DATA, self.seal, self.pub)
            self.assertRaisesRegex(S.SealError, "BACKEND_UNAVAILABLE", stamp.attach_stamp, DATA, self.seal, b"", self.pub, b"")

    def test_library_present_when_required(self):
        if U.REQUIRE_TIME:
            self.assertTrue(U.HAVE_TIME, "pq-scitt is missing in a job that asks for it")

    def test_command_line_is_closed(self):
        for argv in (["verify", "--public", "a", "--public", "b", "--in", "c", "--seal", "d"],
                     ["verify", "--public", "a", "--public=b", "--in", "c", "--seal", "d"], ["verify", "--pub", "a", "--in", "c", "--seal", "d"]):
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(cli.main(argv), 2)
            self.assertRegex(err.getvalue(), "given twice: --public|required: --public")
        with tempfile.TemporaryDirectory() as d:          # a prefix of an option is refused by every command, and writes nothing
            k, o = os.path.join(d, "k"), os.path.join(d, "o")
            for argv in (["keygen", "--prof", "base", "--out", k, "--public", o], ["sign", "--key", k, "--in", k, "--out", o],
                         ["sign", "--keys", k, "--in", k, "--out", o, "--form", "jws"],
                         ["time-request", "--pub", k, "--in", k, "--seal", k, "--out", o],
                         ["time-attach", "--public", k, "--in", k, "--seal", k, "--out", o, "--reply", k, "--tsa", k]):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertEqual(cli.main(argv), 2, argv)
                self.assertRegex(err.getvalue(), "unrecognized arguments|required: --", argv)
                self.assertEqual(os.listdir(d), [], argv)
        self.assertEqual(cli.MAX_INPUT, 4 << 30)          # README: "up to 4 GiB"

    def test_now_is_an_integer_or_the_input_is_malformed(self):
        some = b"OST\x01\0\0\0\x01a" + self.seal
        for now in (1.5e9, float(NOW), "x", True, -1, 253402300800, 10 ** 30, float("nan"), [NOW]):
            r = stamp.verify_stamped(DATA, some, self.pub, b"anchors", now)
            self.assertEqual((r.ok, r.code), (False, "MALFORMED_INPUT"), now)


@unittest.skipUnless(U.HAVE_TIME, "needs pq-scitt")
class TestStamp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = S.generate("base")
        cls.pub, cls.seal = cls.keys.public, S.sign(DATA, cls.keys)
        cls.ca = T.certificato("test root", ca=True)
        cls.tsa = T.certificato("test TSA", cls.ca)
        cls.anchors = T.pem(cls.ca[1])

    def token(self, when=NOW, digest=None, name="sha512", tsa=None, accuracy=None, **kw):
        digest = imprint(DATA, self.seal, self.pub, name) if digest is None else digest
        return T.token(T.tstinfo(digest, when, name, accuracy), tsa or self.tsa, **kw)

    def blob(self, token=None, seal=None):
        token = self.token() if token is None else token
        return b"OST\x01" + struct.pack(">I", len(token)) + token + (self.seal if seal is None else seal)

    def outcome(self, blob, data=DATA, anchors=None, now=NOW, pub=None):
        r = S.verify_stamped(data, blob, pub or self.pub, anchors or self.anchors, now)
        self.assertEqual(r.ok, r.code == "OK")
        self.assertEqual(r.time is None, not r.ok)
        return r.code

    def test_good(self):
        r = S.verify_stamped(DATA, self.blob(), self.pub, self.anchors, NOW)
        self.assertEqual((r.ok, r.code, r.time, r.tsa), (True, "OK", "2026-12-23T04:26:40Z", "test TSA"))
        r = S.verify_stamped(DATA, self.blob(self.token(accuracy=2)), self.pub, self.anchors, NOW)
        self.assertEqual(r.time, "2026-12-23T04:26:42Z")                 # rounded towards the later time
        for name in ("sha256", "sha384"):
            self.assertEqual(self.outcome(self.blob(self.token(name=name))), "OK")

    def test_request_and_attach(self):
        q = S.time_request(DATA, self.seal, self.pub)
        self.assertEqual(q.count(imprint(DATA, self.seal, self.pub)), 1)
        self.assertEqual(S.attach_stamp(DATA, self.seal, T.risposta(t := self.token()), self.pub, self.anchors, NOW), self.blob(t))
        for reply, code in ((T.risposta(t, 2), "TIME_INVALID"), (b"", "TIME_INVALID"), (t, "TIME_INVALID"),
                            (T.risposta(self.token(digest=bytes(64))), "TIME_INVALID")):
            with self.assertRaises(S.SealError) as e:
                S.attach_stamp(DATA, self.seal, reply, self.pub, self.anchors, NOW)
            self.assertEqual(e.exception.code, code)
        with self.assertRaises(S.SealError) as e:
            S.time_request(DATA + b"!", self.seal, self.pub)
        self.assertEqual(e.exception.code, "LAYER_INVALID")

    def test_what_the_token_covers(self):
        other = S.generate("base")
        again = S.sign(DATA, self.keys)                       # same keys and data, another seal (ML-DSA is hedged)
        self.assertNotEqual(again, self.seal)
        self.assertEqual(self.outcome(self.blob(seal=again)), "TIME_INVALID")
        h = hashlib.sha512
        t = b"OSS-v1/time" + core.binding(self.pub) + h(DATA).digest() + h(self.seal).digest()
        for wrong in (DATA, self.seal, t, b"\x58\xcb" + t[:-1], b"\x58\xcb" + t.replace(core.binding(self.pub), core.binding(other.public)),
                      b"\x58\xcb" + t.replace(h(DATA).digest(), h(b"x").digest()), b"\x58\xcb" + t.replace(h(self.seal).digest(), h(b"x").digest())):
            self.assertEqual(self.outcome(self.blob(self.token(digest=h(wrong).digest()))), "TIME_INVALID")
        self.assertEqual(self.outcome(self.blob(self.token(digest=h(b"\x58\xcb" + t).digest()))), "OK")
        self.assertEqual(self.outcome(self.blob(), pub=other.public), "LAYER_INVALID")

    def test_times_and_trust(self):
        self.assertEqual(self.outcome(self.blob(self.token(NOW + 300))), "OK")
        self.assertEqual(self.outcome(self.blob(self.token(NOW + 301))), "TIME_INVALID")
        self.assertEqual(self.outcome(self.blob(), now=NOW + 10 ** 7), "OK")
        self.assertEqual(self.outcome(self.blob(), anchors=T.pem(T.certificato("test root", ca=True)[1])), "TIME_INVALID")
        for bad in (b"", b"x", b"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n", "text", 7, [b"x"], {}, 1.5):
            r = S.verify_stamped(DATA, self.blob(), self.pub, bad, NOW)
            self.assertEqual((r.ok, r.code), (False, "BAD_ANCHORS"), bad)
        old = T.certificato("old TSA", self.ca, fino=NOW - 1)
        self.assertEqual(self.outcome(self.blob(self.token(tsa=old))), "TIME_INVALID")
        self.assertEqual(self.outcome(self.blob(self.token(NOW - 10, tsa=old))), "OK")

    def test_every_certificate_named_is_of_the_path(self):
        """RFC 5035: the names after the signer's limit the path. pq-scitt 0.5.0 read the first alone; `openssl ts -verify`
        refuses the tokens refused here, but a list that leaves out an issuer of the path, (tsa, ca), which it accepts."""
        sub = T.certificato("test sub", self.ca, ca=True)
        tsa = T.certificato("test TSA 2", sub)
        stranger = T.certificato("stranger", ca=True)

        def names(*certs, v=2, serial=None):
            h = hashlib.sha256 if v == 2 else hashlib.sha1
            ids = [T.seq(T.tlv(4, h(T.der(c)).digest()), *([] if serial is None else [T.seq(T.seq(T.tlv(0xA4, c.issuer.public_bytes())),
                                                                                       T.intero(c.serial_number + serial))])) for _, c in certs]
            return T.seq(T.oid("1.2.840.113549.1.9.16.2." + ("47" if v == 2 else "12")), T.set_of(T.seq(T.seq(*ids))))

        def code(*attributes, given=(sub,)):
            return self.outcome(self.blob(self.token(tsa=tsa, ess=None, extra=attributes, certi=[c for _, c in given])))
        for v in (1, 2):
            for good in ((tsa,), (tsa, sub), (tsa, sub, self.ca)):
                self.assertEqual(code(names(*good, v=v)), "OK")
                self.assertEqual(code(names(*good, v=v, serial=0)), "OK")
            for bad in ((tsa, self.ca), (tsa, stranger), (tsa, sub, stranger), (tsa, stranger, sub), (tsa, sub, self.ca, stranger), (sub, tsa), (stranger,), ()):
                self.assertEqual(code(names(*bad, v=v)), "TIME_INVALID", (v, len(bad)))
                self.assertEqual(code(names(*bad, v=v), given=(sub, stranger)), "TIME_INVALID", (v, len(bad)))
            self.assertEqual(code(names(tsa, sub, v=v, serial=1)), "TIME_INVALID")
        self.assertEqual(code(names(tsa, v=1), names(tsa, sub, v=2)), "OK")          # both attributes are read
        for bad in ((tsa, stranger), (stranger,), (sub,), ()):
            self.assertEqual(code(names(*bad, v=1), names(tsa, v=2)), "TIME_INVALID")
            self.assertEqual(code(names(tsa, v=1), names(*bad, v=2)), "TIME_INVALID")
        v1 = lambda *values: T.seq(T.oid("1.2.840.113549.1.9.16.2.12"), T.tlv(0x31, b"".join(values)))   # noqa: E731
        for odd in (v1(), v1(b"\x05\0"), v1(T.seq()), v1(T.seq(b"\x05\0")), v1(T.seq(T.seq(b"\x05\0"))),
                    v1(*[T.seq(T.seq(T.seq(T.tlv(4, hashlib.sha1(T.der(tsa[1])).digest()))))] * 2)):
            self.assertEqual(code(odd, names(tsa)), "TIME_INVALID", odd.hex())

    def test_another_version_of_the_library(self):
        """Every private name of pq-scitt this module uses is asked for first: without one, no traceback and no verdict."""
        import re
        from pq_scitt.scitt import timestamp
        with open(stamp.__file__, encoding="utf-8") as f:
            used = set(re.findall(r"\bts\.(_\w+|OID_\w+)", f.read()))
        self.assertEqual(used, set(stamp._PRIVATE))
        blob = self.blob()
        for name in stamp._PRIVATE:
            value = getattr(timestamp, name)
            delattr(timestamp, name)
            try:
                self.assertEqual(self.outcome(blob), "BACKEND_UNAVAILABLE", name)
            finally:
                setattr(timestamp, name, value)
        import pq_scitt
        for other in ("0.5.0", "0.6.0", "0.7.2", "0.7.1rc1", "0.7.1.post1", " 0.7.1", "", None):
            with mock.patch.object(pq_scitt, "__version__", other):
                self.assertEqual(self.outcome(blob), "BACKEND_UNAVAILABLE", other)
        self.assertEqual(self.outcome(blob), "OK")

    def test_pairs(self):
        """A layer that cannot be evaluated and a token proved wrong: the proof comes first; with a good token, no OK."""
        def missing(name, *a, **kw):
            if name == "ml-dsa-44":
                raise core.BackendUnavailable("not here")
            return real(name, *a, **kw)
        real = core.verify1
        with mock.patch.object(core, "verify1", missing):
            self.assertEqual(self.outcome_partial(self.blob()), "BACKEND_UNAVAILABLE")
            self.assertEqual(self.outcome_partial(self.blob(self.token(firma_xor=1))), "TIME_INVALID")
            self.assertEqual(S.verify_stamped(DATA, self.blob(), self.pub).code, "BACKEND_UNAVAILABLE")
            self.assertEqual(self.outcome_partial(self.seal), "BACKEND_UNAVAILABLE")
        self.assertEqual(self.outcome(self.blob(self.token(firma_xor=1)), data=DATA + b"!"), "LAYER_INVALID")

    def outcome_partial(self, blob):
        r = S.verify_stamped(DATA, blob, self.pub, self.anchors, NOW)
        self.assertFalse(r.ok)
        return r.code

    def test_every_byte_counts(self):
        """No changed byte of a stamped seal gives OK, except in the parts of a token that nothing signs and no rule reads."""
        good, rng = self.blob(), random.Random(20261229)
        n = 8 + struct.unpack(">I", good[4:8])[0]
        for i in list(range(n)) + sorted(rng.sample(range(n, len(good)), 60)):
            b = bytearray(good)
            b[i] ^= 1 << rng.randrange(8)
            self.assertNotEqual(self.outcome(bytes(b)), "OK", i)
        for cut in [*range(0, 40), *rng.sample(range(40, len(good)), 60)]:
            self.assertNotEqual(self.outcome(good[:cut]), "OK", cut)
        for extra in (b"\0", self.seal):
            self.assertEqual(self.outcome(good + extra), "TRAILING_BYTES")

    def test_the_clock_is_the_default(self):
        with mock.patch.object(stamp._clock, "time", return_value=NOW + 0.9):
            self.assertEqual(S.verify_stamped(DATA, self.blob(), self.pub, self.anchors).code, "OK")
            self.assertEqual(S.verify_stamped(DATA, self.blob(self.token(NOW + 300)), self.pub, self.anchors).code, "OK")
            self.assertEqual(S.verify_stamped(DATA, self.blob(self.token(NOW + 301)), self.pub, self.anchors).code, "TIME_INVALID")

    def test_command_line(self):
        with tempfile.TemporaryDirectory() as d:
            p = lambda n: os.path.join(d, n)   # noqa: E731

            def write(n, b):
                with open(p(n), "wb") as f:
                    f.write(b)

            def run(*argv):
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    rc = cli.main([p(a[1:]) if a.startswith("@") else a for a in argv])
                return rc, out.getvalue() + err.getvalue()
            now = int(__import__("time").time())
            for n, b in (("pub", self.pub.to_json().encode()), ("data", DATA), ("seal", self.seal), ("ca", self.anchors),
                         ("reply", T.risposta(self.token(now))), ("refused", T.risposta(self.token(now), 2)),
                         ("jws", S.sign_jws(DATA, self.keys).encode())):
                write(n, b)
            base = ["--public", "@pub", "--in", "@data"]
            self.assertEqual(run("time-request", *base, "--seal", "@seal", "--out", "@q")[0], 0)
            with open(p("q"), "rb") as f:
                self.assertEqual(f.read(), S.time_request(DATA, self.seal, self.pub))
            self.assertEqual(run("time-request", *base, "--seal", "@seal", "--out", "@q")[0], 2)            # no overwrite
            attach = ["time-attach", *base, "--seal", "@seal", "--tsa-ca", "@ca", "--out", "@stamped"]
            self.assertEqual(run(*attach, "--reply", "@refused")[0], 1)
            self.assertFalse(os.path.exists(p("stamped")))
            self.assertEqual(run(*attach, "--reply", "@reply")[0], 0)
            for seal, more, rc, code in (("@stamped", ["--tsa-ca", "@ca"], 0, "OK"), ("@stamped", [], 74, "TIME_NOT_CHECKED"),
                                         ("@stamped", ["--tsa-ca", "@data"], 2, "BAD_ANCHORS"), ("@seal", [], 0, "OK"),
                                         ("@seal", ["--tsa-ca", "@ca"], 1, "TIME_MISSING"), ("@jws", ["--tsa-ca", "@ca"], 1, "TIME_MISSING"),
                                         ("@jws", [], 0, "OK")):
                got, out = run("verify", *base, "--seal", seal, *more, "--json")
                d_ = json.loads(out)
                self.assertEqual((got, d_["code"], d_["ok"]), (rc, code, rc == 0), (seal, more))
                self.assertEqual(d_["time"] is not None, seal == "@stamped" and rc == 0)
            self.assertIn("existed by 20", run("verify", *base, "--seal", "@stamped", "--tsa-ca", "@ca")[1])
            self.assertEqual(run("verify", *base, "--seal", "@seal", "--tsa-ca", "@none")[0], 2)
            for seal in ("@seal", "@stamped"):          # an empty value is a file that does not exist, not "no anchors"
                self.assertEqual(run("verify", *base, "--seal", seal, "--tsa-ca=")[0], 2, seal)


if __name__ == "__main__":
    unittest.main()
