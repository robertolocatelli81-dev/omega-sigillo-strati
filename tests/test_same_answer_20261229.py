# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""What the review of 2026-12-29 found the two verifiers to answer differently, on the Python side; the comparison itself
is tools/differential.py (CI job interop-js)."""
import contextlib
import io
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _util as U  # noqa: E402
import tsa_locale as T  # noqa: E402

sys.path.insert(0, os.path.join(U.ROOT, "tools"))

from sigillo_strati import cbor, cli, containers as K, core as C  # noqa: E402

DATA = b"a document"


class TestContentRule(unittest.TestCase):
    """SPEC §1.1 rule 5."""
    @classmethod
    def setUpClass(cls):
        import differential
        cls.forms = differential.contents()

    def test_every_form_the_library_reads_is_recognised(self):
        """The shape refuses at least what cryptography loads (the rule before): the forms and 4 000 changed copies."""
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        rng, seen = random.Random(1), 0
        ders = [d for d in self.forms if d[:1] == b"\x30" and C.content_refusal(d)]
        self.assertEqual(len(ders), 7)   # certificate, request, CRL, three SubjectPublicKeyInfo, RSAPublicKey
        for n in range(4000):
            d = bytearray(rng.choice(ders))
            if n >= len(ders):
                d[rng.randrange(len(d))] ^= 1 << rng.randrange(8)
            for load in (x509.load_der_x509_certificate, x509.load_der_x509_csr, x509.load_der_x509_crl, load_der_public_key):
                try:
                    load(bytes(d))
                except Exception:
                    continue
                seen += 1
                self.assertIsNotNone(C.content_refusal(bytes(d)), bytes(d).hex())
        self.assertGreater(seen, 1000)

    def test_shapes(self):
        oid, bits, null = T.oid("1.2.3"), T.tlv(3, b"\0x"), b"\x05\0"
        alg = T.seq(oid, null)
        for der, want in ((T.seq(alg, bits), True), (T.seq(T.seq(), alg, bits), True), (T.seq(T.seq(oid), bits) + b"x", True),
                          (T.seq(alg, bits) + bytes(1 << 20), True), (b"\x30\x81\x0c" + T.seq(alg, bits)[2:], True),
                          (T.seq(alg, bits, null), False), (T.seq(T.seq(), alg, bits, null), False), (T.seq(alg), False),
                          (T.seq(T.seq(null), bits), False), (T.seq(T.seq(), bits), False), (T.seq(alg, null, bits), False),
                          (T.seq(alg, bits)[:-1], False), (T.set_of(alg, bits), False), (b"\x30\x80" + alg + bits, False),
                          (b"\x30\x85\0\0\0\0\x0c" + alg + bits, False), (T.seq(alg, b"\x03\x7f"), False),
                          (T.seq(T.tlv(2, b"\1" * 128), T.intero(3)), True), (T.seq(T.tlv(2, b"\1" * 127), T.intero(3)), False),
                          (T.seq(T.tlv(2, b"\1" * 128)), False), (T.seq(T.tlv(2, b"\1" * 128), T.intero(3), T.intero(3)), False)):
            self.assertIs(C.content_refusal(der) is not None, want, der[:40].hex())

    def test_text_forms(self):
        ssh = next(f for f in self.forms if f.startswith(b"ssh-ed25519"))
        for data, want in ((ssh, True), (ssh.rstrip() + b"=", True), (b"# c\r\r\n \x0b\n" + ssh + b"\r" + ssh, True), (ssh + b"\nx", False),
                           (ssh.replace(b" ", b"\xa0"), False), (b"ssh-rsa" + ssh[11:], False), (b"\n#\n", False),
                           (b'{"kty":' + b"9" * 5000 + b"}", True), (b'{"a":NaN,"kty":1}', True), (b'{"a":nan,"kty":1}', False),
                           (b'{"kty":1,}', False), (b"\xef\xbb\xbf" * 2 + b'{"kty":1}', False), (b'{"format":"oss-private-keys"}', True)):
            self.assertIs(C.content_refusal(data) is not None, want, data[:60])
        pad = b" " * ((1 << 20) - 9)
        self.assertEqual([C.content_refusal(pad + x) is not None for x in (b'{"kty":1}', b' {"kty":1}')], [True, False])


class TestCose(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = C.generate("base")
        cls.v = cbor.loads(K.sign_cose(DATA, cls.keys)).value

    def code(self, *change):
        body, _, _, sigs = self.v
        v = [body, {}, DATA, [list(s) for s in sigs]]
        for where, value in change:
            if where == "body":
                v[1] = value
            else:
                v[3][0][1] = value
        return K.verify_cose(DATA, cbor.dumps(cbor.Tag(98, v)), self.keys.public).code

    def test_crit_is_protected(self):
        """RFC 9052 §3.1: "crit" MUST be placed in the protected bucket."""
        self.assertEqual(self.code(), "OK")
        for where in ("body", "signature"):
            self.assertEqual(self.code((where, {4: b"k"})), "OK")
            for crit in (["oss"], [], [4], 1):
                self.assertEqual(self.code((where, {2: crit})), "MALFORMED_COSE")
        body = cbor.loads(self.v[0])     # and with no protected one, the first reason of SPEC §8.2 that applies
        v = [cbor.dumps({"oss": body["oss"]}), {2: ["oss"]}, DATA, [list(s) for s in self.v[3]]]
        self.assertEqual(K.verify_cose(DATA, cbor.dumps(cbor.Tag(98, v)), self.keys.public).code, "MALFORMED_COSE")
        v[1] = {}
        self.assertEqual(K.verify_cose(DATA, cbor.dumps(cbor.Tag(98, v)), self.keys.public).code, "BINDING_MISSING")

    def test_a_label_is_not_a_boolean(self):
        """True == 1 in Python: a map {true: -19} was read as {1: -19}."""
        for raw in (b"\xa1\xf5\x32", b"\xa1\xf4\x32", b"\xa2\x01\x32\xf5\x32"):
            self.assertRaisesRegex(cbor.CBORError, "map key of type bool", cbor.loads, raw)
        self.assertEqual(cbor.loads(b"\xa1\x01\xf5"), {1: True})
        body, _, _, sigs = self.v
        s = self.keys.key_object("ed25519").sign(K._sig_structure(body, b"\xa1\xf5\x32", DATA))
        v = cbor.Tag(98, [body, {}, DATA, [[b"\xa1\xf5\x32", {}, s], list(sigs[1])]])
        self.assertEqual(K.verify_cose(DATA, cbor.dumps(v), self.keys.public).code, "MALFORMED_COSE")


class TestEmptyValues(unittest.TestCase):
    def test_refused_by_every_command(self):
        with tempfile.TemporaryDirectory() as d:
            k, o = os.path.join(d, "k"), os.path.join(d, "o")
            for argv in (["keygen", "--out", k, "--public="], ["keygen", "--out", k, "--public", ""], ["sign", "--keys", k, "--in", k, "--out="],
                         ["verify", "--public", k, "--in", k, "--seal", k, "--tsa-ca="], ["verify", "--public", k, "--in", k, "--seal", k, "--tsa-ca", ""],
                         ["time-request", "--public", k, "--in", k, "--seal", k, "--out="],
                         ["time-attach", "--public", k, "--in", k, "--seal", k, "--reply", k, "--tsa-ca", k, "--out="]):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    self.assertEqual(cli.main(argv), 2, argv)
                self.assertIn("is empty", err.getvalue(), argv)
                self.assertEqual(os.listdir(d), [], argv)
            with contextlib.redirect_stdout(io.StringIO()):   # "=" at the end of a value is not an empty value
                self.assertEqual(cli.main(["keygen", "--out", k + "=", f"--public={o}="]), 0)
            self.assertEqual(sorted(os.listdir(d)), ["k=", "o="])


if __name__ == "__main__":
    unittest.main()
