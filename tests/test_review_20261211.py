# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Findings of the independent review of 2026-12-11: each test fails on d19f467 and passes after the fix."""
import base64
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from _util import ROOT

from cryptography.exceptions import UnsupportedAlgorithm

from sigillo_strati import cbor, generate, sign, sign_cose, sign_jws, verify, verify_cose, verify_jws
from sigillo_strati import containers as K
from sigillo_strati import core as C

DATA = b"review payload 2026-12-11"
ENV = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"), PYTHONDONTWRITEBYTECODE="1")
P = 2 ** 255 - 19
Y8 = 2707385501144840649318225287225658788936804267575313519463743609750303402022


def cli(*args):
    p = subprocess.run([sys.executable, "-m", "sigillo_strati.cli", *args], capture_output=True, env=ENV)
    return p.returncode, p.stderr.decode()


def cose_build(keys, body, sign_prot=None, data=DATA):
    """COSE_Sign with an arbitrary body protected header, correctly signed by every layer of `keys`."""
    bp = cbor.dumps(body)
    sigs = []
    for a in C._profile_algs(keys.profile):
        sp = cbor.dumps({1: K.COSE_ALG[a], **(sign_prot or {})})
        sigs.append([sp, {}, K._sign_raw(a, keys.private[a], K._sig_structure(bp, sp, data))])
    return cbor.dumps(cbor.Tag(98, [bp, {}, data, sigs]))


class TestReview(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.k = generate("base")
        cls.j = json.loads(sign_jws(DATA, cls.k))
        cls.c = sign_cose(DATA, cls.k)

    # JWS "alg" of any JSON type: a named refusal, never an exception
    def test_jws_alg_of_every_type(self):
        for alg in (["Ed25519"], {"a": 1}, 1, None, True, 1.5):
            d = json.loads(json.dumps(self.j))
            h = json.loads(base64.urlsafe_b64decode(d["signatures"][0]["protected"] + "=="))
            h["alg"] = alg
            d["signatures"][0]["protected"] = C.b64u(json.dumps(h).encode())
            r = verify_jws(DATA, json.dumps(d), self.k.public)
            self.assertEqual((r.ok, r.code), (False, "UNKNOWN_ALG"), alg)

    def test_jws_nan_refused(self):
        d = dict(self.j, x=float("nan"))
        self.assertEqual(verify_jws(DATA, json.dumps(d), self.k.public).code, "MALFORMED_JWS")

    # a missing ML-DSA backend is BACKEND_UNAVAILABLE (exit 74), never LAYER_INVALID and never an exception
    def test_mldsa_module_missing(self):
        s = sign(DATA, self.k)
        with mock.patch.object(C, "_mldsa_cls", side_effect=C.BackendUnavailable("no ML-DSA")):
            r = verify(DATA, s, self.k.public)
        self.assertEqual((r.ok, r.code, r.layers[1]), (False, "BACKEND_UNAVAILABLE", ("ml-dsa-44", None)))

    def test_mldsa_not_in_backend(self):
        class NoBackend:
            @staticmethod
            def from_public_bytes(b):
                raise UnsupportedAlgorithm("ML-DSA-44 is not supported by this backend.")
            from_seed_bytes = from_public_bytes
        s = sign(DATA, self.k)
        with mock.patch.object(C, "_mldsa_cls", return_value=(NoBackend, NoBackend)):
            for f, blob in ((verify, s), (verify_jws, json.dumps(self.j)), (verify_cose, self.c)):
                self.assertEqual(f(DATA, blob, self.k.public).code, "BACKEND_UNAVAILABLE", f.__name__)
            with self.assertRaises(C.BackendUnavailable):
                C.load_keys(self.k.to_json())

    # Ed25519 public keys of small order or non-canonical: refused at load (a layer under them verifies forgeries)
    def test_weak_ed25519_public_keys(self):
        ys = [0, 1, P - 1, Y8, P - Y8]
        weak = [y.to_bytes(32, "little") for y in ys] + [(y | 1 << 255).to_bytes(32, "little") for y in ys]
        weak += [(P + 1).to_bytes(32, "little"), (2 ** 255 - 1).to_bytes(32, "little")]
        pj = json.loads(self.k.public.to_json())
        for pk in weak:
            pj["keys"]["ed25519"] = C.b64u(pk)
            with self.assertRaises(C.SealError) as e:
                C.load_public_keys(json.dumps(pj))
            self.assertEqual(e.exception.code, "BAD_KEYS")
        # why: under the identity point, R = identity and S = 0 verify for any message
        from cryptography.hazmat.primitives.asymmetric import ed25519
        ident = (1).to_bytes(32, "little")
        ed25519.Ed25519PublicKey.from_public_bytes(ident).verify(ident + bytes(32), b"never signed")
        self.assertTrue(C.load_public_keys(self.k.public.to_json()))   # a real key still loads

    # content rule: forms that OpenSSL / OpenSSH read as certificates or keys
    def test_content_rule_more_forms(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        import datetime
        sk = ed25519.Ed25519PrivateKey.generate()
        n = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "t")])
        now = datetime.datetime(2026, 12, 11, tzinfo=datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(sk.public_key()).serial_number(1)
                .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1)).sign(sk, None))
        der = cert.public_bytes(serialization.Encoding.DER)
        pem = cert.public_bytes(serialization.Encoding.PEM)
        raw = sk.public_key().public_bytes_raw()
        blob = lambda t, rest: base64.b64encode(len(t).to_bytes(4, "big") + t + rest).decode()   # noqa: E731
        ssh = f"ssh-ed25519 {blob(b'ssh-ed25519', len(raw).to_bytes(4, 'big') + raw)} me@host\n".encode()
        cert_t = b"ssh-ed25519-cert-v01@openssh.com"
        ssh_cert = cert_t + b" " + blob(cert_t, os.urandom(200)).encode() + b" me@host\n"
        jwk = b'{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}'
        hidden = {"old PEM label X509 CERTIFICATE": pem.replace(b"CERTIFICATE", b"X509 CERTIFICATE"),
                  "DER certificate + trailing bytes": der + b"\n",
                  "OpenSSH certificate": ssh_cert,
                  "authorized_keys, two lines and a comment": b"# keys\n" + ssh + ssh,
                  "authorized_keys line with options": b'from="10.0.0.1",no-pty ' + ssh,
                  "JWK after a UTF-8 BOM": b"\xef\xbb\xbf" + jwk,
                  "SubjectPublicKeyInfo DER + trailing bytes": sk.public_key().public_bytes(
                      serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) + b"x"}
        for what, content in hidden.items():
            self.assertTrue(C.content_refusal(content), what)
            with self.assertRaises(C.SealError) as e:
                sign(content, self.k)
            self.assertEqual(e.exception.code, "CONTENT_REFUSED", what)
        for ok in (b"my key, for the record:\n" + ssh, b"ssh-ed25519 is the key type we use\n", b"ssh-ed25519 AAAA\n", b"run: ssh-ed25519 " + b"A" * 40,
                   b"0" * 100, b"\x30\x82\xff\xff", b"\x30\x84" + b"\xff" * 4, b"\x30"):
            self.assertIsNone(C.content_refusal(ok), ok[:40])

    # verify side of the content rule in both containers (sign refuses it, so the seal is built around the check)
    def test_containers_verify_refuses_certificate_content(self):
        pem = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
        with mock.patch.object(K, "content_refusal", return_value=None):
            j, c = sign_jws(pem, self.k), sign_cose(pem, self.k)
        self.assertEqual(verify_jws(pem, j, self.k.public).code, "CONTENT_REFUSED")
        self.assertEqual(verify_cose(pem, c, self.k.public).code, "CONTENT_REFUSED")

    # COSE header rules that had no test
    def test_cose_profile_label_checked(self):
        o = K._oss(self.k.public)
        blob = cose_build(self.k, {2: ["oss"], "oss": dict(o, profile="medio")})
        self.assertEqual(verify_cose(DATA, blob, self.k.public).code, "PROFILE_MISMATCH")
        self.assertTrue(verify_cose(DATA, cose_build(self.k, {2: ["oss"], "oss": o}), self.k.public).ok)   # control

    def test_cose_crit_in_signer_header(self):
        o = K._oss(self.k.public)
        blob = cose_build(self.k, {2: ["oss"], "oss": o}, sign_prot={2: [4]})
        self.assertEqual(verify_cose(DATA, blob, self.k.public).code, "UNKNOWN_CRITICAL")

    def test_cose_label_in_both_headers(self):
        v = cbor.loads(self.c)
        v.value[1] = {2: ["oss"]}
        self.assertEqual(verify_cose(DATA, cbor.dumps(v), self.k.public).code, "MALFORMED_COSE")
        v = cbor.loads(self.c)
        v.value[3][0][1] = {1: -19}
        self.assertEqual(verify_cose(DATA, cbor.dumps(v), self.k.public).code, "MALFORMED_COSE")

    # CLI: invalid UTF-8 in a JWS is malformed (as in the API); a crash is exit 74, never exit 1
    def test_cli_jws_not_utf8_and_crashes(self):
        with tempfile.TemporaryDirectory() as d:
            p = lambda n: os.path.join(d, n)   # noqa: E731
            self.assertEqual(cli("keygen", "--out", p("k"), "--public", p("pub"))[0], 0)
            with open(p("d"), "wb") as f:
                f.write(DATA)
            self.assertEqual(cli("sign", "--keys", p("k"), "--in", p("d"), "--out", p("s"), "--format", "jws")[0], 0)
            with open(p("s"), "rb") as f:
                j = f.read()
            with open(p("bad"), "wb") as f:
                f.write(j[:-1] + b',"x":"\xff"}')
            self.assertEqual(cli("verify", "--public", p("pub"), "--in", p("d"), "--seal", p("s"))[0], 0)   # control
            self.assertEqual(cli("verify", "--public", p("pub"), "--in", p("d"), "--seal", p("bad"))[0], 2)
            os.mkdir(p("dir"))
            rc, err = cli("sign", "--keys", p("k"), "--in", p("d"), "--out", p("dir"), "--force")
            self.assertEqual(rc, 74, err)
            self.assertNotIn("Traceback", err)


if __name__ == "__main__":
    unittest.main()
