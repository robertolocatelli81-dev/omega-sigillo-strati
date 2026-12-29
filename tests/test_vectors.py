# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Published vectors (vectors/oss-0.1.0.json, and oss-0.2.0.json for what SPEC v0.2.0 refuses): keys re-derived from the rule, every seal and negative case re-checked."""
import importlib.util
import json
import os
import unittest

from _util import HAVE_SLH, REQUIRE_SLH, ROOT

from sigillo_strati import core as C
from sigillo_strati.containers import verify_cose, verify_jws
from sigillo_strati.stamp import verify_stamped

V = json.load(open(os.path.join(ROOT, "vectors", "oss-0.1.0.json"), encoding="utf-8"))
_spec = importlib.util.spec_from_file_location("make_vectors", os.path.join(ROOT, "tools", "make_vectors.py"))
MV = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(MV)
DATA = bytes.fromhex(V["data_hex"])
V2 = json.load(open(os.path.join(ROOT, "vectors", "oss-0.2.0.json"), encoding="utf-8"))
DATA2 = bytes.fromhex(V2["data_hex"])


def can(profile):
    return profile != "lungo" or HAVE_SLH


class TestVectors(unittest.TestCase):
    def test_count(self):
        self.assertEqual(sorted(V["profiles"]), ["base", "lungo", "medio"])
        self.assertEqual(len(V["negative"]), 11)

    def test_keys_follow_the_rule(self):
        for p, e in V["profiles"].items():
            if not can(p):
                if REQUIRE_SLH:
                    self.fail("OSS_REQUIRE_SLH=1 but slh-dsa missing")
                continue
            self.assertEqual(json.loads(MV.test_keys(p).public.to_json()), e["public_keys"], p)

    def test_positive(self):
        for p, e in V["profiles"].items():
            if not can(p):
                continue
            r = C.verify(DATA, bytes.fromhex(e["native_hex"]), json.dumps(e["public_keys"]))
            self.assertEqual(r.code, "OK", p)
            self.assertEqual(C.binding(C.load_public_keys(json.dumps(e["public_keys"]))).hex(), e["binding_hex"])
            if "jws" in e:
                self.assertTrue(verify_jws(DATA, e["jws"], json.dumps(e["public_keys"])).ok, p)
                self.assertTrue(verify_cose(DATA, bytes.fromhex(e["cose_hex"]), json.dumps(e["public_keys"])).ok, p)

    def test_negative(self):
        for n in V["negative"]:
            pk = V["extra_public_keys"].get(n["keys"]) or V["profiles"][n["keys"]]["public_keys"]
            r = C.verify(bytes.fromhex(n["data_hex"]), bytes.fromhex(n["seal_hex"]), json.dumps(pk))
            self.assertEqual(r.code, n["code"], n["what"])

    def test_v020(self):
        """interop/js reads the same file and must give the same codes."""
        self.assertEqual((len(V2["negative"]), sum(n["code"] == "OK" for n in V2["negative"])), (26, 3))
        for n in V2["negative"]:
            pk, data, seal = V2["extra_public_keys"][n["keys"]], bytes.fromhex(n["data_hex"]), bytes.fromhex(n["seal_hex"])
            check = {"native": verify_stamped, "jws": verify_jws, "cose": verify_cose}[n["form"]]
            self.assertEqual(check(data, seal, json.dumps(pk)).code, n["code"], n["what"])

    def test_the_order_of_the_key_is_what_refuses(self):
        """The same signatures under the library alone: a mixed-order key is loaded, and one of its two seals verifies."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import ed25519
        got = {}
        for n in [n for n in V2["negative"] if n["keys"] not in ("containers", "spelling")]:
            pub = C.PublicKeys("base", {a: C.unb64u(v, a) for a, v in V2["extra_public_keys"][n["keys"]]["keys"].items()})
            if n["seal_hex"].startswith("4f5353"):
                m, sig = C.signed_bytes(pub, 0, DATA2), bytes.fromhex(n["seal_hex"])[9:73]
                try:
                    ed25519.Ed25519PublicKey.from_public_bytes(pub.keys["ed25519"]).verify(sig, m)
                    got[n["what"]] = True
                except InvalidSignature:
                    got[n["what"]] = False
                self.assertIs(C.verify1("ed25519", pub.keys["ed25519"], m, sig), n["code"] == "OK", n["what"])
        self.assertEqual({k for k, v in got.items() if v}, {
            "positive control: a good seal", "mixed-order key, valid on both equations", "small-order key, R = identity and S = 0",
            "the identity as y = p + 1", "R of small order"})


if __name__ == "__main__":
    unittest.main()
