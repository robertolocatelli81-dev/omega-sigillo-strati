# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Published vectors (vectors/oss-0.1.0.json): keys re-derived from the rule, every seal and negative case re-checked."""
import importlib.util
import json
import os
import unittest

from _util import HAVE_SLH, REQUIRE_SLH, ROOT

from sigillo_strati import core as C
from sigillo_strati.containers import verify_cose, verify_jws

V = json.load(open(os.path.join(ROOT, "vectors", "oss-0.1.0.json"), encoding="utf-8"))
_spec = importlib.util.spec_from_file_location("make_vectors", os.path.join(ROOT, "tools", "make_vectors.py"))
MV = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(MV)
DATA = bytes.fromhex(V["data_hex"])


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


if __name__ == "__main__":
    unittest.main()
