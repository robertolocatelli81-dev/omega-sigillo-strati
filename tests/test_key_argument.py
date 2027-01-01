# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""0.2.1: a private key given by mistake as an argument is a usage error, before anything is read or written, and is not repeated."""
import base64
import contextlib
import io
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import unittest

from _util import ROOT

from sigillo_strati import cli
from sigillo_strati._nucleo.arguments import KEY_AS_ARGUMENT, private_keys
from sigillo_strati._nucleo.programs import which_absolute

COMMANDS = {"keygen": ["--profile", "--out", "--public"], "sign": ["--keys", "--in", "--out", "--format"],
            "verify": ["--public", "--in", "--seal", "--format", "--tsa-ca"], "time-request": ["--public", "--in", "--seal", "--out"],
            "time-attach": ["--public", "--in", "--seal", "--out", "--reply", "--tsa-ca"]}
FLAGS = {"sign": ["--force"], "verify": ["--json"], "time-request": ["--force"], "time-attach": ["--force"]}
PROGRAMS = ("tools/make_refusals.py", "tools/make_vectors.py", "tools/differential.py", "tools/mutants.py", "bench/ablation.py")


def keys():
    """One key in each form, made here: what is given, and the characters that must not come back"""
    raw = os.urandom(64)
    b64 = base64.b64encode(b"\x00\xff" + raw[:30]).decode()   # letters of both cases, always
    pem = "-----BEGIN " + "PRIVATE KEY-----\n" + b64 + "\n-----END " + "PRIVATE KEY-----\n"
    numbers = json.dumps(list(raw))
    return [([raw[:32].hex()], raw[:32].hex()), ([b64], b64), ([pem], b64), (pem.split(), b64), ([numbers], numbers)]


def shows(out, secret):
    secret, out = "".join(secret.split()), "".join(out.split())
    return any(secret[i:i + 20] in out for i in range(len(secret) - 19))


class TestKeyArgument(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(d.name)
        for n in "abcdefg":
            with open(n, "w", encoding="utf-8") as f:
                f.write("{}")

    def cli(self, argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            return cli.main(argv), out.getvalue()

    def test_every_option_is_in_this_list(self):
        for cmd, options in COMMANDS.items():
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                cli.main([cmd, "--help"])
            self.assertEqual(set(re.findall(r"--[a-z-]+", out.getvalue())), {*options, *FLAGS.get(cmd, []), "--help"}, cmd)

    def test_refused_in_every_place_before_anything_is_done(self):
        before = sorted(os.listdir())
        for key, secret in keys():
            one, rest = key[0], key[1:]
            self.assertEqual(self.cli(key), (2, f"sigillo: {KEY_AS_ARGUMENT}\n"))
            for cmd, options in COMMANDS.items():
                good = [x for o, v in zip(options, "abcdefg") for x in (o, v)]
                lists = [[cmd, *good, *key], [cmd, *good, "--zz=" + one, *rest], [cmd, *good, "--" + one, *rest]]
                lists += [[cmd, *good, f + "=" + one, *rest] for f in FLAGS.get(cmd, [])]
                for i, o in enumerate(options):
                    others = good[:2 * i] + good[2 * i + 2:]
                    lists += [[cmd, *others, o, *key], [cmd, *others, o + "=" + one, *rest], [cmd, *good, o, *key]]   # the last: given twice
                for argv in lists:
                    rc, out = self.cli(argv)
                    self.assertEqual((rc, out), (2, f"sigillo: {KEY_AS_ARGUMENT}\n"))
                    self.assertFalse(shows(out, secret))
        self.assertEqual(sorted(os.listdir()), before)

    def test_a_name_is_repeated_as_before(self):
        self.assertEqual(self.cli(["verify", "--public", "a", "--in", "absent.bin", "--seal", "b"]), (2, "sigillo: file not found: absent.bin\n"))
        name = "./" + "aB" * 22   # the form of a key, with ./ before it: a file
        self.assertEqual(self.cli(["verify", "--public", "a", "--in", name, "--seal", "b"]), (2, f"sigillo: file not found: {name}\n"))

    def test_the_programs_of_the_repository(self):
        for program in PROGRAMS:
            for key, secret in keys()[:2]:
                p = subprocess.run([sys.executable, os.path.join(ROOT, *program.split("/")), *key], capture_output=True, text=True, timeout=120)
                self.assertEqual((p.returncode, p.stdout, p.stderr), (2, "", KEY_AS_ARGUMENT + "\n"), program)
        self.assertEqual(sorted(os.listdir()), list("abcdefg"))

    @unittest.skipUnless(which_absolute("node"), "needs node")
    def test_the_javascript_rule_gives_the_same_answer(self):
        r, cases = random.Random(20270101), [k for k, _ in keys()]
        pieces = ["a", "aB" * 22, "0f" * 21, "0f" * 22, "-", "=", "/", ".", ".json", " ", "\n", "\\n", ":", "0x4f, ", "79, ", "é", "--in=", "./",
                  "S" + "A" * 55, "-----BEGIN X-----", "-----END X-----", "1" * 43, "_" * 5, "b/", "+"]
        cases += [["".join(r.choice(pieces) * r.choice((1, 1, 1, 31)) for _ in range(r.randint(1, 4))) for _ in range(r.randint(1, 3))] for _ in range(4000)]
        want = [bool(private_keys(c)) for c in cases]
        self.assertGreater(min(want.count(True), want.count(False)), 500)
        module = "file://" + ("/" if os.name == "nt" else "") + os.path.join(ROOT, "interop", "js", "arguments.mjs").replace(os.sep, "/")
        code = ("import { privateKeyArgument } from %s; let s = ''; for await (const b of process.stdin.setEncoding('utf8')) s += b;"
                "console.log(JSON.stringify(JSON.parse(s).map((c) => privateKeyArgument(c, []))))") % json.dumps(module)
        p = subprocess.run([which_absolute("node"), "--input-type=module", "-e", code], input=json.dumps(cases), capture_output=True, text=True, timeout=120)
        self.assertEqual(p.returncode, 0, p.stderr[-600:])
        self.assertEqual([c for c, a, b in zip(cases, want, json.loads(p.stdout)) if a != b], [])


if __name__ == "__main__":
    unittest.main()
