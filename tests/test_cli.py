# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""CLI: documented exit codes 0 / 1 / 2 / 74, private key file permissions, outputs."""
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from _util import ROOT

from sigillo_strati import cli

ENV = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"), PYTHONDONTWRITEBYTECODE="1")


def run(*args, stdin=None):
    p = subprocess.run([sys.executable, "-m", "sigillo_strati.cli", *args], capture_output=True, env=ENV, input=stdin)
    return p.returncode, p.stdout.decode(), p.stderr.decode()


class TestCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.d = cls.tmp.name
        with open(cls._p("data.bin"), "wb") as f:
            f.write(b"invoice 42, total 100.00 EUR\n")
        rc, out, err = run("keygen", "--profile", "base", "--out", cls._p("k.json"), "--public", cls._p("pub.json"))
        assert rc == 0, err

    @classmethod
    def _p(cls, name):
        return os.path.join(cls.d, name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_private_file_permissions(self):
        if os.name == "nt":
            r = subprocess.run([cli._icacls(), self._p("k.json")], capture_output=True, text=True, errors="replace")
            self.assertNotIn("Everyone", r.stdout)
            self.assertNotIn("BUILTIN\\Users", r.stdout)
            self.assertNotIn("(I)", r.stdout)       # nothing inherited from the folder
        else:
            self.assertEqual(stat.S_IMODE(os.stat(self._p("k.json")).st_mode), 0o600)

    def test_private_file_acl_ignores_username(self):
        """USERNAME is the environment's: with USERNAME=Everyone the key was granted to Everyone (before 2026-12-12).
        On POSIX the environment's equivalent is the umask: with umask 000 the key stays 0600."""
        k = self._p("k_env.json")
        if os.name != "nt":
            r = subprocess.run([sys.executable, "-m", "sigillo_strati.cli", "keygen", "--profile", "base", "--out", k,
                                "--public", self._p("pub_env.json")], capture_output=True, env=ENV,
                               preexec_fn=lambda: os.umask(0))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(stat.S_IMODE(os.stat(k).st_mode), 0o600)
            return
        r = subprocess.run([sys.executable, "-m", "sigillo_strati.cli", "keygen", "--profile", "base", "--out", k,
                            "--public", self._p("pub_env.json")], capture_output=True, env=dict(ENV, USERNAME="Everyone"))
        self.assertEqual(r.returncode, 0, r.stderr)
        acl = subprocess.run([cli._icacls(), k], capture_output=True, text=True, errors="replace").stdout
        self.assertNotIn("Everyone", acl)
        self.assertNotIn("(I)", acl)

    def test_keygen_never_overwrites(self):
        rc, _, err = run("keygen", "--out", self._p("k.json"), "--public", self._p("other.json"))
        self.assertEqual(rc, 2)
        self.assertIn("refusing to overwrite", err)

    def test_sign_verify_all_formats(self):
        for fmt in ("native", "jws", "cose"):
            seal = self._p(f"s.{fmt}")
            rc, out, err = run("sign", "--keys", self._p("k.json"), "--in", self._p("data.bin"), "--out", seal,
                               "--format", fmt, "--force")
            self.assertEqual(rc, 0, err)
            rc, out, _ = run("verify", "--public", self._p("pub.json"), "--in", self._p("data.bin"), "--seal", seal)
            self.assertEqual(rc, 0, out)
            self.assertTrue(out.startswith("VALID [OK] profile=base"), out)
            rc, out, _ = run("verify", "--public", self._p("pub.json"), "--in", self._p("data.bin"), "--seal", seal, "--json")
            j = json.loads(out)
            self.assertEqual((j["ok"], j["exit"], j["code"]), (True, 0, "OK"))

    def test_exit_1_invalid(self):
        seal = self._p("s1")
        run("sign", "--keys", self._p("k.json"), "--in", self._p("data.bin"), "--out", seal, "--force")
        with open(self._p("data2.bin"), "wb") as f:
            f.write(b"invoice 42, total 900.00 EUR\n")
        rc, out, _ = run("verify", "--public", self._p("pub.json"), "--in", self._p("data2.bin"), "--seal", seal)
        self.assertEqual(rc, 1)
        self.assertIn("NOT VALID [LAYER_INVALID]", out)
        run("keygen", "--profile", "medio", "--out", self._p("km.json"), "--public", self._p("pubm.json"))
        rc, out, _ = run("verify", "--public", self._p("pubm.json"), "--in", self._p("data.bin"), "--seal", seal)
        self.assertEqual(rc, 1)
        self.assertIn("PROFILE_MISMATCH", out)

    def test_exit_2_malformed(self):
        with open(self._p("junk"), "wb") as f:
            f.write(b"OSS\x01\x01")
        rc, out, _ = run("verify", "--public", self._p("pub.json"), "--in", self._p("data.bin"), "--seal", self._p("junk"))
        self.assertEqual(rc, 2)
        self.assertIn("TRUNCATED", out)
        rc, out, _ = run("verify", "--public", self._p("data.bin"), "--in", self._p("data.bin"), "--seal", self._p("junk"))
        self.assertEqual(rc, 2)
        self.assertIn("BAD_KEYS", out)
        rc, _, err = run("verify", "--public", self._p("nope.json"), "--in", self._p("data.bin"), "--seal", self._p("junk"))
        self.assertEqual(rc, 2)
        self.assertIn("file not found", err)
        self.assertEqual(run("frobnicate")[0], 2)
        self.assertEqual(run("sign")[0], 2)

    def test_sign_refuses_certificate_content(self):
        with open(self._p("pub_as_data"), "wb") as f:
            f.write(open(self._p("pub.json"), "rb").read())
        rc, _, err = run("sign", "--keys", self._p("k.json"), "--in", self._p("pub_as_data"), "--out", self._p("x"), "--force")
        self.assertEqual(rc, 1)
        self.assertIn("CONTENT_REFUSED", err)

    def test_stdin_and_version(self):
        rc, _, err = run("sign", "--keys", self._p("k.json"), "--in", "-", "--out", self._p("sin"), "--force", stdin=b"abc")
        self.assertEqual(rc, 0, err)
        self.assertEqual(run("--version")[0], 0)

    def test_exit_74_backend_missing(self):
        """Profile lungo verified where slh-dsa cannot be imported: the two other layers verify, the third is not
        evaluated, the CLI says so with exit 74 (never 0)."""
        code = r"""
import os, struct, sys
sys.modules["slhdsa"] = None
os.environ["OSS_SLH_BACKEND"] = "pure"   # and liboqs, if present, is not used
from sigillo_strati import core as C, cli
priv = {"ed25519": os.urandom(32), "ml-dsa-65": os.urandom(32)}
pubk = {a: C._private_from_bytes(a, v)[1] for a, v in priv.items()}
pubk["slh-dsa-sha2-128s"] = os.urandom(32)
pub = C.PublicKeys("lungo", pubk)
data = b"x"
seal = bytearray(b"OSS\x01\x03\x03")
for i, a in enumerate((1, 3)):
    n = C.ALGS[a][0]
    sig = C._sign1(n, C._private_from_bytes(n, priv[n])[0], C.signed_bytes(pub, i, data))
    seal += bytes([a]) + struct.pack(">H", len(sig)) + sig
seal += bytes([5]) + struct.pack(">H", 7856) + os.urandom(7856)
d = sys.argv[1]
open(d + "/l.pub", "w").write(pub.to_json()); open(d + "/l.seal", "wb").write(seal); open(d + "/l.dat", "wb").write(data)
sys.exit(cli.main(["verify", "--public", d + "/l.pub", "--in", d + "/l.dat", "--seal", d + "/l.seal"]))
"""
        p = subprocess.run([sys.executable, "-c", code, self.d], env=ENV, capture_output=True, text=True)
        self.assertEqual(p.returncode, 74, p.stdout + p.stderr)
        self.assertIn("BACKEND_UNAVAILABLE", p.stdout)
        self.assertIn("ed25519=ok, ml-dsa-65=ok, slh-dsa-sha2-128s=not evaluated", p.stdout)

    def test_output_is_utf8_whatever_the_code_page(self):
        """Windows writes pipes in the ANSI code page (cp1252): simulated here with PYTHONIOENCODING."""
        env = dict(ENV, PYTHONIOENCODING="cp1252")
        self.assertEqual(run("keygen", "--out", self._p("u.json"), "--public", self._p("u.pub"))[0], 0)
        with open(self._p("u.dat"), "wb") as f:
            f.write(b"u")
        self.assertEqual(run("sign", "--keys", self._p("u.json"), "--in", self._p("u.dat"), "--out", self._p("u.oss"))[0], 0)
        with open(self._p("u.dat"), "wb") as f:
            f.write(b"v")
        p = subprocess.run([sys.executable, "-m", "sigillo_strati.cli", "verify", "--public", self._p("u.pub"), "--in",
                            self._p("u.dat"), "--seal", self._p("u.oss")], capture_output=True, env=env)
        self.assertEqual(p.returncode, 1)
        self.assertIn("§", p.stdout.decode("utf-8") + p.stderr.decode("utf-8"))


class TestWindowsKeyWriter(unittest.TestCase):
    """The Windows branch of the private key writer, run on every system: os.name and the icacls process are replaced,
    so the order of the steps, the exact command and the clean-up are checked on POSIX too. What the real icacls then
    leaves on the file is checked on Windows by TestCLI."""

    def _write(self, rc=0, exc=None, said="Access is denied."):
        seen = {}

        def icacls(argv, **kw):
            seen["argv"], seen["kw"], seen["size"] = argv, kw, os.path.getsize(argv[1])
            if exc:
                raise exc
            return subprocess.CompletedProcess(argv, rc, "", said)

        with tempfile.TemporaryDirectory() as d:
            here = os.getcwd()
            os.chdir(d)                               # the key file is named without its folder, as a user would
            try:
                seen["path"] = os.path.abspath("k.json")
                with mock.patch.object(cli.os, "name", "nt"), mock.patch.object(cli.subprocess, "run", icacls), \
                        mock.patch.object(cli, "_icacls", return_value="SYS-icacls"):
                    try:
                        cli._write_private("k.json", "SECRET")
                        seen["exit"] = None
                    except cli._Fail as e:
                        seen["exit"], seen["msg"] = e.rc, e.msg
                if os.path.exists("k.json"):
                    with open("k.json", encoding="utf-8") as f:
                        seen["text"] = f.read()
            finally:
                os.chdir(here)
        return seen

    def test_acl_first_then_the_key_and_exactly_this_command(self):
        seen = self._write()
        self.assertEqual(seen["argv"], ["SYS-icacls", seen["path"], "/inheritance:r", "/grant:r",
                                        "*S-1-3-4:F", "*S-1-5-18:F", "*S-1-5-32-544:F"])
        self.assertEqual(seen["size"], 0)            # nothing of the key is in the file when its ACL is set
        self.assertEqual(seen["kw"], {"capture_output": True, "text": True, "errors": "replace"})   # nothing on the console
        self.assertEqual((seen["exit"], seen["text"]), (None, "SECRET\n"))
        if os.name == "nt":                          # the real one: a full path to a file of the system directory
            self.assertTrue(os.path.isabs(cli._icacls()) and os.path.isfile(cli._icacls()), cli._icacls())

    def test_icacls_refusing_or_not_starting_leaves_no_file(self):
        for kw in ({"rc": 5}, {"exc": FileNotFoundError(2, "no icacls")}, {"exc": PermissionError(13, "denied")}):
            seen = self._write(**kw)
            self.assertEqual(seen["exit"], 74, kw)
            self.assertNotIn("text", seen, kw)       # no file left: neither the key nor an empty one
        seen = self._write(rc=5, said="a" * 300 + "b" * 200)   # of what icacls said, the last 200 characters only
        self.assertEqual(seen["msg"], "cannot restrict the private key file ACL: " + "b" * 200)

    def test_only_regular_files_are_read(self):
        """A FIFO without a writer blocked open() for ever; /dev/zero has no end. Windows: the NUL device."""
        with tempfile.TemporaryDirectory() as d:
            paths = [d, os.devnull]
            if hasattr(os, "mkfifo"):
                paths.append(os.path.join(d, "fifo"))
                os.mkfifo(paths[-1])
            for p in paths:
                with self.assertRaises(cli._Fail) as e:
                    cli._read(p)
                self.assertEqual(e.exception.rc, 74, p)
                self.assertIn("cannot read", e.exception.msg)
            f = os.path.join(d, "f")
            with open(f, "wb") as out:
                out.write(b"12345")
            for limit, ok in ((5, True), (4, False)):
                with mock.patch.object(cli, "MAX_INPUT", limit):
                    for path in (f, "-"):
                        with mock.patch.object(cli.sys, "stdin", mock.Mock(buffer=io.BytesIO(b"12345"))):
                            if ok:
                                self.assertEqual(cli._read(path), b"12345")
                            else:
                                with self.assertRaises(cli._Fail) as e:
                                    cli._read(path)
                                self.assertEqual(e.exception.rc, 74, path)

    def _system_directory(self, answer, n=None):
        """cli._icacls() with a kernel32 whose GetSystemDirectoryW writes `answer` and returns n (default: its length)"""
        import ctypes
        seen = {}

        def get(buf, size):
            seen["size"] = size
            buf.value = answer
            return len(answer) if n is None else n(size)

        k32 = mock.Mock()
        k32.GetSystemDirectoryW = get
        with mock.patch.object(ctypes, "windll", mock.Mock(kernel32=k32), create=True):
            return cli._icacls(), seen["size"]

    def test_icacls_is_the_one_of_the_system_directory_or_nothing(self):
        d = "C:\\Windows\\System32"
        got, size = self._system_directory(d)
        self.assertEqual(got, os.path.join(d, "icacls.exe"))
        self.assertEqual(size, 32768)                # the longest path Windows has, and its final zero
        self.assertEqual(self._system_directory("X")[0], os.path.join("X", "icacls.exe"))   # any length from 1
        for n in (lambda size: 0, lambda size: size, lambda size: size + 1, lambda size: -1):
            # failure, or a buffer too small: never the bare name "icacls.exe", which Windows would search for
            self.assertRaises(OSError, self._system_directory, "", n)
            self.assertRaises(OSError, self._system_directory, d, n)

    def test_no_system_directory_leaves_no_file(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.json")
            with mock.patch.object(cli.os, "name", "nt"), \
                    mock.patch.object(cli.subprocess, "run", side_effect=AssertionError("ran")), \
                    mock.patch.object(cli, "_icacls", side_effect=OSError("no system directory")):
                with self.assertRaises(cli._Fail) as c:
                    cli._write_private(p, "SECRET")
            self.assertEqual(c.exception.rc, 74)
            self.assertFalse(os.path.exists(p))

    def test_a_writer_that_is_not_born_leaves_no_descriptor_and_no_file(self):
        opened, real = [], os.open

        def os_open(*a, **kw):
            opened.append(real(*a, **kw))
            return opened[-1]

        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.json")
            with mock.patch.object(cli.os, "open", os_open), \
                    mock.patch.object(cli.os, "fdopen", side_effect=MemoryError()):
                self.assertRaises(MemoryError, cli._write_private, p, "SECRET")
            self.assertEqual(len(opened), 1)
            self.assertRaises(OSError, os.fstat, opened[0])   # closed
            self.assertFalse(os.path.exists(p))               # and the next keygen is not refused by an empty file

    def test_a_file_that_exists_is_never_written(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "k.json")
            with open(p, "w", encoding="utf-8") as f:
                f.write("other")
            self.assertRaises(FileExistsError, cli._write_private, p, "SECRET")
            with open(p, encoding="utf-8") as f:
                self.assertEqual(f.read(), "other")


if __name__ == "__main__":
    unittest.main()
