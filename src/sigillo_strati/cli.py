# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""sigillo keygen | sign | verify | time-request | time-attach.

Exit codes: 0 valid / done, 1 not valid (a security verdict), 2 malformed input or usage, 74 check not executable
(an optional backend is missing, or a file exists but cannot be read).
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

from . import __version__
from ._nucleo.arguments import KEY_AS_ARGUMENT, private_keys
from ._nucleo.files import ReadRefused, read_regular
from .containers import sign_cose, sign_jws, verify_cose, verify_jws
from .core import PROFILE_ID, Result, SealError, generate, load_keys, load_public_keys, sign
from .stamp import MAGIC_STAMPED, attach_stamp, time_request, verify_stamped

EXIT_OK, EXIT_INVALID, EXIT_MALFORMED, EXIT_NOT_EXECUTABLE = 0, 1, 2, 74
MALFORMED = {"TRUNCATED", "BAD_MAGIC", "BAD_VERSION", "BAD_SIG_LENGTH", "TRAILING_BYTES", "BAD_KEYS",
             "MALFORMED_INPUT", "BAD_ANCHORS", "MALFORMED_JWS", "MALFORMED_COSE", "UNSUPPORTED_CBOR", "NO_IANA_ID"}


def exit_code(code: str) -> int:
    if code == "OK":
        return EXIT_OK
    if code in ("BACKEND_UNAVAILABLE", "TIME_NOT_CHECKED"):
        return EXIT_NOT_EXECUTABLE
    return EXIT_MALFORMED if code in MALFORMED else EXIT_INVALID


class _Fail(Exception):
    def __init__(self, rc, msg):
        super().__init__(msg)
        self.rc, self.msg = rc, msg


MAX_INPUT = 1 << 32   # bytes of one file or of standard input


def _read(path: str) -> bytes:
    if path == "-":
        data = bytearray()
        while chunk := sys.stdin.buffer.read(1 << 20):   # read(MAX_INPUT) would reserve it all
            data += chunk
            if len(data) > MAX_INPUT:
                raise _Fail(EXIT_NOT_EXECUTABLE, f"standard input is longer than {MAX_INPUT} bytes")
        return bytes(data)
    try:
        return read_regular(path, MAX_INPUT)
    except FileNotFoundError:
        raise _Fail(EXIT_MALFORMED, f"file not found: {path}") from None
    except ReadRefused as e:
        raise _Fail(EXIT_NOT_EXECUTABLE, f"cannot read {e}") from None
    except OSError as e:
        raise _Fail(EXIT_NOT_EXECUTABLE, f"cannot read {path}: {e.strerror}") from None


def _icacls() -> str:
    """icacls.exe of the Windows system directory, by its full path: for a bare name Windows looks in the folder of
    python.exe and in the current folder before System32, so a program named icacls.exe left there would run."""
    import ctypes
    buf = ctypes.create_unicode_buffer(32768)
    n = ctypes.windll.kernel32.GetSystemDirectoryW(buf, len(buf))
    if not 0 < n < len(buf):
        raise OSError("the Windows system directory could not be read")
    return os.path.join(buf.value, "icacls.exe")


def _write_private(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        f = os.fdopen(fd, "w", encoding="utf-8")
    except BaseException:   # the wrapper was not born: the descriptor is still ours, and so is the empty file
        os.close(fd)
        os.remove(path)
        raise
    with f:
        if os.name == "nt":
            # Windows equivalent of mode 0600, set while the file is still empty: inheritance removed, full control to
            # the file's owner (OWNER RIGHTS, S-1-3-4), SYSTEM and Administrators, the set CPython 3.13 applies for
            # mode 0o700 (as omega-evidence 0.14.1). Never USERNAME: the environment can name another account.
            try:
                r = subprocess.run([_icacls(), os.path.abspath(path), "/inheritance:r", "/grant:r", "*S-1-3-4:F",
                                    "*S-1-5-18:F", "*S-1-5-32-544:F"], capture_output=True, text=True, errors="replace")
                why = (r.stdout + r.stderr).strip()[-200:] if r.returncode != 0 else None
            except OSError as e:   # icacls did not start: the empty file must not stay (it would refuse the next keygen)
                why = f"icacls did not run: {e}"
            if why is not None:
                f.close()
                os.remove(path)
                raise _Fail(EXIT_NOT_EXECUTABLE, f"cannot restrict the private key file ACL: {why}")
        f.write(text + "\n")


def _write(path: str, data: bytes, force: bool) -> None:
    if os.path.exists(path) and not force:
        raise _Fail(EXIT_MALFORMED, f"{path} exists (use --force to overwrite)")
    with open(path, "wb") as f:
        f.write(data)


def _detect(blob: bytes) -> str:
    if blob[:4] in (b"OSS\x01", MAGIC_STAMPED):
        return "native"
    if blob.lstrip()[:1] == b"{":
        return "jws"
    return "cose"


def cmd_keygen(a) -> int:
    for p in (a.out, a.public):
        if os.path.exists(p):
            raise _Fail(EXIT_MALFORMED, f"{p} exists: refusing to overwrite a key file")
    try:
        keys = generate(a.profile)
    except SealError as e:
        raise _Fail(exit_code(e.code), str(e)) from None
    _write_private(a.out, keys.to_json())
    _write(a.public, (keys.public.to_json() + "\n").encode(), False)
    print(f"profile {keys.profile}: private keys -> {a.out} (keep secret), public keys -> {a.public}")
    return EXIT_OK


def cmd_sign(a) -> int:
    data = _read(a.input)
    try:
        keys = load_keys(_read(a.keys))
        blob = {"native": lambda: sign(data, keys), "jws": lambda: sign_jws(data, keys).encode(),
                "cose": lambda: sign_cose(data, keys)}[a.format]()
    except SealError as e:
        raise _Fail(exit_code(e.code), str(e)) from None
    _write(a.out, blob, a.force)
    print(f"sealed {len(data)} bytes with profile {keys.profile} ({a.format}, {len(blob)} bytes) -> {a.out}")
    return EXIT_OK


def cmd_verify(a) -> int:
    data, blob = _read(a.input), _read(a.seal)
    anchors = None if a.tsa_ca is None else _read(a.tsa_ca)
    try:
        pub = load_public_keys(_read(a.public))
    except SealError as e:
        r = Result(False, e.code, e.reason)
    else:
        fmt = _detect(blob) if a.format == "auto" else a.format
        if fmt == "native":
            r = verify_stamped(data, blob, pub, anchors)
        else:
            r = {"jws": verify_jws, "cose": verify_cose}[fmt](data, blob, pub)   # JWS bytes: UTF-8 checked
            if r.ok and anchors is not None:
                r.ok, r.code, r.reason = False, "TIME_MISSING", f"anchors given, and the {fmt} form carries no time-stamp"
    rc = exit_code(r.code)
    if a.json:
        print(json.dumps(dict(r.to_dict(), exit=rc), sort_keys=True))
    else:
        layers = ", ".join(f"{n}={'ok' if v else ('not evaluated' if v is None else 'FAIL')}" for n, v in r.layers)
        print(("VALID" if r.ok else "NOT VALID") + f" [{r.code}] profile={r.profile} {layers}".rstrip())
        print(f"  {r.reason}")
        if r.time:
            print(f"  existed by {r.time}, on the word of the TSA: {r.tsa}")
        for n in r.notes:
            print(f"  note: {n}")
    return rc


def cmd_time_request(a) -> int:
    try:
        _write(a.out, time_request(_read(a.input), _read(a.seal), load_public_keys(_read(a.public))), a.force)
    except SealError as e:
        raise _Fail(exit_code(e.code), str(e)) from None
    print(f"time-stamp request -> {a.out}: send it to a TSA (Content-Type: application/timestamp-query)")
    return EXIT_OK


def cmd_time_attach(a) -> int:
    try:
        blob = attach_stamp(_read(a.input), _read(a.seal), _read(a.reply), load_public_keys(_read(a.public)), _read(a.tsa_ca))
    except SealError as e:
        raise _Fail(exit_code(e.code), str(e)) from None
    _write(a.out, blob, a.force)
    print(f"stamped seal ({len(blob)} bytes) -> {a.out}")
    return EXIT_OK


def main(argv=None) -> int:
    for st in (sys.stdout, sys.stderr):   # Windows writes pipes in the ANSI code page: "§" became byte 0xA7
        if hasattr(st, "reconfigure"):
            st.reconfigure(encoding="utf-8")
    argv = sys.argv[1:] if argv is None else list(argv)
    if private_keys(argv):   # before every line below: each can repeat an argument
        print(f"sigillo: {KEY_AS_ARGUMENT}", file=sys.stderr)
        return EXIT_MALFORMED
    names = [t.partition("=")[0] for t in argv if t.startswith("--")]
    twice = sorted({n for n in names if names.count(n) > 1})
    if twice:   # argparse keeps the last one in silence: --public A --public B
        print(f"sigillo: option given twice: {' '.join(twice)}", file=sys.stderr)
        return EXIT_MALFORMED
    if "" in argv or any(t.startswith("--") and t.partition("=")[1:] == ("=", "") for t in argv):
        print("sigillo: an option or argument is empty", file=sys.stderr)
        return EXIT_MALFORMED
    ap = argparse.ArgumentParser(prog="sigillo", allow_abbrev=False, description="Layered bound seal over data (SPEC v0.2.0). "
                                 "Exit: 0 valid, 1 not valid, 2 malformed input, 74 check not executable.")
    ap.add_argument("--version", action="version", version=f"sigillo {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keygen", help="new key pair for a profile", allow_abbrev=False)
    k.add_argument("--profile", default="base", choices=sorted(PROFILE_ID))
    k.add_argument("--out", required=True, help="private keys file (created 0600, never overwritten)")
    k.add_argument("--public", required=True, help="public keys file")
    s = sub.add_parser("sign", help="seal a file", allow_abbrev=False)
    s.add_argument("--keys", required=True)
    s.add_argument("--in", dest="input", required=True, help="data file, or - for stdin")
    s.add_argument("--out", required=True)
    s.add_argument("--format", default="native", choices=["native", "jws", "cose"])
    s.add_argument("--force", action="store_true")
    v = sub.add_parser("verify", help="verify a seal", allow_abbrev=False)
    v.add_argument("--public", required=True, help="pinned public keys file")
    v.add_argument("--in", dest="input", required=True)
    v.add_argument("--seal", required=True)
    v.add_argument("--format", default="auto", choices=["auto", "native", "jws", "cose"])
    v.add_argument("--tsa-ca", help="trust anchors of the TSA, PEM: the time-stamp is then required")   # classe-ok: C19 read at once, BAD_ANCHORS
    v.add_argument("--json", action="store_true")
    q = sub.add_parser("time-request", help="RFC 3161 request for the time-stamp of a seal", allow_abbrev=False)
    t = sub.add_parser("time-attach", help="stamped seal, from the reply of the TSA", allow_abbrev=False)
    for x in (q, t):
        x.add_argument("--public", required=True, help="pinned public keys file")
        x.add_argument("--in", dest="input", required=True)
        x.add_argument("--seal", required=True)
        x.add_argument("--out", required=True)
        x.add_argument("--force", action="store_true")
    t.add_argument("--reply", required=True, help="reply of the TSA (DER)")
    t.add_argument("--tsa-ca", required=True, help="trust anchors of the TSA, PEM")   # classe-ok: C19 read at once
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return EXIT_MALFORMED if e.code else EXIT_OK
    try:
        return {"keygen": cmd_keygen, "sign": cmd_sign, "verify": cmd_verify, "time-request": cmd_time_request,
                "time-attach": cmd_time_attach}[a.cmd](a)
    except _Fail as e:
        print(f"sigillo: {e.msg}", file=sys.stderr)
        return e.rc
    except Exception as e:   # a crash is never a verdict: exit 1 means "not valid" only
        print(f"sigillo: check not executed: {type(e).__name__}: {str(e)[:200]}", file=sys.stderr)
        return EXIT_NOT_EXECUTABLE


if __name__ == "__main__":
    sys.exit(main())
