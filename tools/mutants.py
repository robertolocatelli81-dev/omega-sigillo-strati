# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Mutation run: each mutant breaks one security rule on purpose; the test suite must fail on it (killed).

Usage: python tools/mutants.py <empty temp dir> [results.json]
Positive control first: the unmutated copy must pass. Each `old` must occur at the given occurrence exactly.
"""
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CORE, CONT, CBOR, CLI, STAMP = (f"src/sigillo_strati/{f}.py" for f in ("core", "containers", "cbor", "cli", "stamp"))
STRIP = '    if sorted(seen) != sorted(algs):'
# (id, file, old, new, occurrence (0-based), what it breaks)
MUTANTS = [
    ("M01", CORE, 'bytes([pid, len(layer_ids)])', 'bytes([0, len(layer_ids)])', 0, "binding without profile id"),
    ("M02", CORE, 'h.update(bytes([a]) + struct.pack(">H", len(pk)) + pk)', 'h.update(bytes([a]))', 0, "binding without public keys"),
    ("M03", CORE, '+ (b if b is not None else binding(pub)) +', '+', 0, "signed bytes without binding B"),
    ("M04", CORE, 'bytes([pid, i, a])', 'bytes([0, 0, a])', 0, "signed bytes without profile and layer index"),
    ("M05", CORE, 'bad = [n for n, v in out if v is False]',
     'bad = [n for n, v in out if v is False] if all(v is False for _, v in out) else []', 0, "one valid layer is enough (OR)"),
    ("M06", CORE, 'if PROFILES[pid][0] != pub.profile:', 'if False:', 0, "no profile pin (downgrade)"),
    ("M07", CORE, 'if a != want[i]:', 'if False:', 0, "layer order not checked"),
    ("M08", CORE, 'if pos != len(s):', 'if False:', 0, "trailing bytes accepted"),
    ("M09", CORE, 'if ln != ALGS[a][2]:', 'if False:', 0, "signature length not checked"),
    ("M10", CORE, 'return b"OSS-v1/" + name.encode("ascii")', 'return b""', 0, "no ML-DSA/SLH-DSA context"),
    ("M11", CORE, '    head = data[:1 << 16]', '    return None', 0, "content rule disabled (would sign certificates/keys)"),
    ("M12", CORE, 'if not isinstance(d, dict) or set(d) != want:', 'if not isinstance(d, dict) or not want <= set(d):', 0,
     "key file: unknown members accepted"),
    ("M13", CORE, 'if b64u(raw) != s:', 'if False:', 0, "non-canonical base64url accepted"),
    ("M14", CORE, '    if missing:', '    if False:', 0, "missing backend reported as valid"),
    ("M15", CORE, '    except (InvalidSignature, ValueError):\n        return False',
     '    except (InvalidSignature, ValueError):\n        return True', 0, "primitive failure read as success"),
    ("M16", CORE, '    if not r.ok:\n        raise SealError("SELF_CHECK_FAILED"', '    if False:\n        raise SealError("SELF_CHECK_FAILED"', 0,
     "sign without self-check"),
    ("M17", CORE, 'if pos + 3 + ln > len(s):', 'if False:', 0, "truncated signature not detected"),
    ("M18", CONT, '        unknown = [c for c in crit if c != "oss"]', '        unknown = []', 0, "JWS: unknown crit accepted"),
    ("M19", CONT, STRIP, '    if False:', 0, "JWS: stripped/added signature accepted"),
    ("M20", CONT, 'if ob != want["bind"]:', 'if False:', 0, "JWS: binding not compared"),
    ("M21", CONT, STRIP, '    if False:', 1, "COSE: stripped/added signature accepted"),
    ("M22", CONT, 'if o["bind"] != want["bind"]:', 'if False:', 0, "COSE: binding not compared"),
    ("M23", CONT, 'if unknown or len(crit) != 1:', 'if False:', 0, "COSE: unknown crit accepted"),
    ("M24", CONT, 'if 1 in s[1]:', 'if False:', 0, "COSE: unprotected alg accepted"),
    ("M25", CONT, 'return sk.sign(msg) if name == "ed25519" else sk.sign(msg, b"")',
     'return sk.sign(msg) if name == "ed25519" else sk.sign(msg, b"OSS")', 0, "containers: ML-DSA context not empty (RFC 9964)"),
    ("M26", CBOR, 'if k in out:', 'if False:', 0, "CBOR: duplicate map keys accepted"),
    ("M27", CLI, 'return EXIT_MALFORMED if code in MALFORMED else EXIT_INVALID', 'return EXIT_INVALID', 0, "CLI: exit 2 lost"),
    ("M28", CLI, '0o600)', '0o644)', 0, "CLI: private key file world-readable"),
    ("M29", CLI, 'if code in ("BACKEND_UNAVAILABLE", "TIME_NOT_CHECKED"):', 'if False:', 0, "CLI: exit 74 lost"),
    ("M30", CONT, '        if "header" in s and set(s["header"]) & set(h):', '        if False:', 0,
     "JWS: parameter in both headers accepted"),
    # the stamped seal of SPEC §10 (needs pq-scitt: extra "time")
    ("M31", STAMP, 'binding(pub) + ', '', 0, "stamp not bound to the public keys"),
    ("M32", STAMP, 'hashlib.sha512(data).digest() + ', '', 0, "stamp without the data"),
    ("M33", STAMP, ' + hashlib.sha512(seal).digest()', '', 0, "stamp without the seal"),
    ("M34", STAMP, 'if anchors is not None and r.ok:', 'if False:', 0, "missing stamp not said"),
    ("M35", STAMP, '    if anchors is None:\n        if r.ok:', '    if anchors is None:\n        if False:', 0, "stamp ignored without anchors"),
    ("M36", STAMP, 'if m.istante > now + MAX_AHEAD:', 'if False:', 0, "token from the future accepted"),
    ("M37", STAMP, 'if m.istante > now + MAX_AHEAD:', 'if m.istante >= now + MAX_AHEAD:', 0, "bound of the clocks"),
    ("M38", STAMP, 'if not r.ok and r.code != "BACKEND_UNAVAILABLE":', 'if False:', 0, "invalid seal hidden by a good stamp"),
    ("M39", STAMP, 'if not r.ok and r.code != "BACKEND_UNAVAILABLE":', 'if not r.ok:', 0, "wrong token not said when a layer is not evaluated"),
    ("M40", STAMP, 'if len(blob) < 8:', 'if False:', 0, "short header not refused"),
    ("M41", STAMP, 'if not 1 <= n <= MAX_TOKEN:', 'if not 1 <= n < MAX_TOKEN:', 0, "bound of the token"),
    ("M42", STAMP, 'if not 1 <= n <= MAX_TOKEN:', 'if n > MAX_TOKEN:', 0, "empty token read"),
    ("M43", STAMP, '    if not r.ok:\n        raise SealError(r.code, r.reason)\n    return out', '    return out', 0, "attach without its check"),
    ("M44", STAMP, '    if not r.ok:\n        raise SealError(r.code, r.reason)\n    return _rfc3161()', '    return _rfc3161()', 0, "request for an invalid seal"),
    ("M45", STAMP, 'seconds=m.entro', 'seconds=int(m.istante)', 0, "accuracy of the token left out"),
    ("M46", CLI, 'if r.ok and anchors is not None:', 'if False:', 0, "CLI: anchors ignored for JWS and COSE"),
    ("M47", CLI, '    if twice:', '    if False:', 0, "CLI: option given twice accepted"),
    ("M48", CLI, 'code in ("BACKEND_UNAVAILABLE", "TIME_NOT_CHECKED")', 'code in ("BACKEND_UNAVAILABLE",)', 0, "CLI: exit of a stamp not checked"),
    ("M49", STAMP, '    if token is None:', '    if token is None and anchors is None:', 0, "seal without a stamp handed to the token check"),
    ("M50", CORE, 'if a == "ed25519" and kind == "oss-public-keys" else None', 'if False else None', 0, "a key of small or mixed order is loaded"),
    ("M51", CORE, 'if _ed25519_key_problem(pk) or ed25519_order.r_problem(sig):', 'if ed25519_order.r_problem(sig):', 0,
     "the primitive takes a key of small or mixed order"),
    ("M52", CORE, 'if _ed25519_key_problem(pk) or ed25519_order.r_problem(sig):', 'if _ed25519_key_problem(pk):', 0,
     "an R of small order is accepted"),
    ("M53", CORE, 'jsonio.json_loads_bounded(t.decode("utf-8"))', 'json.loads(t.decode("utf-8"))', 0,
     "the depth at which a JWK is recognised is the one of the Python in use"),
    ("M54", CLI, 'read_regular(path, MAX_INPUT)', 'open(path, "rb").read()', 0, "a FIFO blocks the reader, a device has no end"),
    ("M55", CLI, 'if len(data) > MAX_INPUT:', 'if False:', 0, "standard input has no limit"),
]


def apply(base, m):
    _, f, old, new, occ, _ = m
    p = os.path.join(base, f)
    s = open(p, encoding="utf-8").read()
    idx, start = -1, 0
    for _ in range(occ + 1):
        idx = s.find(old, start)
        assert idx >= 0, (m[0], "old text not found at occurrence", occ)
        start = idx + 1
    open(p, "w", encoding="utf-8", newline="\n").write(s[:idx] + new + s[idx + len(old):])


def run_suite(base):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["HOME"] = env["TMPDIR"] = os.path.join(os.path.dirname(base), "home")   # never the real HOME
    os.makedirs(env["HOME"], exist_ok=True)
    t = time.time()
    p = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"], cwd=base, env=env,
                       capture_output=True, text=True, timeout=900)
    return p.returncode, round(time.time() - t, 1), (p.stderr.strip().splitlines() or [""])[-1]


def main(tmp, out=None):
    assert os.path.isdir(tmp) and not os.listdir(tmp), "give an empty temp dir"
    res = {"python": sys.version.split()[0], "mutants": []}
    base = os.path.join(tmp, "control")
    shutil.copytree(ROOT, base, ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__", "bench"))
    rc, sec, last = run_suite(base)
    res["control_unmutated"] = {"rc": rc, "seconds": sec, "last": last}
    print(f"control (unmutated): rc={rc} {last} {sec}s")
    assert rc == 0, "positive control failed: the unmutated suite must pass"
    shutil.rmtree(base)
    killed = 0
    for m in MUTANTS:
        base = os.path.join(tmp, m[0])
        shutil.copytree(ROOT, base, ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__", "bench"))
        apply(base, m)
        rc, sec, last = run_suite(base)
        k = rc != 0
        killed += k
        res["mutants"].append({"id": m[0], "breaks": m[5], "killed": k, "rc": rc, "seconds": sec, "last": last})
        print(f"{m[0]} {'KILLED' if k else 'SURVIVED'} rc={rc} {sec}s  {m[5]}")
        shutil.rmtree(base)
    res["killed"], res["total"] = killed, len(MUTANTS)
    print(f"{killed}/{len(MUTANTS)} killed")
    if out:
        json.dump(res, open(out, "w", encoding="utf-8", newline="\n"), indent=1)
    return 0 if killed == len(MUTANTS) else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
