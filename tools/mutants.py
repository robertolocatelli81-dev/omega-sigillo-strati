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
CORE, CONT, CBOR, CLI = (f"src/sigillo_strati/{f}.py" for f in ("core", "containers", "cbor", "cli"))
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
    ("M29", CLI, 'if code == "BACKEND_UNAVAILABLE":', 'if False:', 0, "CLI: exit 74 lost"),
    ("M30", CONT, '        if "header" in s and set(s["header"]) & set(h):', '        if False:', 0,
     "JWS: parameter in both headers accepted"),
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
