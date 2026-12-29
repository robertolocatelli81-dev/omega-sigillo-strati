# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Mutation run: each mutant breaks one security rule on purpose; the test suite must fail on it (killed).

Usage: python tools/mutants.py <empty temp dir> [results.json]
Positive control first: the unmutated copy must pass. The mutants of interop/js are run by tools/differential.py. Each `old` must occur at the given occurrence exactly.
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
    ("M53", CORE, 'jsonio.json_loads_bounded(t.decode("utf-8"), parse_int=float)', 'json.loads(t.decode("utf-8"), parse_int=float)', 0,
     "the depth at which a JWK is recognised is the one of the Python in use"),
    ("M54", CLI, 'read_regular(path, MAX_INPUT)', 'open(path, "rb").read()', 0, "a FIFO blocks the reader, a device has no end"),
    ("M55", CLI, 'if len(data) > MAX_INPUT:', 'if False:', 0, "standard input has no limit"),
    # the review of 2026-12-29
    ("M56", STAMP, '        if _named_off_the_path(ts, token, path):', '        if False:', 0, "a certificate named off the path is not read"),
    ("M57", STAMP, 'for oid in (ts.OID_ESS_1, ts.OID_ESS_2):', 'for oid in (ts.OID_ESS_2,):', 0, "only one signing-certificate attribute is read"),
    ("M58", STAMP, '(path[:1] if i == 0 else path)', 'path', 0, "the first certificate named is not the signer's"),
    ("M59", STAMP, 'ts._singolo(attributes, oid, "signing-certificate")', '(attributes[oid] or [None])[0]', 0, "two values of one attribute"),
    ("M60", STAMP, 'not 1 <= len(names) <= len(path)', 'len(names) > len(path)', 0, "an attribute that names nothing"),
    ("M61", STAMP, 'elif type(now) is not int or not 0 <= now < 253402300800:', 'elif False:', 0, "a wrong clock read as a verdict on the token"),
    ("M63", STAMP, '"_uno", ', '', 0, "a private name of pq-scitt not asked for first"),
    ("M62", STAMP, 'now = int(_clock.time())', 'now = 0', 0, "the clock is not the default"),
    ("M64", CLI, 'if "" in argv or any(', 'if any(', 0, "an empty argument is taken"),
    ("M65", CLI, 't.partition("=")[1:] == ("=", "") for t in argv', 'False for t in argv', 0, "an empty value after = is taken"),
    ("M66", CLI, 'MAX_INPUT = 1 << 32', 'MAX_INPUT = 1 << 33', 0, "bound of a file"),
    ("M67", CBOR, 'if isinstance(k, bool) or not', 'if not', 0, "CBOR: the label true is the label 1"),
    ("M68", CONT, '    if 2 in body_unprot:', '    if False:', 0, "COSE: crit in the unprotected body header"),
    ("M69", CONT, '        if 2 in s[1]:', '        if False:', 0, "COSE: crit in the unprotected header of a signature"),
    ("M70", CORE, '- m[0][1] >= 128', '- m[0][1] >= 129', 0, "RSAPublicKey: bound of the modulus"),
    ("M71", CORE, 'if oid and oid[0] == 6:', 'if oid:', 0, "a SEQUENCE without an OBJECT IDENTIFIER is a key"),
    ("M72", CORE, 'while i < top[2] and len(m) < 4:', 'while i < top[2] and len(m) < 3:', 0, "a fourth member is not seen"),
    ("M73", CORE, 'if not 1 <= k <= 4 or v + k > end:', 'if not 1 <= k <= 5 or v + k > end:', 0, "DER: bound of the length"),
    ("M74", CORE, ', parse_int=float)', ')', 0, "a long integer hides a JWK"),
]
# interop/js/lbs.mjs: here the run of tools/differential.py must see it (needs node and npm ci in interop/js)
JS = "interop/js/lbs.mjs"
JS_MUTANTS = [
    ("J01", JS, 'if (closed && out.has(k)) no();', '', 0, "a member twice"),
    ("J02", JS, "return raw.toString('base64url') === s ?", 'return true ?', 0, "base64url not canonical"),
    ("J03", JS, '[...other.keys()].some((k) => h.has(k))', 'false', 0, "JWS: a parameter in both headers"),
    ("J04", JS, '!(s[1] instanceof Map) ||', '', 0, "COSE: the unprotected header of a signature is not a map"),
    ("J05", JS, "if (contentRefused(data)) return 'CONTENT_REFUSED';", '', 0, "content rule, native"),
    ("J06", JS, "if (contentRefused(data)) return 'CONTENT_REFUSED';", '', 1, "content rule, containers"),
    ("J07", JS, 'if (derShape(data)) return true;', '', 0, "DER content"),
    ("J08", JS, 'if (lines.length && lines.every(sshLine)) return true;', '', 0, "OpenSSH content"),
    ("J09", JS, 'm[0][2] - m[0][1] >= 128', 'true', 0, "two INTEGERs are a key"),
    ("J10", JS, 'if (data.length > 1 << 20) return false;', '', 0, "bound of the content read as text"),
    ("J11", JS, '(u >= 0xd800 && u <= 0xdfff) ||', '', 0, "JSON: lone surrogate"),
    ("J12", JS, '|| (u & 0xfffe) === 0xfffe', '', 0, "JSON: noncharacter"),
    ("J13", JS, "m[0].replace('-', '').length > 4300", 'false', 0, "JSON: long integer"),
    ("J14", JS, '!Number.isFinite(Number(m[0]))', 'false', 0, "JSON: number not finite"),
    ("J15", JS, 'if (depth === 512) no();', 'if (depth === 513) no();', 0, "JSON: depth"),
    ("J16", JS, "if (c === undefined || c < ' ') no();", 'if (c === undefined) no();', 0, "JSON: control character in a string"),
    ("J17", JS, 'fatal: true, ignoreBOM: true', 'fatal: true', 0, "a byte order mark is dropped"),
    ("J18", JS, 'fatal: true, ignoreBOM: true', 'ignoreBOM: true', 0, "bytes that are not UTF-8"),
    ("J19", JS, "typeof k !== 'string') || out.has(k)", "typeof k !== 'string')", 0, "CBOR: a label twice"),
    ("J20", JS, "(typeof k !== 'bigint' && typeof k !== 'string')", 'false', 0, "CBOR: type of a label"),
    ("J21", JS, 'const v = item(16);', 'const v = item(17);', 0, "CBOR: depth"),
    ("J22", JS, 'unprotected.has(2n) ||', '', 0, "COSE: crit in the unprotected header"),
    ("J23", JS, "if (s[1].has(1n)) return 'BINDING_MISSING';", '', 0, "COSE: alg in the unprotected header"),
    ("J24", JS, 'subgroup(sig.subarray(0, 32)) &&', '', 0, "R outside the subgroup"),
    ("J25", JS, '|| (a === 1 && !subgroup(pk))', '', 0, "a key outside the subgroup"),
    ("J26", JS, "if (crit.length !== 1) return 'UNKNOWN_CRITICAL';", '', 0, "COSE: another critical label"),
    ("J27", JS, "return code === 'OK' ? 'TIME_NOT_CHECKED' : code;", 'return code;', 0, "a stamp not read is OK"),
    ("J28", JS, 'new Set(crit).size !== crit.length', 'false', 0, "JWS: a name twice in crit"),
    ("J29", JS, 'm.size === names.length &&', '', 0, "a member more"),
    ("J30", JS, "if (p !== seal.length) return 'TRAILING_BYTES';", '', 0, "bytes after the seal"),
    ("J31", JS, "if (sp.has(2n)) return 'UNKNOWN_CRITICAL';", '', 0, "COSE: crit in a signature"),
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


def run_suite(base, js=False):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["HOME"] = env["TMPDIR"] = os.path.join(os.path.dirname(base), "home")   # never the real HOME
    os.makedirs(env["HOME"], exist_ok=True)
    t = time.time()
    argv = ["tools/differential.py", "8000"] if js else ["-m", "unittest", "discover", "-s", "tests", "-q"]
    if js:
        os.symlink(os.path.join(ROOT, "interop", "js", "node_modules"), os.path.join(base, "interop", "js", "node_modules"))
    p = subprocess.run([sys.executable, *argv], cwd=base, env=env, capture_output=True, text=True, timeout=900)
    return p.returncode, round(time.time() - t, 1), ((p.stdout.splitlines()[:1] if js else p.stderr.strip().splitlines()) or [""])[-1][:200]


def main(tmp, out=None):
    assert os.path.isdir(tmp) and not os.listdir(tmp), "give an empty temp dir"
    res = {"python": sys.version.split()[0], "mutants": []}
    base = os.path.join(tmp, "control")
    shutil.copytree(ROOT, base, ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__", "bench"))
    rc, sec, last = run_suite(base)
    res["control_unmutated"] = {"rc": rc, "seconds": sec, "last": last}
    print(f"control (unmutated): rc={rc} {last} {sec}s")
    assert rc == 0, "positive control failed: the unmutated suite must pass"
    rc, sec, last = run_suite(base, js=True)
    res["control_unmutated_js"] = {"rc": rc, "seconds": sec, "last": last}
    print(f"control of the JavaScript mutants (unmutated): rc={rc} {last} {sec}s")
    assert rc == 0, "positive control failed: the two verifiers must give the same answers"
    shutil.rmtree(base)
    killed = 0
    for m in MUTANTS + JS_MUTANTS:
        base = os.path.join(tmp, m[0])
        shutil.copytree(ROOT, base, ignore=shutil.ignore_patterns(".git", "node_modules", "__pycache__", "bench"))
        apply(base, m)
        rc, sec, last = run_suite(base, js=m[1] == JS)
        k = rc != 0
        killed += k
        res["mutants"].append({"id": m[0], "breaks": m[5], "killed": k, "rc": rc, "seconds": sec, "last": last})
        print(f"{m[0]} {'KILLED' if k else 'SURVIVED'} rc={rc} {sec}s  {m[5]}")
        shutil.rmtree(base)
    res["killed"], res["total"] = killed, len(MUTANTS + JS_MUTANTS)
    print(f"{killed}/{res['total']} killed")
    if out:
        json.dump(res, open(out, "w", encoding="utf-8", newline="\n"), indent=1)
    return 0 if killed == res["total"] else 1


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
