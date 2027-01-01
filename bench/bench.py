# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Comparison bench: LBS profiles against single algorithms, RFC 10073 composite and the cryptovalid SPEC §15 hybrid.

Usage: CV_PATH=<cryptovalid-opencore checkout, read-only> python bench/bench.py <temp dir> bench/results.json
Every measure is preceded by its positive control (valid accepted, tampered refused); every attack row has a control
that shows the attack itself works where it should (forgery accepted by a scheme that relies only on the broken part).
"""
import datetime
import hashlib
import json
import os
import platform
import statistics
import sys
import time
import types

sys.dont_write_bytecode = True
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
sys.path.append(os.environ["CV_PATH"])
import cryptography  # noqa: E402
import cryptovalid_composite as CC  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization as S  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa  # noqa: E402

import sigillo_strati as OSS  # noqa: E402
from sigillo_strati import core as C  # noqa: E402
from sigillo_strati._nucleo.arguments import KEY_AS_ARGUMENT, private_keys  # noqa: E402

if private_keys(sys.argv[1:]):
    print(KEY_AS_ARGUMENT, file=sys.stderr)
    sys.exit(2)
TMP, OUT = sys.argv[1], sys.argv[2]
QUICK = os.environ.get("BENCH_QUICK") == "1"
RNG = os.urandom


def timed(f, n):
    t = []
    for _ in range(n):
        a = time.perf_counter_ns()
        f()
        t.append(time.perf_counter_ns() - a)
    q = statistics.quantiles(t, n=4) if len(t) >= 4 else [min(t), statistics.median(t), max(t)]
    return {"median_ms": round(statistics.median(t) / 1e6, 4), "p25_ms": round(q[0] / 1e6, 4),
            "p75_ms": round(q[-1] / 1e6, 4), "n": n}


def accepts(f):
    try:
        r = f()
    except (InvalidSignature, ValueError):
        return False
    return bool(r if r is not None else True)


# ── schemes: name -> dict(pk, sign(m)->sig, verify(m, sig)->bool, sizes) ─────────────────────────────────────────
def ecdsa(curve, h):
    k = ec.generate_private_key(curve)
    pk = k.public_key()
    return {"pk_bytes": len(pk.public_bytes(S.Encoding.X962, S.PublicFormat.UncompressedPoint)),
            "sign": lambda m: k.sign(m, ec.ECDSA(h)),
            "verify": lambda m, s: accepts(lambda: pk.verify(s, m, ec.ECDSA(h))), "_k": k}


def eddsa():
    k = ed25519.Ed25519PrivateKey.generate()
    pk = k.public_key()
    return {"pk_bytes": 32, "sign": k.sign, "verify": lambda m, s: accepts(lambda: pk.verify(s, m)), "_k": k}


def ml(cls):
    k = cls.generate()
    pk = k.public_key()
    return {"pk_bytes": len(pk.public_bytes_raw()), "sign": lambda m: k.sign(m),
            "verify": lambda m, s: accepts(lambda: pk.verify(s, m)), "_k": k}


def slh(par_name):
    import slhdsa
    par = getattr(slhdsa, par_name)
    kp = slhdsa.KeyPair.gen(par)
    return {"pk_bytes": len(kp.pub.digest()), "sign": lambda m: kp.sec.sign_pure(m, randomize=True),
            "verify": lambda m, s: kp.pub.verify_pure(m, s) is True, "_k": kp}


def composite_p384():
    sk = CC.generate_p384()
    pk = CC.public_key_p384(sk)
    return {"pk_bytes": len(pk), "sign": lambda m: CC.sign_p384(sk, m),
            "verify": lambda m, s: CC.verify(CC.SIGN_ALG, pk, m, s)["ok"], "_sk": sk, "_pk": pk}


COMP_ED = "id-MLDSA65-Ed25519-SHA512"


def composite_ed25519():
    """RFC 10073 id-MLDSA65-Ed25519-SHA512 signed here from §3.2 (cryptovalid signs only the P-384 one); every signature
    is checked by cryptovalid_composite.verify, the reference of this bench."""
    m_k, e_k = mldsa.MLDSA65PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    pk = m_k.public_key().public_bytes_raw() + e_k.public_key().public_bytes_raw()
    label = CC.ALGORITHMS[COMP_ED][1]

    def sign(m):
        mp = CC.m_prime(label, m)
        return m_k.sign(mp, label) + e_k.sign(mp)
    return {"pk_bytes": len(pk), "sign": sign, "verify": lambda m, s: CC.verify(COMP_ED, pk, m, s)["ok"],
            "_m": m_k, "_e": e_k, "_pk": pk, "_label": label}


def cv_hybrid():
    """Model of cryptovalid SPEC §15 (from its text): Ed25519 and ML-DSA-65 (empty ctx) in two fields, each over the
    UTF-8 of the entry's self_hash (SHA-256 hex here); the PQ layer is required only if the verifier pins it."""
    e_k, m_k = ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()
    e_p, m_p = e_k.public_key(), m_k.public_key()
    sh = lambda m: hashlib.sha256(m).hexdigest().encode()  # noqa: E731

    def sign(m):
        return {"signature": e_k.sign(sh(m)), "signature_pq": m_k.sign(sh(m))}

    def verify(m, s, require_pq=True):
        if not accepts(lambda: e_p.verify(s["signature"], sh(m))):
            return False
        if "signature_pq" not in s:
            return not require_pq
        return accepts(lambda: m_p.verify(s["signature_pq"], sh(m)))
    return {"pk_bytes": 32 + 1952, "sign": sign, "verify": verify, "_e": e_k, "_m": m_k, "_sh": sh}


def _on(backend, fn):
    """fn run with OSS_SLH_BACKEND set to backend (liboqs or pure), so every row names the SLH-DSA code it timed."""
    def run(*a):
        saved = os.environ.get("OSS_SLH_BACKEND")
        os.environ["OSS_SLH_BACKEND"] = backend
        try:
            return fn(*a)
        finally:
            if saved is None:
                del os.environ["OSS_SLH_BACKEND"]
            else:
                os.environ["OSS_SLH_BACKEND"] = saved
    return run


def lbs(profile, backend="pure"):
    k = _on(backend, OSS.generate)(profile)
    return {"pk_bytes": sum(len(v) for v in k.public.keys.values()), "sign": _on(backend, lambda m: OSS.sign(m, k)),
            "verify": _on(backend, lambda m, s: OSS.verify(m, s, k.public).ok), "_k": k}


def slh_liboqs():
    raw = _on("liboqs", C._new_private)("slh-dsa-sha2-128s")
    k = _on("liboqs", C._private_from_bytes)("slh-dsa-sha2-128s", raw)[0]
    ctx = C._ctx("slh-dsa-sha2-128s")
    return {"pk_bytes": 32, "sign": lambda m: C._oqs_sign(k.lib, k.raw, m, ctx),
            "verify": lambda m, s: C._oqs_verify(k.lib, k.pub, m, s, ctx), "_k": k}


def sig_len(s):
    return len(s["signature"]) + len(s["signature_pq"]) if isinstance(s, dict) else len(s)


def main():
    R = {"environment": {"python": platform.python_version(), "cryptography": cryptography.__version__,
                         "platform": platform.platform(), "machine": platform.machine(),
                         "load_1m": round(os.getloadavg()[0], 1) if hasattr(os, "getloadavg") else None,
                         "date": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
                         "cpu_count": os.cpu_count(), "quick": QUICK},
         "provenance": {}}
    import slhdsa
    R["environment"]["slh_dsa"] = "slh-dsa 0.2.5 (pure Python)"
    for f in ("src/sigillo_strati/core.py", "src/sigillo_strati/containers.py", "bench/bench.py"):
        R["provenance"][f] = hashlib.sha256(open(os.path.join(ROOT, f), "rb").read()).hexdigest()
    R["provenance"]["cryptovalid_composite.py"] = hashlib.sha256(open(CC.__file__, "rb").read()).hexdigest()
    del slhdsa
    fast_n = 30 if QUICK else 300
    schemes = {
        "ECDSA P-256": (ecdsa(ec.SECP256R1(), hashes.SHA256()), fast_n),
        "ECDSA P-384": (ecdsa(ec.SECP384R1(), hashes.SHA384()), fast_n),
        "Ed25519": (eddsa(), fast_n),
        "ML-DSA-44": (ml(mldsa.MLDSA44PrivateKey), fast_n),
        "ML-DSA-65": (ml(mldsa.MLDSA65PrivateKey), fast_n),
        "ML-DSA-87": (ml(mldsa.MLDSA87PrivateKey), fast_n),
        "SLH-DSA-SHA2-128s (pure Python)": (slh("sha2_128s"), 3),
        "SLH-DSA-SHA2-128f (pure Python)": (slh("sha2_128f"), 3),
        "Composite RFC 10073 MLDSA65-ECDSA-P384": (composite_p384(), fast_n // 3),
        "Composite RFC 10073 MLDSA65-Ed25519": (composite_ed25519(), fast_n // 3),
        "cryptovalid SPEC §15 hybrid Ed25519+ML-DSA-65 (two fields)": (cv_hybrid(), fast_n // 3),
        "LBS base (Ed25519+ML-DSA-44)": (lbs("base"), fast_n // 3),
        "LBS medio (Ed25519+ML-DSA-65)": (lbs("medio"), fast_n // 3),
        "LBS lungo (Ed25519+ML-DSA-65+SLH-DSA-128s)": (lbs("lungo"), 3),
    }
    if C._load_liboqs() is not None:   # the C backend, where its shared library is found
        schemes["SLH-DSA-SHA2-128s (liboqs C)"] = (slh_liboqs(), 10)
        schemes["LBS lungo, SLH-DSA via liboqs"] = (lbs("lungo", "liboqs"), 10)
        R["environment"]["liboqs"] = "liboqs 0.17.0 (C) through ctypes, OQS_DIST_BUILD"
    # positive control of the bench: each verifier accepts its own signature and refuses a tampered message
    ctrl = {}
    msg = RNG(1024)
    for name, (s, _) in schemes.items():
        sig = s["sign"](msg)
        ctrl[name] = {"valid_accepted": s["verify"](msg, sig), "tampered_refused": not s["verify"](msg + b"x", sig)}
        assert all(ctrl[name].values()), (name, ctrl[name])
        s["_sig"] = sig
    R["bench_positive_control"] = ctrl
    # sizes and times, 1 KiB
    T = {}
    for name, (s, n) in schemes.items():
        sig = s["_sig"]
        T[name] = {"public_key_bytes": s["pk_bytes"], "signature_bytes": sig_len(sig),
                   "sign_1KiB": timed(lambda: s["sign"](msg), n), "verify_1KiB": timed(lambda: s["verify"](msg, sig), max(n, 5))}
        print(f"{name}: pk {s['pk_bytes']} sig {sig_len(sig)} sign {T[name]['sign_1KiB']['median_ms']} ms "
              f"verify {T[name]['verify_1KiB']['median_ms']} ms", flush=True)
    # 1 MiB: prehash (composite) vs no prehash (LBS)
    big = RNG(1 << 20)
    for name in ("Ed25519", "ML-DSA-65", "Composite RFC 10073 MLDSA65-Ed25519", "LBS medio (Ed25519+ML-DSA-65)",
                 "LBS base (Ed25519+ML-DSA-44)"):
        s = schemes[name][0]
        sig = s["sign"](big)
        assert s["verify"](big, sig) and not s["verify"](big[:-1] + b"\x00" if big[-1] else big[:-1] + b"\x01", sig)
        n = 5 if QUICK else 30
        T[name]["sign_1MiB"] = timed(lambda: s["sign"](big), n)
        T[name]["verify_1MiB"] = timed(lambda: s["verify"](big, sig), n)
    R["sizes_and_times"] = T
    R["attacks"] = attacks(schemes)
    R["containers"] = containers()
    R["notes"] = [
        "Times on one machine, one process, no pinning of CPU frequency: compare within this file only.",
        "Rows without 'liboqs' use the pure-Python slh-dsa 0.2.5 for SLH-DSA; rows with 'liboqs' use the C library.",
        "LBS sign time includes the verification it runs before returning (as cryptovalid sign_p384 does).",
        "Composite MLDSA65-Ed25519 is signed by the bench from RFC 10073 §3.2 and verified by cryptovalid_composite.",
        "cryptovalid §15 is modelled from SPEC text (two fields over the SHA-256 self_hash), not run through its verifier.",
    ]
    os.makedirs(os.path.dirname(os.path.abspath(OUT)), exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump(R, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print("wrote", OUT)


def attacks(schemes):
    """Simulated breaks: the attacker holds the private key of the broken family and forges on NEW data."""
    A = {}
    new = b"forged: pay 1,000,000 to attacker"

    def row(name, outcome, control=None):
        A[name] = {"forgery_accepted": outcome, **({"control": control} if control else {})}

    # single algorithms: breaking their family forges (positive control of the whole attack harness)
    for name, fam in (("ECDSA P-384", "curve"), ("Ed25519", "curve"), ("ML-DSA-65", "lattice")):
        s = schemes[name][0]
        row(f"{name} | {fam} broken", s["verify"](new, s["sign"](new)))
    # composite Ed25519: curve broken -> Ed25519 half forged, ML-DSA half random; lattice broken symmetric
    c = schemes["Composite RFC 10073 MLDSA65-Ed25519"][0]
    mp = CC.m_prime(c["_label"], new)
    row("Composite MLDSA65-Ed25519 | curve broken", c["verify"](new, RNG(3309) + c["_e"].sign(mp)),
        "the forged Ed25519 half verifies over M': " + str(accepts(lambda: c["_e"].public_key().verify(c["_e"].sign(mp), mp))))
    row("Composite MLDSA65-Ed25519 | lattice broken", c["verify"](new, c["_m"].sign(mp, c["_label"]) + RNG(64)))
    row("Composite MLDSA65-Ed25519 | curve and lattice broken", c["verify"](new, c["_m"].sign(mp, c["_label"]) + c["_e"].sign(mp)))
    # cryptovalid §15 hybrid
    h = schemes["cryptovalid SPEC §15 hybrid Ed25519+ML-DSA-65 (two fields)"][0]
    sh = h["_sh"](new)
    row("cv §15 hybrid, PQ pinned | curve broken", h["verify"](new, {"signature": h["_e"].sign(sh), "signature_pq": RNG(3309)}))
    row("cv §15 hybrid, PQ NOT pinned | curve broken, PQ field stripped", h["verify"](new, {"signature": h["_e"].sign(sh)}, False))
    # LBS
    for prof, broken_sets in (("base", (("curve", {1}), ("lattice", {2}), ("curve and lattice", {1, 2}))),
                              ("medio", (("curve", {1}), ("lattice", {3}), ("curve and lattice", {1, 3}))),
                              ("lungo", (("curve", {1}), ("lattice", {3}), ("curve and lattice", {1, 3}),
                                         ("hash-based (SLH)", {5})))):
        k = schemes[[n for n in schemes if n.startswith(f"LBS {prof}")][0]][0]["_k"]
        pid = C.PROFILE_ID[prof]
        for what, ids in broken_sets:
            out = bytearray(b"OSS\x01" + bytes([pid, len(C.PROFILES[pid][1])]))
            for i, a in enumerate(C.PROFILES[pid][1]):
                nm = C.ALGS[a][0]
                if a in ids:
                    sig = C._sign1(nm, C._private_from_bytes(nm, k.private[nm])[0], C.signed_bytes(k.public, i, new))
                else:
                    sig = RNG(C.ALGS[a][2])
                out += bytes([a]) + len(sig).to_bytes(2, "big") + sig
            r = OSS.verify(new, bytes(out), k.public)
            row(f"LBS {prof} | {what} broken", r.ok, f"layers: {r.layers}")
    # stripping / downgrade with real objects
    kl = schemes["LBS lungo (Ed25519+ML-DSA-65+SLH-DSA-128s)"][0]["_k"]
    msg = b"contract v1"
    seal = OSS.sign(msg, kl)
    _, L = C.parse_seal(seal)
    medio_pub = C.PublicKeys("medio", {a: kl.public.keys[a] for a in ("ed25519", "ml-dsa-65")})
    stripped = b"OSS\x01\x02\x02" + b"".join(bytes([a]) + len(s).to_bytes(2, "big") + s for a, s in L[:2])
    row("LBS lungo -> medio | SLH layer stripped, relabelled, verifier holds the two remaining keys",
        OSS.verify(msg, stripped, medio_pub).ok, OSS.verify(msg, stripped, medio_pub).code)
    row("LBS lungo | SLH layer stripped, same pinned keys", OSS.verify(msg, stripped, kl.public).ok,
        OSS.verify(msg, stripped, kl.public).code)
    e_layer = L[0][1]
    row("LBS layer extracted as a standalone Ed25519 signature of the data",
        accepts(lambda: ed25519.Ed25519PublicKey.from_public_bytes(kl.public.keys["ed25519"]).verify(e_layer, msg)))   # classe-ok: C146 an attack row, on a key made here
    cs = c["sign"](msg)
    row("Composite Ed25519 half extracted as a standalone Ed25519 signature of the data",
        accepts(lambda: c["_e"].public_key().verify(cs[3309:], msg)))
    hs = h["sign"](msg)
    row("cv §15 hybrid Ed25519 field used alone (verifier without PQ pin)", h["verify"](msg, {"signature": hs["signature"]}, False))
    # weak shared prehash: SHA-512 truncated to 16 bits inside the composite's M' (simulated in memory only)
    A.update(weak_hash(c, schemes))
    return A


def weak_hash(c, schemes):
    real = CC.hashlib

    def weak_sha512(b=b""):
        d = hashlib.sha512(b).digest()[:2] + bytes(62)
        return types.SimpleNamespace(digest=lambda: d)
    seen, pair = {}, None
    for i in range(100000):
        m = b"invoice %d" % i
        d = hashlib.sha512(m).digest()[:2]
        if d in seen:
            pair = (seen[d], m)
            break
        seen[d] = m
    m1, m2 = pair
    out = {}
    try:
        CC.hashlib = types.SimpleNamespace(sha512=weak_sha512)
        s1 = c["sign"](m1)
        out["Composite MLDSA65-Ed25519 | SHA-512 prehash collision-broken (16-bit simulation), signature moved to the colliding message"] = {
            "forgery_accepted": c["verify"](m2, s1), "control": f"same signature on its own message accepted: {c['verify'](m1, s1)}"}
    finally:
        CC.hashlib = real
    out["Composite MLDSA65-Ed25519 | same transplant with the real SHA-512 (control)"] = {"forgery_accepted": c["verify"](m2, c["sign"](m1))}
    kb = schemes["LBS medio (Ed25519+ML-DSA-65)"][0]["_k"]
    s1 = OSS.sign(m1, kb)
    out["LBS medio | the same colliding pair: seal moved to the colliding message (LBS has no shared prehash)"] = {
        "forgery_accepted": OSS.verify(m2, s1, kb.public).ok}
    h = schemes["cryptovalid SPEC §15 hybrid Ed25519+ML-DSA-65 (two fields)"][0]
    weak_sh = lambda m: hashlib.sha256(m).hexdigest()[:4].encode()  # noqa: E731
    seen, p2 = {}, None
    for i in range(100000):
        m = b"entry %d" % i
        d = weak_sh(m)
        if d in seen:
            p2 = (seen[d], m)
            break
        seen[d] = m
    hs = {"signature": h["_e"].sign(weak_sh(p2[0])), "signature_pq": h["_m"].sign(weak_sh(p2[0]))}
    ok = accepts(lambda: h["_e"].public_key().verify(hs["signature"], weak_sh(p2[1]))) and \
        accepts(lambda: h["_m"].public_key().verify(hs["signature_pq"], weak_sh(p2[1])))
    out["cv §15 hybrid | SHA-256 self_hash collision-broken (16-bit simulation), both fields moved"] = {"forgery_accepted": ok}
    return out


def containers():
    k = OSS.generate("medio")
    d = os.urandom(1024)
    j, c, n = OSS.sign_jws(d, k), OSS.sign_cose(d, k), OSS.sign(d, k)
    return {"medio, 1 KiB payload": {"native_seal_bytes": len(n), "jws_general_json_bytes_incl_payload": len(j),
                                     "cose_sign_bytes_incl_payload": len(c), "payload_bytes": len(d)}}


if __name__ == "__main__":
    main()
