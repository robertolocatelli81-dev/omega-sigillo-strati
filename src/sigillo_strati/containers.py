# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Standard containers of SPEC §8: JWS JSON General Serialization (RFC 7515 §7.2.1) and COSE_Sign (RFC 9052 §4.1).

Inside a container the container's rules on unknown content apply: unknown header parameters that are not in `crit`
are ignored (and reported in Result.notes); an unknown parameter in `crit` is refused.
"""
from __future__ import annotations

import json

from . import cbor
from .core import (ALG_ID, ALGS, PROFILE_ID, PROFILES, SPEC_VERSION, Result, SealError, _data, b64u, binding,
                   check_layers, content_refusal, load_keys, load_public_keys, strict_json, unb64u, _private_from_bytes,
                   _profile_algs)

# IANA (read 2026-12-11): JOSE "Web Signature and Encryption Algorithms", COSE "Algorithms". SLH-DSA: not assigned.
JOSE_ALG = {"ed25519": "Ed25519", "ml-dsa-44": "ML-DSA-44", "ml-dsa-65": "ML-DSA-65"}
COSE_ALG = {"ed25519": -19, "ml-dsa-44": -48, "ml-dsa-65": -49}
COSE_SIGN_TAG = 98


def _container_algs(profile):
    algs = _profile_algs(profile)
    missing = [a for a in algs if a not in JOSE_ALG]
    if missing:
        raise SealError("NO_IANA_ID", f"{missing} has no IANA JOSE/COSE identifier on 2026-12-11: "
                                      f"profile {profile!r} exists only in the native format")
    return algs


def _sign_raw(name, priv, msg, sk=None):
    sk = sk or _private_from_bytes(name, priv)[0]
    return sk.sign(msg) if name == "ed25519" else sk.sign(msg, b"")   # RFC 9964: ML-DSA context MUST be empty


def _oss(pub):
    return {"bind": binding(pub), "profile": pub.profile, "v": SPEC_VERSION}


# ── JWS ──────────────────────────────────────────────────────────────────────────────────────────────────
def sign_jws(data, keys) -> str:
    data = _data(data)
    keys = load_keys(keys)
    why = content_refusal(data)
    if why:
        raise SealError("CONTENT_REFUSED", why)
    algs = _container_algs(keys.profile)
    o = _oss(keys.public)
    payload = b64u(data)
    sigs = []
    for a in algs:
        h = {"alg": JOSE_ALG[a], "crit": ["oss"], "oss": {"bind": b64u(o["bind"]), "profile": o["profile"], "v": o["v"]}}
        prot = b64u(json.dumps(h, sort_keys=True, separators=(",", ":")).encode())
        sigs.append({"protected": prot, "signature": b64u(_sign_raw(a, keys.private[a], f"{prot}.{payload}".encode(), keys.key_object(a)))})
    out = json.dumps({"payload": payload, "signatures": sigs}, separators=(",", ":"))
    r = verify_jws(data, out, keys.public)
    if not r.ok:
        raise SealError("SELF_CHECK_FAILED", f"{r.code} {r.reason}")
    return out


def verify_jws(data, jws, public_keys) -> Result:
    try:
        pub = load_public_keys(public_keys)
    except SealError as e:
        return Result(False, e.code, e.reason)
    try:
        return _verify_jws(_data(data), jws, pub)
    except SealError as e:
        return Result(False, e.code, e.reason, pub.profile)


def _jerr(why):
    return SealError("MALFORMED_JWS", why)


def _verify_jws(data, jws, pub) -> Result:
    algs = _container_algs(pub.profile)
    by_jose = {JOSE_ALG[a]: a for a in algs}
    d = strict_json(jws, "MALFORMED_JWS")
    notes = []
    if not isinstance(d, dict) or "payload" not in d or "signatures" not in d:
        raise _jerr("General JSON Serialization needs members payload and signatures (RFC 7515 §7.2.1)")
    for k in sorted(set(d) - {"payload", "signatures"}):
        notes.append(f"top-level member {k!r} ignored")
    if not isinstance(d["payload"], str):
        raise _jerr("payload is not a string")
    try:
        payload = unb64u(d["payload"], "payload")
    except SealError as e:
        raise _jerr(e.reason) from None
    if payload != data:
        return Result(False, "PAYLOAD_MISMATCH", "the JWS payload is not the given data", pub.profile, notes=notes)
    if not isinstance(d["signatures"], list):
        raise _jerr("signatures is not an array")
    want = _oss(pub)
    seen = {}
    for j, s in enumerate(d["signatures"]):
        if not isinstance(s, dict) or not isinstance(s.get("protected"), str) or not isinstance(s.get("signature"), str):
            raise _jerr(f"signature {j}: needs string members protected and signature")
        if "header" in s:
            if not isinstance(s["header"], dict):
                raise _jerr(f"signature {j}: header is not an object")
            notes.append(f"signature {j}: unprotected header {sorted(s['header'])} ignored")
        for k in sorted(set(s) - {"protected", "signature", "header"}):
            notes.append(f"signature {j}: member {k!r} ignored")
        try:
            h = strict_json(unb64u(s["protected"], "protected"), "MALFORMED_JWS")
            sig = unb64u(s["signature"], "signature")
        except SealError as e:
            raise _jerr(f"signature {j}: {e.reason}") from None
        if not isinstance(h, dict):
            raise _jerr(f"signature {j}: protected header is not an object")
        if "header" in s and set(s["header"]) & set(h):
            raise _jerr(f"signature {j}: parameter in both protected and unprotected header (RFC 7515 §7.2.1)")
        crit = h.get("crit")
        if not isinstance(crit, list) or not crit or not all(isinstance(c, str) for c in crit) or len(set(crit)) != len(crit):
            return Result(False, "BINDING_MISSING", f"signature {j}: crit must list 'oss' (SPEC §8.1)", pub.profile, notes=notes)
        unknown = [c for c in crit if c != "oss"]
        if unknown:
            return Result(False, "UNKNOWN_CRITICAL", f"signature {j}: critical parameter(s) {unknown} not understood "
                                                     "(RFC 7515 §4.1.11)", pub.profile, notes=notes)
        if "oss" not in crit:
            return Result(False, "BINDING_MISSING", f"signature {j}: 'oss' not critical", pub.profile, notes=notes)
        o = h.get("oss")
        if not isinstance(o, dict) or set(o) != {"bind", "profile", "v"} or o.get("v") != SPEC_VERSION:
            return Result(False, "BINDING_MISSING", f"signature {j}: oss must be exactly bind, profile, v={SPEC_VERSION}",
                          pub.profile, notes=notes)
        try:
            ob = unb64u(o["bind"], "oss.bind")
        except SealError:
            return Result(False, "BINDING_MISMATCH", f"signature {j}: oss.bind not base64url", pub.profile, notes=notes)
        if o["profile"] != pub.profile:
            return Result(False, "PROFILE_MISMATCH", f"signature {j}: profile {o['profile']!r}, pinned {pub.profile!r}",
                          pub.profile, notes=notes)
        if ob != want["bind"]:
            return Result(False, "BINDING_MISMATCH", f"signature {j}: oss.bind is not the binding of the pinned keys",
                          pub.profile, notes=notes)
        for k in sorted(set(h) - {"alg", "crit", "oss"}):
            notes.append(f"signature {j}: protected parameter {k!r} ignored")
        a = by_jose.get(h["alg"]) if isinstance(h.get("alg"), str) else None
        if a is None:
            return Result(False, "UNKNOWN_ALG", f"signature {j}: alg {h.get('alg')!r} is not a layer of {pub.profile!r}",
                          pub.profile, notes=notes)
        if a in seen:
            return Result(False, "BAD_LAYER_COUNT", f"two signatures for {a}", pub.profile, notes=notes)
        seen[a] = (f"{s['protected']}.{d['payload']}".encode("ascii"), sig)
    if sorted(seen) != sorted(algs):
        return Result(False, "BAD_LAYER_COUNT", f"layers {sorted(seen)}, profile needs {algs} (stripped or added)",
                      pub.profile, notes=notes)
    why = content_refusal(data)
    if why:
        return Result(False, "CONTENT_REFUSED", why, pub.profile, notes=notes)
    r = check_layers(pub, [(a, seen[a][0], seen[a][1], b"") for a in algs])
    r.notes = notes
    return r


# ── COSE_Sign ────────────────────────────────────────────────────────────────────────────────────────────
def _sig_structure(body_prot: bytes, sign_prot: bytes, data: bytes) -> bytes:
    return cbor.dumps(["Signature", body_prot, sign_prot, b"", data])


def sign_cose(data, keys) -> bytes:
    data = _data(data)
    keys = load_keys(keys)
    why = content_refusal(data)
    if why:
        raise SealError("CONTENT_REFUSED", why)
    algs = _container_algs(keys.profile)
    body_prot = cbor.dumps({2: ["oss"], "oss": _oss(keys.public)})
    sigs = []
    for a in algs:
        sp = cbor.dumps({1: COSE_ALG[a]})
        sigs.append([sp, {}, _sign_raw(a, keys.private[a], _sig_structure(body_prot, sp, data), keys.key_object(a))])
    out = cbor.dumps(cbor.Tag(COSE_SIGN_TAG, [body_prot, {}, data, sigs]))
    r = verify_cose(data, out, keys.public)
    if not r.ok:
        raise SealError("SELF_CHECK_FAILED", f"{r.code} {r.reason}")
    return out


def verify_cose(data, cose, public_keys) -> Result:
    try:
        pub = load_public_keys(public_keys)
    except SealError as e:
        return Result(False, e.code, e.reason)
    try:
        return _verify_cose(_data(data), cose, pub)
    except SealError as e:
        return Result(False, e.code, e.reason, pub.profile)
    except cbor.CBORError as e:
        return Result(False, e.code if e.code == "UNSUPPORTED_CBOR" else "MALFORMED_COSE", e.reason, pub.profile)


def _cerr(why):
    return SealError("MALFORMED_COSE", why)


def _header_map(raw, what):
    if not isinstance(raw, bytes):
        raise _cerr(f"{what}: protected header is not a byte string")
    if raw == b"":
        return {}
    m = cbor.loads(raw)
    if not isinstance(m, dict):
        raise _cerr(f"{what}: protected header is not a map")
    return m


def _verify_cose(data, cose, pub) -> Result:
    if not isinstance(cose, (bytes, bytearray)):
        raise _cerr("COSE_Sign must be bytes")
    algs = _container_algs(pub.profile)
    by_cose = {COSE_ALG[a]: a for a in algs}
    v = cbor.loads(bytes(cose))
    notes = []
    if isinstance(v, cbor.Tag):
        if v.tag != COSE_SIGN_TAG:
            raise _cerr(f"tag {v.tag}, COSE_Sign is 98")
        v = v.value
    else:
        notes.append("untagged COSE_Sign (application context)")
    if not isinstance(v, list) or len(v) != 4:
        raise _cerr("COSE_Sign is an array of 4")
    body_raw, body_unprot, payload, sigs = v
    body = _header_map(body_raw, "body")
    if not isinstance(body_unprot, dict) or not isinstance(sigs, list):
        raise _cerr("unprotected header must be a map and signatures an array")
    if payload is None:
        raise _cerr("detached payload is not supported by this profile of SPEC §8.2")
    if not isinstance(payload, bytes):
        raise _cerr("payload must be a byte string")
    if payload != data:
        return Result(False, "PAYLOAD_MISMATCH", "the COSE payload is not the given data", pub.profile, notes=notes)
    if set(body) & set(body_unprot):
        raise _cerr("label in both protected and unprotected body header (RFC 9052 §3)")
    if 2 in body_unprot:
        raise _cerr("crit outside the protected header (RFC 9052 §3.1)")
    if body_unprot:
        notes.append(f"body unprotected labels {sorted(map(str, body_unprot))} ignored")
    crit = body.get(2)
    if not isinstance(crit, list) or "oss" not in crit:
        return Result(False, "BINDING_MISSING", "body protected crit must list 'oss' (SPEC §8.2)", pub.profile, notes=notes)
    unknown = [c for c in crit if c != "oss"]
    if unknown or len(crit) != 1:
        return Result(False, "UNKNOWN_CRITICAL", f"critical label(s) {unknown} not understood (RFC 9052 §3.1)",
                      pub.profile, notes=notes)
    o = body.get("oss")
    want = _oss(pub)
    if not isinstance(o, dict) or set(o) != {"bind", "profile", "v"} or o.get("v") != SPEC_VERSION:
        return Result(False, "BINDING_MISSING", f"oss must be exactly bind, profile, v={SPEC_VERSION}", pub.profile,
                      notes=notes)
    if o["profile"] != pub.profile:
        return Result(False, "PROFILE_MISMATCH", f"profile {o['profile']!r}, pinned {pub.profile!r}", pub.profile,
                      notes=notes)
    if o["bind"] != want["bind"]:
        return Result(False, "BINDING_MISMATCH", "oss.bind is not the binding of the pinned keys", pub.profile, notes=notes)
    for k in sorted(set(body) - {2, "oss"}, key=str):
        notes.append(f"body protected label {k!r} ignored")
    seen = {}
    for j, s in enumerate(sigs):
        if not isinstance(s, list) or len(s) != 3 or not isinstance(s[1], dict) or not isinstance(s[2], bytes):
            raise _cerr(f"signature {j}: COSE_Signature is [protected, unprotected map, signature bstr]")
        sp = _header_map(s[0], f"signature {j}")
        if set(sp) & set(s[1]):
            raise _cerr(f"signature {j}: label in both protected and unprotected header")
        if 2 in s[1]:
            raise _cerr(f"signature {j}: crit outside the protected header (RFC 9052 §3.1)")
        if 2 in sp:
            return Result(False, "UNKNOWN_CRITICAL", f"signature {j}: critical labels {sp[2]!r} not understood",
                          pub.profile, notes=notes)
        if 1 in s[1]:
            return Result(False, "BINDING_MISSING", f"signature {j}: alg must be protected", pub.profile, notes=notes)
        for k in sorted(set(sp) - {1}, key=str):
            notes.append(f"signature {j}: protected label {k!r} ignored")
        if s[1]:
            notes.append(f"signature {j}: unprotected labels {sorted(map(str, s[1]))} ignored")
        a = by_cose.get(sp.get(1)) if isinstance(sp.get(1), int) and not isinstance(sp.get(1), bool) else None
        if a is None:
            return Result(False, "UNKNOWN_ALG", f"signature {j}: alg {sp.get(1)!r} is not a layer of {pub.profile!r}",
                          pub.profile, notes=notes)
        if a in seen:
            return Result(False, "BAD_LAYER_COUNT", f"two signatures for {a}", pub.profile, notes=notes)
        seen[a] = (_sig_structure(body_raw, s[0], data), s[2])
    if sorted(seen) != sorted(algs):
        return Result(False, "BAD_LAYER_COUNT", f"layers {sorted(seen)}, profile needs {algs} (stripped or added)",
                      pub.profile, notes=notes)
    why = content_refusal(data)
    if why:
        return Result(False, "CONTENT_REFUSED", why, pub.profile, notes=notes)
    r = check_layers(pub, [(a, seen[a][0], seen[a][1], b"") for a in algs])
    r.notes = notes
    return r


__all__ = ["sign_jws", "verify_jws", "sign_cose", "verify_cose", "JOSE_ALG", "COSE_ALG", "ALG_ID", "ALGS",
           "PROFILE_ID", "PROFILES"]
