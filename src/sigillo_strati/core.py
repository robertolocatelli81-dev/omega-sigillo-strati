# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Layered Bound Seal (LBS) — native format of SPEC.md v0.1.0. Closed by construction: unknown = refused with a reason."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

SPEC_VERSION = "0.1.0"
MAGIC = b"OSS"
FORMAT_VERSION = 1

# id -> (name, public key bytes, signature bytes)   SPEC §2
ALGS: Dict[int, Tuple[str, int, int]] = {
    1: ("ed25519", 32, 64),
    2: ("ml-dsa-44", 1312, 2420),
    3: ("ml-dsa-65", 1952, 3309),
    5: ("slh-dsa-sha2-128s", 32, 7856),
}
ALG_ID = {v[0]: k for k, v in ALGS.items()}
# id -> (name, layer algorithm ids in order)   SPEC §3
PROFILES: Dict[int, Tuple[str, Tuple[int, ...]]] = {
    1: ("base", (1, 2)),
    2: ("medio", (1, 3)),
    3: ("lungo", (1, 3, 5)),
}
PROFILE_ID = {v[0]: k for k, v in PROFILES.items()}


class SealError(ValueError):
    """Input refused; `code` is the named reason of SPEC.md."""

    def __init__(self, code: str, reason: str):
        super().__init__(f"{code}: {reason}")
        self.code, self.reason = code, reason


class BackendUnavailable(SealError):
    def __init__(self, reason: str):
        super().__init__("BACKEND_UNAVAILABLE", reason)


# ── encoding helpers ─────────────────────────────────────────────────────────────────────────────────────
def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def unb64u(s, what: str) -> bytes:
    if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", s) or len(s) % 4 == 1:
        raise SealError("BAD_KEYS", f"{what}: not base64url without padding")
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        raise SealError("BAD_KEYS", f"{what}: not base64url") from None
    if b64u(raw) != s:
        raise SealError("BAD_KEYS", f"{what}: non-canonical base64url")
    return raw


def _no_dupes(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise ValueError(f"duplicate member {k!r}")
        d[k] = v
    return d


def strict_json(text, code: str):
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError:
            raise SealError(code, "not UTF-8") from None
    if not isinstance(text, str):
        raise SealError(code, f"expected JSON text, got {type(text).__name__}")
    try:
        return json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_bad_constant)
    except (ValueError, RecursionError) as e:
        raise SealError(code, f"not valid JSON: {str(e)[:100]}") from None


def _bad_constant(c):
    raise ValueError(f"{c} is not JSON")


# ── primitives (backend: cryptography; SLH-DSA: liboqs in C if its shared library is found, else pure-Python slh-dsa) ──
_SLH = "slh-dsa-sha2-128s"
_LIBOQS = {}   # path -> loaded library, or None when it cannot serve SLH-DSA-SHA2-128s


def _slh_backend():
    """("liboqs", lib) or ("pure", slhdsa). OSS_SLH_BACKEND = auto (default) | liboqs | pure; OSS_LIBOQS = path of the
    liboqs shared library (else the system search). The library is opened with ctypes, never downloaded or built."""
    want = os.environ.get("OSS_SLH_BACKEND", "auto")
    if want not in ("auto", "liboqs", "pure"):
        raise BackendUnavailable(f"OSS_SLH_BACKEND={want!r}: one of auto, liboqs, pure")
    if want != "pure":
        lib = _load_liboqs()
        if lib is not None:
            return "liboqs", lib
        if want == "liboqs":
            raise BackendUnavailable(f"{_SLH}: OSS_SLH_BACKEND=liboqs but no usable liboqs was found (>= 0.12, "
                                     "SLH-DSA enabled, NIST known answer passed); set OSS_LIBOQS to its shared library")
    try:
        import slhdsa
    except ImportError:
        raise BackendUnavailable(f"{_SLH} needs liboqs (C) or the optional package slh-dsa "
                                 "(pip install 'omega-sigillo-strati[lungo]')") from None
    return "pure", slhdsa


def _load_liboqs():
    import ctypes
    import ctypes.util
    path = os.environ.get("OSS_LIBOQS") or ctypes.util.find_library("oqs")
    if not path:
        return None
    if os.path.dirname(path) and not os.path.isfile(path):   # a FIFO would block dlopen forever; not a library anyway
        return None
    if path not in _LIBOQS:
        lib = None
        try:
            c = ctypes.CDLL(path)
            vp, sz, u8 = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p
            c.OQS_init.restype = None
            c.OQS_SIG_new.restype, c.OQS_SIG_new.argtypes = vp, [ctypes.c_char_p]
            c.OQS_SIG_free.restype, c.OQS_SIG_free.argtypes = None, [vp]
            c.OQS_SIG_keypair.restype, c.OQS_SIG_keypair.argtypes = ctypes.c_int, [vp, u8, u8]
            c.OQS_SIG_sign_with_ctx_str.restype = ctypes.c_int
            c.OQS_SIG_sign_with_ctx_str.argtypes = [vp, u8, ctypes.POINTER(sz), u8, sz, u8, sz, u8]
            c.OQS_SIG_verify_with_ctx_str.restype = ctypes.c_int
            c.OQS_SIG_verify_with_ctx_str.argtypes = [vp, u8, sz, u8, sz, u8, sz, u8]
            c.OQS_init()
            h = c.OQS_SIG_new(b"SLH_DSA_PURE_SHA2_128S")   # NULL: algorithm absent or disabled in this build
            if h:
                c.OQS_SIG_free(h)
                lib = c if _kat_ok(c) else None
        except (OSError, AttributeError):   # not loadable, or older than the ctx_str functions (liboqs < 0.12)
            lib = None
        _LIBOQS[path] = lib
    return _LIBOQS[path]


def _kat_ok(lib) -> bool:
    """A NIST answer verifies and its tampered copy does not: a liboqs built wrong (e.g. byte order) is never used."""
    from . import _slh_kat as K
    bad = bytearray(K.SIG)
    bad[0] ^= 1
    return _oqs_verify(lib, K.PK, K.MSG, K.SIG, K.CTX) is True and _oqs_verify(lib, K.PK, K.MSG, bytes(bad), K.CTX) is False


def _oqs_call(lib, fn, *args) -> bool:
    h = lib.OQS_SIG_new(b"SLH_DSA_PURE_SHA2_128S")
    if not h:
        raise BackendUnavailable(f"{_SLH}: liboqs refused to create the algorithm")
    try:
        return getattr(lib, fn)(h, *args) == 0   # OQS_SUCCESS
    finally:
        lib.OQS_SIG_free(h)


def _oqs_sign(lib, sk: bytes, msg: bytes, ctx: bytes) -> bytes:
    import ctypes
    out, n = ctypes.create_string_buffer(7856), ctypes.c_size_t(0)
    if not _oqs_call(lib, "OQS_SIG_sign_with_ctx_str", out, ctypes.byref(n), msg, len(msg), ctx, len(ctx), sk) \
            or n.value != 7856:
        raise BackendUnavailable(f"{_SLH}: liboqs could not sign")
    return out.raw


def _oqs_verify(lib, pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    return _oqs_call(lib, "OQS_SIG_verify_with_ctx_str", msg, len(msg), sig, len(sig), ctx, len(ctx), pk)


class _OqsSlhKey:
    """A 64-byte SLH-DSA-SHA2-128s private key (SK.seed||SK.prf||PK.seed||PK.root) signed with by liboqs."""

    def __init__(self, lib, raw: bytes):
        self.lib, self.raw, self.pub = lib, raw, raw[32:]


def _slh_pure():
    kind, mod = _slh_backend()
    if kind == "pure":
        return mod
    try:
        import slhdsa
    except ImportError:
        raise BackendUnavailable(f"{_SLH}: deriving a key from given seeds needs the optional package slh-dsa") from None
    return slhdsa


def _mldsa_cls(name):
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        raise BackendUnavailable("this cryptography has no ML-DSA (cryptography >= 48 needed)") from None
    return {"ml-dsa-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey),
            "ml-dsa-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey)}[name]


def slh_keypair_from_seeds(sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> bytes:
    """FIPS 205 slh_keygen_internal: returns the 64-byte private key SK.seed||SK.prf||PK.seed||PK.root."""
    s = _slh_pure()
    from slhdsa.lowlevel.addresses import Address
    from slhdsa.lowlevel.xmss import XMSS
    par = s.sha2_128s
    root = XMSS(par).node(sk_seed, 0, par.h_m, pk_seed, Address(par.d - 1, 0))
    return sk_seed + sk_prf + pk_seed + root


def _private_from_bytes(name: str, raw: bytes):
    """(private key object, public key bytes)."""
    if name == "ed25519":
        from cryptography.hazmat.primitives.asymmetric import ed25519
        k = ed25519.Ed25519PrivateKey.from_private_bytes(raw)
        return k, k.public_key().public_bytes_raw()
    if name.startswith("ml-dsa"):
        from cryptography.exceptions import UnsupportedAlgorithm
        try:
            k = _mldsa_cls(name)[0].from_seed_bytes(raw)
        except UnsupportedAlgorithm:
            raise BackendUnavailable(f"{name}: not supported by this cryptography backend") from None
        return k, k.public_key().public_bytes_raw()
    if name == _SLH:
        kind, s = _slh_backend()
        bad = SealError("BAD_KEYS", f"{_SLH}: private key root does not match its seeds")
        if kind == "liboqs":   # a signature under PK.seed||PK.root verifies only if the root is the one of the seeds
            k = _OqsSlhKey(s, raw)
            if len(raw) != 64 or not _oqs_verify(s, k.pub, b"", _oqs_sign(s, raw, b"", b""), b""):
                raise bad
            return k, k.pub
        try:
            sk = s.SecretKey.from_digest(raw, s.sha2_128s)
        except Exception:
            raise bad from None
        return sk, sk.pubkey.digest()
    raise SealError("BAD_KEYS", f"unknown algorithm {name!r}")


_P25519 = 2 ** 255 - 19
# y of the Ed25519 points of order 1, 2, 4 and 8: under such a public key a signature verifies for messages nobody signed
_SMALL_ORDER_Y = {0, 1, _P25519 - 1, 2707385501144840649318225287225658788936804267575313519463743609750303402022,
                  _P25519 - 2707385501144840649318225287225658788936804267575313519463743609750303402022}


def _weak_ed25519(pk: bytes) -> bool:
    y = int.from_bytes(pk, "little") & ((1 << 255) - 1)
    return y >= _P25519 or y in _SMALL_ORDER_Y   # non-canonical encoding, or a point of small order


_PRIV_LEN = {"ed25519": 32, "ml-dsa-44": 32, "ml-dsa-65": 32, "slh-dsa-sha2-128s": 64}


def _new_private(name: str) -> bytes:
    if name == _SLH:
        kind, s = _slh_backend()
        if kind == "liboqs":
            import ctypes
            pk, sk = ctypes.create_string_buffer(32), ctypes.create_string_buffer(64)
            if not _oqs_call(s, "OQS_SIG_keypair", pk, sk) or sk.raw[32:] != pk.raw:
                raise BackendUnavailable(f"{_SLH}: liboqs could not generate a key")
            return sk.raw
        return slh_keypair_from_seeds(os.urandom(16), os.urandom(16), os.urandom(16))
    return os.urandom(32)


def _ctx(name: str) -> bytes:
    return b"OSS-v1/" + name.encode("ascii")


def _sign1(name: str, sk, msg: bytes) -> bytes:
    if name == "ed25519":
        return sk.sign(msg)
    if name.startswith("ml-dsa"):
        return sk.sign(msg, _ctx(name))
    if name == _SLH:   # verified before it leaves: a fault while signing a hash-based scheme can leak a forgery
        if isinstance(sk, _OqsSlhKey):
            sig = _oqs_sign(sk.lib, sk.raw, msg, _ctx(name))
            ok = _oqs_verify(sk.lib, sk.pub, msg, sig, _ctx(name))
        else:
            sig = sk.sign_pure(msg, randomize=True, ctx=_ctx(name))
            ok = sk.pubkey.verify_pure(msg, sig, _ctx(name)) is True
        if not ok:
            raise BackendUnavailable(f"{_SLH}: the new signature does not verify (fault while signing?)")
        return sig
    raise SealError("UNKNOWN_ALG", name)


def verify1(name: str, pk: bytes, msg: bytes, sig: bytes, ctx: Optional[bytes] = None) -> bool:
    """One primitive verification. ctx None = this format's context. Never raises on bad input: False."""
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    try:   # bytes-like only, as bytes: liboqs is reached through ctypes, which raises on anything else
        pk, msg, sig = bytes(memoryview(pk)), bytes(memoryview(msg)), bytes(memoryview(sig))
        ctx = _ctx(name) if ctx is None else bytes(memoryview(ctx))
    except TypeError:
        return False
    try:
        if name == "ed25519":
            from cryptography.hazmat.primitives.asymmetric import ed25519
            ed25519.Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
            return True
        if name.startswith("ml-dsa"):
            _mldsa_cls(name)[1].from_public_bytes(pk).verify(sig, msg, ctx)
            return True
    except BackendUnavailable:   # a SealError, hence a ValueError: never read it as "signature invalid"
        raise
    except UnsupportedAlgorithm:   # cryptography without ML-DSA in its backend (e.g. 47, or built on an older OpenSSL)
        raise BackendUnavailable(f"{name}: not supported by this cryptography backend") from None
    except (InvalidSignature, ValueError):
        return False
    if name == _SLH:
        kind, s = _slh_backend()
        if len(pk) != 32 or len(sig) != 7856:
            return False
        if kind == "liboqs":
            return _oqs_verify(s, pk, msg, sig, ctx)
        try:
            return s.PublicKey.from_digest(pk, s.sha2_128s).verify_pure(msg, sig, ctx) is True
        except Exception:  # pure-Python library on odd input: never "valid"
            return False
    return False


# ── keys ─────────────────────────────────────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class PublicKeys:
    profile: str
    keys: Dict[str, bytes]

    def to_json(self) -> str:
        return json.dumps({"format": "oss-public-keys", "version": SPEC_VERSION, "profile": self.profile,
                           "keys": {a: b64u(v) for a, v in self.keys.items()}}, sort_keys=True, separators=(",", ":"))


@dataclass(frozen=True)
class Keys:
    profile: str
    private: Dict[str, bytes] = field(repr=False)
    public: PublicKeys = None
    _objs: Dict[str, object] = field(default_factory=dict, repr=False, compare=False)   # parsed private keys, cached

    def key_object(self, name: str):
        if name not in self._objs:
            self._objs[name] = _private_from_bytes(name, self.private[name])[0]
        return self._objs[name]

    def to_json(self) -> str:
        return json.dumps({"format": "oss-private-keys", "version": SPEC_VERSION, "profile": self.profile,
                           "keys": {a: b64u(v) for a, v in self.private.items()}}, sort_keys=True, separators=(",", ":"))

    def __repr__(self):
        return f"Keys(profile={self.profile!r}, private=<hidden>)"


def _profile_algs(profile: str) -> List[str]:
    if not isinstance(profile, str) or profile not in PROFILE_ID:
        raise SealError("UNKNOWN_PROFILE", f"profile {profile!r}: one of {sorted(PROFILE_ID)}")
    return [ALGS[a][0] for a in PROFILES[PROFILE_ID[profile]][1]]


def generate(profile: str = "base") -> Keys:
    """New keys for a profile of SPEC §3."""
    algs = _profile_algs(profile)
    priv = {a: _new_private(a) for a in algs}
    return _keys_from_private(profile, priv)


def _keys_from_private(profile: str, priv: Dict[str, bytes]) -> Keys:
    pub = {a: _private_from_bytes(a, priv[a])[1] for a in _profile_algs(profile)}
    return Keys(profile, dict(priv), PublicKeys(profile, pub))


def _parse_key_file(obj, kind: str):
    d = strict_json(obj, "BAD_KEYS") if isinstance(obj, (str, bytes, bytearray)) else obj
    want = {"format", "version", "profile", "keys"}
    if not isinstance(d, dict) or set(d) != want:
        raise SealError("BAD_KEYS", f"members must be exactly {sorted(want)}"
                        f"{'; found ' + str(sorted(d)) if isinstance(d, dict) else ''}")
    if d["format"] != kind:
        raise SealError("BAD_KEYS", f"format {d['format']!r}, expected {kind!r}")
    if d["version"] != SPEC_VERSION:
        raise SealError("BAD_KEYS", f"version {d['version']!r}, expected {SPEC_VERSION!r}")
    if not isinstance(d["profile"], str) or d["profile"] not in PROFILE_ID:
        raise SealError("BAD_KEYS", f"profile {d['profile']!r} unknown")
    algs = _profile_algs(d["profile"])
    if not isinstance(d["keys"], dict) or sorted(d["keys"]) != sorted(algs):
        raise SealError("BAD_KEYS", f"keys must be exactly {algs} for profile {d['profile']!r}")
    out = {}
    for a in algs:
        raw = unb64u(d["keys"][a], f"key {a}")
        n = _PRIV_LEN[a] if kind == "oss-private-keys" else ALGS[ALG_ID[a]][1]
        if len(raw) != n:
            raise SealError("BAD_KEYS", f"key {a}: {len(raw)} bytes, expected {n}")
        if a == "ed25519" and kind == "oss-public-keys" and _weak_ed25519(raw):
            raise SealError("BAD_KEYS", "key ed25519: small-order or non-canonical point (SPEC §6)")
        out[a] = raw
    return d["profile"], out


def load_public_keys(obj) -> PublicKeys:
    """PublicKeys from a PublicKeys, a Keys (its public half) or the JSON text of SPEC §6."""
    if isinstance(obj, Keys):
        return obj.public
    if isinstance(obj, PublicKeys):
        _parse_key_file(obj.to_json(), "oss-public-keys")
        return obj
    p, k = _parse_key_file(obj, "oss-public-keys")
    return PublicKeys(p, k)


def load_keys(obj) -> Keys:
    if isinstance(obj, Keys):
        return obj
    p, k = _parse_key_file(obj, "oss-private-keys")
    return _keys_from_private(p, k)


# ── content rule SPEC §1.1 ───────────────────────────────────────────────────────────────────────────────
_PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----")
_PEM_REFUSED = {b"CERTIFICATE", b"X509 CERTIFICATE", b"X509 CRL", b"CERTIFICATE REQUEST", b"NEW CERTIFICATE REQUEST",
                b"TRUSTED CERTIFICATE"}   # "X509 CERTIFICATE": the old label, still read by OpenSSL as a certificate
# key or certificate type, then its base64 blob, which starts with the same type name (RFC 4253 §6.6, OpenSSH PROTOCOL.certkeys)
_SSH = re.compile(rb"(?:^|\s)([a-z0-9][a-z0-9@.-]{2,63}) ([A-Za-z0-9+/]+={0,2})(?=\s|$)")


def _ssh_key_line(line: bytes) -> bool:
    return any(_ssh_blob_type(m.group(2)) == m.group(1) for m in _SSH.finditer(line))


def _der_prefix(data: bytes) -> bytes:
    """The first DER element: OpenSSL reads a certificate followed by other bytes as that certificate."""
    if len(data) < 2 or data[1] < 0x80:
        return data[:2 + data[1]] if len(data) >= 2 else data
    k = data[1] & 0x7F
    if not 1 <= k <= 4 or len(data) < 2 + k:
        return data
    return data[:2 + k + int.from_bytes(data[2:2 + k], "big")]


def _ssh_blob_type(b64: bytes) -> bytes:
    try:
        blob = base64.b64decode(b64, validate=True)
    except (binascii.Error, ValueError):
        return b""
    n = int.from_bytes(blob[:4], "big")
    return blob[4:4 + n] if len(blob) >= 4 + n else b""


def content_refusal(data: bytes) -> Optional[str]:
    """Why the content is a key or certificate this format refuses to seal (SPEC §1.1), or None."""
    head = data[:1 << 16]
    for m in _PEM.finditer(head):
        label = m.group(1).strip()
        if label in _PEM_REFUSED or label.endswith(b"PUBLIC KEY"):
            return f"PEM {label.decode()} armour: a seal signs data, never certificates or public keys (SPEC §1.1)"
    if len(data) <= 1 << 20:
        lines = [x for x in bytes(data).splitlines() if x.strip() and not x.lstrip().startswith(b"#")]
        if lines and all(_ssh_key_line(x) for x in lines):
            return "OpenSSH public key or certificate lines (SPEC §1.1)"
    if data[:1] == b"\x30" and len(data) <= 1 << 20:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        for what, f in (("X.509 certificate", x509.load_der_x509_certificate), ("certificate request", x509.load_der_x509_csr),
                        ("X.509 CRL", x509.load_der_x509_crl), ("SubjectPublicKeyInfo", serialization.load_der_public_key)):
            try:
                f(_der_prefix(bytes(data)))
                return f"DER {what} (SPEC §1.1)"
            except Exception:
                pass
    t = bytes(data)[3:] if bytes(data[:3]) == b"\xef\xbb\xbf" else bytes(data)   # a UTF-8 BOM does not hide a JWK
    s = t.lstrip()[:1]
    if s == b"{" and len(data) <= 1 << 20:
        try:
            d = json.loads(t.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            return None
        if isinstance(d, dict):
            if "kty" in d:
                return "JWK (SPEC §1.1)"
            if isinstance(d.get("keys"), list) and any(isinstance(k, dict) and "kty" in k for k in d["keys"]):
                return "JWK Set (SPEC §1.1)"
            if d.get("format") in ("oss-public-keys", "oss-private-keys"):
                return "key file of this format (SPEC §1.1)"
    return None


# ── binding and signed bytes SPEC §4 ─────────────────────────────────────────────────────────────────────
def binding(pub: PublicKeys) -> bytes:
    pid = PROFILE_ID[pub.profile]
    layer_ids = PROFILES[pid][1]
    h = hashlib.sha512(b"OSS-v1/bind" + bytes([pid, len(layer_ids)]))
    for a in layer_ids:
        pk = pub.keys[ALGS[a][0]]
        h.update(bytes([a]) + struct.pack(">H", len(pk)) + pk)
    return h.digest()


def signed_bytes(pub: PublicKeys, i: int, data: bytes, b: Optional[bytes] = None) -> bytes:
    pid = PROFILE_ID[pub.profile]
    a = PROFILES[pid][1][i]
    return b"OSS-v1/msg\x00" + bytes([pid, i, a]) + (b if b is not None else binding(pub)) + bytes(data)


# ── seal ─────────────────────────────────────────────────────────────────────────────────────────────────
def _data(data) -> bytes:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise SealError("MALFORMED_INPUT", f"data must be bytes, got {type(data).__name__}")
    return bytes(data)


def sign(data, keys) -> bytes:
    """Native seal (SPEC §5) of `data` with every key of the profile. Checked before it is returned."""
    data = _data(data)
    keys = load_keys(keys)
    why = content_refusal(data)
    if why:
        raise SealError("CONTENT_REFUSED", why)
    pid = PROFILE_ID[keys.profile]
    b = binding(keys.public)
    out = bytearray(MAGIC + bytes([FORMAT_VERSION, pid, len(PROFILES[pid][1])]))
    for i, a in enumerate(PROFILES[pid][1]):
        name = ALGS[a][0]
        sig = _sign1(name, keys.key_object(name), signed_bytes(keys.public, i, data, b))
        out += bytes([a]) + struct.pack(">H", len(sig)) + sig
    r = verify(data, bytes(out), keys.public)
    if not r.ok:
        raise SealError("SELF_CHECK_FAILED", f"the new seal does not verify: {r.code} {r.reason}")
    return bytes(out)


def parse_seal(seal) -> Tuple[int, List[Tuple[int, bytes]]]:
    """(profile id, [(alg id, signature)]) or SealError with the reason of SPEC §5."""
    if not isinstance(seal, (bytes, bytearray, memoryview)):
        raise SealError("MALFORMED_INPUT", f"seal must be bytes, got {type(seal).__name__}")
    s = bytes(seal)
    if len(s) < 6:
        raise SealError("TRUNCATED", f"{len(s)} bytes, the header alone is 6")
    if s[:3] != MAGIC:
        raise SealError("BAD_MAGIC", "not an OSS seal")
    if s[3] != FORMAT_VERSION:
        raise SealError("BAD_VERSION", f"format version {s[3]}, expected {FORMAT_VERSION}")
    pid, n = s[4], s[5]
    if pid not in PROFILES:
        raise SealError("UNKNOWN_PROFILE", f"profile id {pid}")
    want = PROFILES[pid][1]
    if n != len(want):
        raise SealError("BAD_LAYER_COUNT", f"{n} layers, profile {PROFILES[pid][0]} has {len(want)}")
    pos, layers = 6, []
    for i in range(n):
        if pos + 3 > len(s):
            raise SealError("TRUNCATED", f"layer {i} header cut")
        a, ln = s[pos], struct.unpack(">H", s[pos + 1:pos + 3])[0]
        if a not in ALGS:
            raise SealError("UNKNOWN_ALG", f"layer {i}: algorithm id {a}")
        if a != want[i]:
            raise SealError("LAYER_ORDER", f"layer {i} is {ALGS[a][0]}, profile wants {ALGS[want[i]][0]}")
        if ln != ALGS[a][2]:
            raise SealError("BAD_SIG_LENGTH", f"layer {i} ({ALGS[a][0]}): {ln} bytes, fixed size {ALGS[a][2]}")
        if pos + 3 + ln > len(s):
            raise SealError("TRUNCATED", f"layer {i} signature cut")
        layers.append((a, s[pos + 3:pos + 3 + ln]))
        pos += 3 + ln
    if pos != len(s):
        raise SealError("TRAILING_BYTES", f"{len(s) - pos} bytes after the last layer")
    return pid, layers


@dataclass
class Result:
    ok: bool
    code: str
    reason: str
    profile: Optional[str] = None
    layers: List[Tuple[str, Optional[bool]]] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    time: Optional[str] = None   # SPEC §10: the seal existed by then, only when a time-stamp was verified
    tsa: Optional[str] = None

    def __bool__(self):
        return self.ok

    def to_dict(self):
        return {"ok": self.ok, "code": self.code, "reason": self.reason, "profile": self.profile,
                "layers": [list(x) for x in self.layers], "notes": list(self.notes), "time": self.time, "tsa": self.tsa}


def verify(data, seal, public_keys) -> Result:
    """SPEC §7. Never raises on bad input: the Result names the reason."""
    try:
        pub = load_public_keys(public_keys)
    except SealError as e:
        return Result(False, e.code, e.reason)
    try:
        data = _data(data)
        pid, layers = parse_seal(seal)
    except SealError as e:
        return Result(False, e.code, e.reason, pub.profile)
    if PROFILES[pid][0] != pub.profile:
        return Result(False, "PROFILE_MISMATCH",
                      f"seal profile {PROFILES[pid][0]!r}, pinned keys are for {pub.profile!r}", pub.profile)
    why = content_refusal(data)
    if why:
        return Result(False, "CONTENT_REFUSED", why, pub.profile)
    return check_layers(pub, [(ALGS[a][0], signed_bytes(pub, i, data), sig, None) for i, (a, sig) in enumerate(layers)])


def check_layers(pub: PublicKeys, items) -> Result:
    """items: [(alg name, signed bytes, signature, ctx or None)]. N of N; every layer is evaluated and reported."""
    out, missing = [], None
    for name, msg, sig, ctx in items:
        try:
            out.append((name, verify1(name, pub.keys[name], msg, sig, ctx)))
        except BackendUnavailable as e:
            out.append((name, None))
            missing = e.reason
    bad = [n for n, v in out if v is False]
    if bad:
        return Result(False, "LAYER_INVALID", f"layer(s) {bad} do not verify; every layer is required (SPEC §7)",
                      pub.profile, out)
    if missing:
        return Result(False, "BACKEND_UNAVAILABLE", missing, pub.profile, out)
    return Result(True, "OK", f"{len(out)} of {len(out)} layers valid, bound to all {len(out)} public keys",
                  pub.profile, out)
