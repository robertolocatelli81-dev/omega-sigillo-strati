# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""The Python verifier and the JavaScript one (interop/js) on the same generated inputs: the same code on every one.

Key files, seals, stamped seals, JWS, COSE_Sign and contents are built from a valid one, broken in 0 to 3 places at any
level (member or label twice, absent, renamed, added, of another type; other spellings of the same value; bytes changed),
and signed again after the change, so that only the rule under test can refuse them.

Usage: python tools/differential.py [cases, default 6000] [seed, default 1] [node program, default interop/js/verify.mjs]
Needs node and `npm ci` in interop/js. Exit 0 = the same answers, and every code of REACHED seen; 1 = a difference.
"""
import base64
import collections
import copy
import json
import os
import random
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.join(ROOT, "src"), os.path.join(ROOT, "tools")]
import make_refusals as M  # noqa: E402

from sigillo_strati import cbor, containers as K, core as C  # noqa: E402
from sigillo_strati._nucleo.arguments import KEY_AS_ARGUMENT, private_keys  # noqa: E402
from sigillo_strati._nucleo.programs import which_absolute  # noqa: E402
from sigillo_strati.stamp import verify_stamped  # noqa: E402

REACHED = set("""OK LAYER_INVALID BAD_KEYS TRUNCATED BAD_MAGIC BAD_VERSION UNKNOWN_PROFILE BAD_LAYER_COUNT UNKNOWN_ALG LAYER_ORDER
BAD_SIG_LENGTH TRAILING_BYTES PROFILE_MISMATCH CONTENT_REFUSED TIME_INVALID TIME_NOT_CHECKED NO_IANA_ID MALFORMED_JWS PAYLOAD_MISMATCH
BINDING_MISSING UNKNOWN_CRITICAL BINDING_MISMATCH MALFORMED_COSE UNSUPPORTED_CBOR""".split())
R = random.Random()


class Members(list):
    """A JSON object or a CBOR map as a list of [name, value]: a name can be there twice."""


class Raw(str):
    """Text written as it is in a JSON text."""


class RawBytes(bytes):
    """Bytes written as they are in a CBOR item."""


def tree(v):
    if isinstance(v, dict):
        return Members([k, tree(x)] for k, x in v.items())
    return [tree(x) for x in v] if isinstance(v, list) else v


# ── the places of a tree, and what is done to one ──
def places(v, out):
    if isinstance(v, list):
        for i, x in enumerate(v):
            out.append((v, i))
            places(x[1] if isinstance(v, Members) else x, out)
    return out


def one_of(odd):
    return copy.deepcopy(R.choice(odd))   # it can be changed in its turn


def broken(v, odd, names):
    """`v` changed in one place, or replaced."""
    at = places(v, [])
    if not at or R.random() < .02:
        return one_of(odd)
    where, i = R.choice(at)
    pair = isinstance(where, Members)
    old = where[i][1] if pair else where[i]
    what = R.randrange(8)
    if what == 0:
        del where[i]
    elif what == 1:   # twice: the same value, or another one
        where.insert(R.randrange(len(where) + 1), [where[i][0], R.choice([old, one_of(odd)])] if pair else old)
    elif what == 2 and pair:
        where[i][0] = R.choice(names)
    elif what == 3:
        where.insert(R.randrange(len(where) + 1), [R.choice(names), one_of(odd)] if pair else one_of(odd))
    elif what == 4:
        R.shuffle(where)
    else:
        new = one_of(odd)
        if isinstance(old, str) and not isinstance(old, Raw) and R.random() < .6:
            new = near(old)
        elif isinstance(old, bytes) and R.random() < .6:
            new = flipped(old)
        elif R.random() < .1:
            new = [old]
        if pair:
            where[i][1] = new
        else:
            where[i] = new
    return v


def near(s):
    """A text close to `s`: another case, a character more, less or changed, padding, the last character moved by one."""
    i = R.randrange(len(s) + 1)
    c = R.choice("=+/ \n\tA-_\u00e9\u212a\0")
    return R.choice([s + "=", s + "==", s + "\n", " " + s, s[:-1], s[:i] + c + s[i:], s[:i] + c + s[i + 1:], s.upper(),
                     s.lower(), s[:-1] + chr(ord(s[-1]) + 1) if s else "A", s + "A", s + "AA", s + "AAA"])


def flipped(b, times=1):
    b = bytearray(b)
    for _ in range(times):
        if b:
            b[R.randrange(len(b))] ^= 1 << R.randrange(8)
    return bytes(b)


# ── JSON ──
JSON_NAMES = ["format", "version", "profile", "keys", "payload", "signatures", "protected", "signature", "header", "alg", "crit",
              "oss", "bind", "v", "kid", "b64", "kty", "x", "", "__proto__", "constructor", "toString", "ed25519", "ml-dsa-44",
              "ml-dsa-65", "slh-dsa-sha2-128s", "OSS"]
JSON_ODD = [None, True, False, 0, 1, -1, 1.5, "", "oss", "0.1.0", "0.2.0", "base", "medio", "lungo", "Ed25519", "ML-DSA-44",
            "ML-DSA-65", "none", "__proto__", "constructor", [], ["oss"], ["oss", "oss"], ["oss", "x"], ["x"], [1], [[]], Members(),
            Members([["kid", "x"]]), Members([["alg", "Ed25519"]]), Members([["crit", ["oss"]]]), Members([["__proto__", 1]]),
            *map(Raw, ["NaN", "Infinity", "-Infinity", "1e400", "-1e400", "1e-400", "1E+2", "-0", "-0.0", "01", "1.", ".5", "+1", "-", "1e",
                       "0x1", "9" * 4300, "9" * 4301, "-" + "9" * 4300, "-" + "9" * 4301, "9" * 4301 + ".0", "9" * 400, "9" * 400 + ".0",
                       "9" * 400 + "e0", '"\\ud800"', '"\\udc00\\ud800"', '"\\ud83d\\ude00"', '"\\uD83D\\u0041"', '"\\uffff"', '"\uffff"',
                       '"\\ufdd0"', '"\\ud83f\\udfff"', '"\U0001fffe"', '"\\u0000"', '"\\x41"', '"\\u12"', '"\\u+123"', '"\\u 123"', '"\\/"',
                       '"a\tb"', '"a\nb"', '"\x7f"', '"\u2028"', "'x'", "[1,]", "{,}", '{"a":1,}', '{"a"}', "{1:2}", "[1 2]", "tru",
                       "nullx", "//x\n1", "", '{"a":1,"a":1}', '{"a":1,"\\u0061":1}', "[" * 505 + "]" * 505, "[" * 508 + "]" * 508,
                       "[" * 509 + "]" * 509, "[" * 510 + "]" * 510, "[" * 511 + "]" * 511, "[" * 512 + "]" * 512, "[" * 513 + "]" * 513,
                       '"' + "[" * 600 + '"'])]


def text(v, plain):
    """JSON text of a tree; not plain: white space and escapes at random."""
    ws = (lambda: "") if plain else lambda: R.choice(["", "", "", " ", "\t", "\r\n", "\n"])
    if isinstance(v, Raw):
        return str(v)
    if isinstance(v, str):
        out = json.dumps(v, ensure_ascii=R.random() < .5)
        if not plain and v and v.isascii() and R.random() < .3:
            i = R.randrange(len(v))
            out = json.dumps(v[:i])[:-1] + "\\u%04X" % ord(v[i]) + json.dumps(v[i + 1:])[1:]
        return out
    if isinstance(v, Members):
        return "{" + ws() + ",".join(ws() + text(k, plain) + ws() + ":" + ws() + text(x, plain) + ws() for k, x in v) + "}"
    if isinstance(v, list):
        return "[" + ws() + ",".join(ws() + text(x, plain) + ws() for x in v) + "]"
    return json.dumps(v)


def json_bytes(v, plain=None):
    t = text(v, R.random() < .7 if plain is None else plain)
    b = t.encode("utf-8", "surrogatepass")
    if plain or R.random() < .93:
        return b
    return R.choice([b"\xef\xbb\xbf" + b, b + b" {}", b + b"\0", b[:-1], b"\x0b" + b, b"\xc2\xa0" + b, b + b"\n", t.encode("utf-16"), flipped(b),
                     b.replace(b'"', b'"\xff', 1), b.replace(b'"', b'"\xed\xa0\x80', 1), b.replace(b'"', b'"\xc0\x80', 1), b"", b"[" + b + b"]"])


# ── CBOR ──
CBOR_NAMES = [1, 2, 3, 4, 7, -1, 0, "oss", "bind", "profile", "v", "x", "", True, False, None, b"oss", 1 << 63, -(1 << 63), (1 << 64) - 1, (1 << 53) + 1,
              1 << 53, RawBytes(b"\x18\x01"), RawBytes(b"\x18\x02"), RawBytes(b"\x1b" + bytes(7) + b"\x01"), RawBytes(b"\x78\x03oss"),
              RawBytes(b"\xc1\x01"), RawBytes(b"\xf9\x3c\x00"), RawBytes(b"\x80")]
CBOR_ODD = [None, True, False, 0, 1, 2, -19, -48, -49, -8, "", "oss", "0.1.0", "base", "medio", b"", b"\xa0", b"\x80", [], ["oss"], ["oss", "oss"], ["oss", 1],
            [b"oss"], [1], [True], Members(), Members([[1, -19]]), Members([[2, ["oss"]]]), Members([[4, b"k"]]), Members([[True, -19]]),
            *map(RawBytes, [b"\xf7", b"\xf9\x3c\x00", b"\xfb" + bytes(8), b"\xe0", b"\xf8\x20", b"\xf8\x15", b"\xff", b"\x9f\xff", b"\xbf\xff", b"\x5f\x41a\xff", b"\x7f\xff",
                            b"\x1c", b"\x3f", b"\x5b" + b"\xff" * 8, b"\x9b" + b"\xff" * 8, b"\xbb" + b"\xff" * 8, b"\x7a\xff\xff\xff\xff", b"\x58", b"\x62\xc3\x28",
                            b"\x63\xed\xa0\x80", b"\x63\xef\xbb\xbf", b"\x38\x12", b"\x39\x00\x12", b"\x38\x2f", b"\x3b" + bytes(7) + b"\x12", b"\xd8\x62\x80", b"\xc0\x01",
                            b"\x81" * 12 + b"\x80", b"\x81" * 13 + b"\x80", b"\x81" * 14 + b"\x80", b"\x81" * 15 + b"\x80", b"\x81" * 16 + b"\x80", b"\x81" * 17 + b"\x80",
                            b"\xc1" * 14 + b"\x01", b"\xc1" * 16 + b"\x01", b""])]


def item(v):
    if isinstance(v, RawBytes):
        return bytes(v)
    if isinstance(v, cbor.Tag):
        return cbor._head(6, v.tag) + item(v.value)
    if isinstance(v, Members):
        return length(5, len(v)) + b"".join(item(k) + item(x) for k, x in v)
    if isinstance(v, list):
        return length(4, len(v)) + b"".join(map(item, v))
    if isinstance(v, (bytes, str)):
        b = v if isinstance(v, bytes) else v.encode("utf-8")
        return length(2 if isinstance(v, bytes) else 3, len(b)) + b
    return cbor.dumps(v)


def length(major, n):
    if R.random() < .97:
        return cbor._head(major, n)
    return R.choice([bytes([major << 5 | 26]) + struct.pack(">I", n), bytes([major << 5 | 27]) + struct.pack(">Q", n), bytes([major << 5 | 31]),
                     cbor._head(major, n + 1), cbor._head(major, max(0, n - 1))])


# ── contents ──
def contents():
    """Forms of SPEC §1.1 and data that look like them."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as S
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
    from cryptography.x509.oid import NameOID
    import datetime
    e, k, r = ed25519.Ed25519PrivateKey.generate(), ec.generate_private_key(ec.SECP256R1()), rsa.generate_private_key(65537, 2048)
    who, day = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")]), datetime.datetime(2026, 1, 1)
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(k.public_key()).serial_number(5)
            .not_valid_before(day).not_valid_after(day + datetime.timedelta(9)).sign(k, hashes.SHA256()))
    csr = x509.CertificateSigningRequestBuilder().subject_name(who).sign(e, None)
    crl = x509.CertificateRevocationListBuilder().issuer_name(who).last_update(day).next_update(day + datetime.timedelta(9)).sign(r, hashes.SHA256())
    out, spki = [], S.PublicFormat.SubjectPublicKeyInfo
    for enc in (S.Encoding.DER, S.Encoding.PEM):
        out += [x.public_bytes(enc) for x in (cert, csr, crl)] + [x.public_key().public_bytes(enc, spki) for x in (e, k, r)]
        out.append(r.public_key().public_bytes(enc, S.PublicFormat.PKCS1))
    out += [x.public_key().public_bytes(S.Encoding.OpenSSH, S.PublicFormat.OpenSSH) for x in (e, k, r)]
    out += [k.sign(b"x", ec.ECDSA(hashes.SHA256())), k.private_bytes(S.Encoding.DER, S.PrivateFormat.PKCS8, S.NoEncryption())]
    out += [b"\x30\x82\x01\x00" + bytes(256), b"\x30\x80", b"\x30\x84\xff\xff\xff\xff", b"\x30\x85" + bytes(9), b"0", b"\x30\x00", b"", b"text", b"# only\n"]
    return out


JWK = [Members([["kty", "OKP"], ["x", "AA"]]), Members([["keys", [Members([["kty", "EC"]])]]]), Members([["format", "oss-public-keys"]]),
       Members([["format", "oss-private-keys"], ["n", 1]]), Members([["keys", [1, Members([["a", 1]])]]]), Members([["a", Members([["kty", 1]])]])]


def content(forms):
    if R.random() < .3:
        return json_bytes(broken(tree(json.loads(text(one_of(JWK), True))), JSON_ODD, JSON_NAMES) if R.random() < .7 else R.choice(JWK))
    d = R.choice(forms)
    for _ in range(R.choice([0, 0, 1, 2])):
        i = R.randrange(len(d) + 1)
        d = R.choice([d + b"tail", d[:-1], b"\n" + d, d + b"\n", b"\xef\xbb\xbf" + d, flipped(d), d[:i] + R.choice([b" ", b"\n", b"\r", b"\x0b", b"\x0c", b"\x85", b"\xa0", b"=", b"\0"]) + d[i:],
                      d.replace(b" ", b"\t", 1), b"opt=1 " + d, b"# c\r\n\x0c \r" + d, d + b"\r" + d, d.replace(b"KEY", b"KEYS"), d.replace(b"BEGIN ", b"BEGIN  "), b"x" * 65500 + d,
                      d.rstrip(b"\n") + b"=", d.replace(b"=", b"")])
    if R.random() < .03:   # around the bound of 1 MiB
        d += R.choice([b"\n", b"\0"]) + b" " * ((1 << 20) - len(d) - R.choice([0, 1]))
    return d


# ── cases ──
class Signer:
    def __init__(self, profile):
        self.keys = C.generate(profile)
        self.pub = tree(json.loads(self.keys.public.to_json()))
        self.names = C._profile_algs(profile)

    def key_text(self):
        return json_bytes(self.pub, True)

    def sign(self, name, msg, container):
        return K._sign_raw(name, None, msg, self.keys.key_object(name)) if container else C._sign1(name, self.keys.key_object(name), msg)

    def seal(self, data):
        out = b"OSS\x01" + bytes([C.PROFILE_ID[self.keys.profile], len(self.names)])
        for i, n in enumerate(self.names):
            sig = self.sign(n, C.signed_bytes(self.keys.public, i, data), False)
            out += bytes([C.ALG_ID[n]]) + struct.pack(">H", len(sig)) + sig
        return out

    def jws(self, data, times):
        payload = near(C.b64u(data)) if times and R.random() < .05 else C.b64u(data)
        sigs, oss = [], K._oss(self.keys.public)
        inner = R.random() < .6
        for n in self.names:
            h = tree({"alg": K.JOSE_ALG[n], "crit": ["oss"], "oss": dict(oss, bind=C.b64u(oss["bind"]))})
            for _ in range(times if inner and R.random() < .6 else 0):
                h = broken(h, JSON_ODD, JSON_NAMES)
            other = moved(h, times)
            prot = C.b64u(json_bytes(h, None if times else True))
            sig = C.b64u(self.sign(n, f"{prot}.{payload}".encode(), True))
            sigs.append(tree({"protected": prot, "signature": sig}))
            if other or R.random() < .1:
                sigs[-1].append(["header", other or one_of(JSON_ODD)])
        d = tree({"payload": payload})
        d.append(["signatures", sigs])
        for _ in range(0 if inner else times):
            d = broken(d, JSON_ODD, JSON_NAMES)
        return json_bytes(d, None if times else True)

    def cose(self, data, times):
        body = tree({2: ["oss"], "oss": K._oss(self.keys.public)})
        level = R.randrange(3)
        for _ in range(times if level == 0 else 0):
            body = broken(body, CBOR_ODD, CBOR_NAMES)
        outer = moved(body, times)
        body, sigs = item(body), []
        for n in self.names:
            sp = tree({1: K.COSE_ALG[n]})
            for _ in range(times if level == 1 and R.random() < .6 else 0):
                sp = broken(sp, CBOR_ODD, CBOR_NAMES)
            other = moved(sp, times)
            sp = item(sp)
            sigs.append([sp, other, self.sign(n, cbor.dumps(["Signature", body, sp, b"", data]), True)])
        v = [body, outer, data, sigs]
        for _ in range(times if level == 2 else 0):
            if R.random() < .3:
                R.choice([x for x in (v, *sigs) if isinstance(x, list) and len(x) > 1] or [[0, 0]])[1] = one_of(
                    [x for x in CBOR_ODD if isinstance(x, Members)])
            else:
                v = broken(v, CBOR_ODD, CBOR_NAMES)
        out = item(v)
        return out if R.random() < .1 else cbor._head(6, 98 if R.random() < .97 else 18) + out


def moved(protected, times):
    """A member of a protected header moved to the unprotected one, or copied there, before the signature."""
    if not times or not isinstance(protected, Members) or not protected or R.random() > .08:
        return Members()
    m = R.choice(protected)
    if R.random() < .7:
        protected.remove(m)
    return Members([copy.deepcopy(m)])


def changed_seal(s):
    if len(s) < 100:   # cut by the change before
        return s + b"\0"
    heads = [0, 1, 2, 3, 4, 5, 6, 7, 8, 73, 74, 75]
    b = bytearray(s)
    what = R.randrange(9)
    if what < 3:
        b[R.choice(heads)] = R.choice([0, 1, 2, 3, 4, 5, 6, 64, 0x4F, 0x53, 0x54, 255, R.randrange(256)])
    elif what == 3:
        b[R.randrange(len(b))] ^= 1 << R.randrange(8)
    elif what == 4:   # the hints at the end of an ML-DSA signature
        i = len(b) - 1 - R.randrange(84)
        b[i], b[i - 1] = (b[i - 1], b[i]) if R.random() < .5 else (b[i], b[i - 1] ^ R.randrange(1, 256))
    elif what == 5:
        return s[:R.choice([R.randrange(12), R.randrange(len(s))])]
    elif what == 6:   # the first layer under the name of another
        b[6] = R.choice([2, 3, 5])
    elif what == 7:
        return s + R.choice([b"\0", s])
    else:   # S of Ed25519 plus a multiple of L
        n = int.from_bytes(b[41:73], "little") + R.choice([1, 2, 7]) * M.E.L
        b[41:73] = (n % (1 << 256)).to_bytes(32, "little")
    return bytes(b)


def cases(count):
    signers, forms = [Signer("base"), Signer("medio")], contents()
    V = json.load(open(os.path.join(ROOT, "vectors", "oss-0.1.0.json"), encoding="utf-8"))
    lungo = (json.dumps(V["profiles"]["lungo"]["public_keys"]).encode(), bytes.fromhex(V["data_hex"]), bytes.fromhex(V["profiles"]["lungo"]["native_hex"]))
    slow = 40   # SLH-DSA in Python alone
    for _ in range(count):
        s, form, times = R.choice(signers), R.choice(["native", "jws", "cose"]), R.choice([0, 1, 1, 1, 2, 3])
        what = R.randrange(10)
        keys, data = s.key_text(), bytes(R.randrange(256) for _ in range(R.choice([0, 1, 5, 23, 24, 255, 256])))
        if what == 0 and times:   # the key file
            v = tree(json.loads(keys))
            for _ in range(times):
                v = broken(v, JSON_ODD, JSON_NAMES)
            keys = json_bytes(v)
            times = 0
        elif what == 1:
            keys = json_bytes(tree(json.loads(keys)), False)
        elif what in (2, 3, 4):
            data = content(forms)
            times = R.choice([0, 0, 0, times])
        if form == "native":
            blob = s.seal(data)
            for _ in range(times):
                blob = changed_seal(blob)
            if R.random() < .2:
                token = R.choice([b"", b"token", bytes(1 << 20), bytes((1 << 20) + 1)] if R.random() < .1 else [b"", b"t", b"token"])
                blob = b"OST" + R.choice([b"\1"] * 9 + [b"\2"]) + struct.pack(">I", R.choice([len(token)] * 8 + [0, 1 << 20, (1 << 20) + 1, 1 << 31, (1 << 32) - 1])) + token + blob
                blob = blob if R.random() < .8 else blob[:R.randrange(12)]
        else:
            blob = getattr(s, form)(data, times)
        if R.random() < .04 and data:
            data = R.choice([flipped(data), data + b"!", b""])
        if R.random() < .02:
            keys = R.choice(signers).key_text()
        if R.random() < .02 and slow:
            slow -= 1
            keys, data, blob = lungo
            if form == "native" and R.random() < .8:
                blob = changed_seal(blob)
        yield form, data, blob, keys


def torsion_cases():
    """Every pair (torsion of the key, torsion of R), under a layer 0 made here."""
    t = [M.E.scalar_mul(i, M.T8) for i in range(8)]
    ml = C._keys_from_private("base", {"ed25519": bytes(32), "ml-dsa-44": M.SEED})
    for i in range(8):
        for j in range(8):
            pk = M.E.encode(M.E.add(M.E.scalar_mul(M.SECRET, M.B), t[i]))
            pub = C.PublicKeys("base", {"ed25519": pk, "ml-dsa-44": ml.public.keys["ml-dsa-44"]})
            sig = M.ed_sign(pk, C.signed_bytes(pub, 0, b"d"), 7 + i, t[j])[0]
            two = C._sign1("ml-dsa-44", ml.key_object("ml-dsa-44"), C.signed_bytes(pub, 1, b"d"))
            yield "native", b"d", b"OSS\1\1\2\1\0\x40" + sig + b"\2" + struct.pack(">H", len(two)) + two, pub.to_json().encode()


def bound_cases():
    """A key as text, at the bound of 1 MiB and one byte over: read as text or not."""
    s, blob = Signer("base"), struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 32) + bytes(32)
    for d in (b'{"kty":1}', b"ssh-ed25519 " + base64.b64encode(blob) + b"\n"):
        for size in (1 << 20, (1 << 20) + 1):
            data = d + b" " * (size - len(d))
            yield "native", data, s.seal(data), s.key_text()


def main(count=6000, seed=1, program=os.path.join(ROOT, "interop", "js", "verify.mjs")):
    R.seed(int(seed))
    todo = [*torsion_cases(), *bound_cases(), *cases(int(count))]
    f = {"native": verify_stamped, "jws": K.verify_jws, "cose": K.verify_cose}
    ours = [f[form](data, blob, keys).code for form, data, blob, keys in todo]
    lines = "".join(json.dumps({"form": a, "data": b.hex(), "seal": c.hex(), "keys": d.hex()}) + "\n" for a, b, c, d in todo)
    node = which_absolute("node")
    if node is None:
        print("node is not on PATH")
        return 1
    p = subprocess.run([node, program, "--cases"], input=lines, capture_output=True, text=True, encoding="utf-8")
    theirs = p.stdout.splitlines()
    if p.returncode or len(theirs) != len(todo):
        print(f"node stopped after {len(theirs)} of {len(todo)} cases, exit {p.returncode}: {p.stderr[-600:]}")
        return 1
    diff = [i for i in range(len(todo)) if ours[i] != theirs[i]]
    lacking = {c for c in ours if c == "BACKEND_UNAVAILABLE"} or REACHED - set(ours)
    print(f"{len(todo)} cases, seed {seed}: {len(diff)} with another answer; {ours.count('OK')} valid")
    print("codes: " + ", ".join(f"{k} {n}" for k, n in collections.Counter(ours).most_common()))
    for (form, a, b), n in collections.Counter((todo[i][0], ours[i], theirs[i]) for i in diff).most_common(400):
        print(f"  {n} {form}: Python {a}, JavaScript {b}")
    for i in diff[:3]:
        form, data, blob, keys = todo[i]
        print(json.dumps({"form": form, "data": data.hex()[:4000], "seal": blob.hex()[:8000], "keys": keys.hex()[:400]}))
    if lacking:
        print(f"the run proves less than it should: {sorted(lacking)}")
    return 1 if diff or lacking else 0


if __name__ == "__main__":
    if private_keys(sys.argv[1:]):
        print(KEY_AS_ARGUMENT, file=sys.stderr)
        sys.exit(2)
    sys.exit(main(*sys.argv[1:]))
