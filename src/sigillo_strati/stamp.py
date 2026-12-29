# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Stamped seal of SPEC §10: a native seal with one RFC 3161 time-stamp token. The token is read and verified by
pq-scitt (extra "time"), offline; nothing here talks to a TSA."""
from __future__ import annotations

import hashlib
import struct
import time as _clock
from datetime import datetime, timedelta, timezone

from .core import BackendUnavailable, Result, SealError, _data, binding, load_public_keys, verify

MAGIC_STAMPED = b"OST\x01"
MAX_TOKEN = 1 << 20
_PRIVATE = ("_verifica", "_giorno", "_apri", "_attributi", "_ess", "_set", "_seq", "_singolo", "_di_tipo", "_uno", "_tlv", "OID_ESS_1", "OID_ESS_2")
MAX_AHEAD = 300   # seconds the TSA's clock may be ahead of this one


def _rfc3161():
    try:
        from pq_scitt.scitt import timestamp
        for name in _PRIVATE:   # another version may not have them
            getattr(timestamp, name)
    except (ImportError, AttributeError) as e:
        raise BackendUnavailable(f"the time-stamp check needs pq-scitt (pip install 'omega-sigillo-strati[time]'): {e}") from None
    return timestamp


def _stamped_bytes(data: bytes, seal: bytes, pub) -> bytes:
    """T of SPEC §10 without its first two bytes, which pq-scitt adds (the CBOR head of a string of 203 bytes)."""
    return b"OSS-v1/time" + binding(pub) + hashlib.sha512(data).digest() + hashlib.sha512(seal).digest()


def _named_off_the_path(ts, token: bytes, path) -> bool:
    """SPEC §10 step 3: a signing-certificate attribute names a certificate that is not of the path (signer first).
    shortcut: private functions of pq-scitt 0.5.0 (version pinned), which reads the first name only; to be removed with
    the release of pq-scitt that reads them all."""
    signer_info = ts._set(ts._apri(token)[3][0], 0x31, "signerInfos")[0]
    attributes = ts._attributi(signer_info.figli()[3])
    for oid in (ts.OID_ESS_1, ts.OID_ESS_2):
        if oid not in attributes:
            continue
        value = ts._singolo(attributes, oid, "signing-certificate")
        names = ts._di_tipo(ts._seq(value, "SigningCertificate", 1, 2)[0], 0x30, "certs").figli()
        if not 1 <= len(names) <= len(path):
            return True
        for i, name in enumerate(names):
            alone = {oid: [ts._uno(ts._tlv(0x30, ts._tlv(0x30, name.grezzo)), "SigningCertificate")]}
            if not any(_names(ts, alone, c) for c in (path[:1] if i == 0 else path)):
                return True
    return False


def _names(ts, attribute, certificate) -> bool:
    try:
        ts._ess(attribute, certificate)
        return True
    except ts.MarcaError:
        return False


def split_stamped(blob: bytes):
    """(token or None, seal) or SealError. Without the magic of a stamped seal the input is the seal itself."""
    if blob[:4] != MAGIC_STAMPED:
        return None, blob
    if len(blob) < 8:
        raise SealError("TRUNCATED", "stamped seal shorter than its header")
    n = struct.unpack(">I", blob[4:8])[0]
    if not 1 <= n <= MAX_TOKEN:
        raise SealError("TIME_INVALID", f"a token of {n} bytes, 1 to {MAX_TOKEN} are read")
    return blob[8:8 + n], blob[8 + n:]   # a token cut short leaves no seal: TRUNCATED


def time_request(data, seal, public_keys) -> bytes:
    """The RFC 3161 request (DER) for a valid native seal, to send to a TSA as application/timestamp-query."""
    pub = load_public_keys(public_keys)
    r = verify(data, seal, pub)
    if not r.ok:
        raise SealError(r.code, r.reason)
    return _rfc3161().richiesta(_stamped_bytes(_data(data), bytes(seal), pub))


def attach_stamp(data, seal, reply, public_keys, anchors, now=None) -> bytes:
    """The stamped seal, from the reply of the TSA (DER). Checked against `anchors` before it is returned."""
    ts = _rfc3161()
    try:
        token = ts.token_da_risposta(reply)
    except ts.MarcaError as e:
        raise SealError("TIME_INVALID", f"reply of the TSA: {e.dettaglio}") from None
    out = MAGIC_STAMPED + struct.pack(">I", len(token)) + token + bytes(seal)
    r = verify_stamped(data, out, public_keys, anchors, now)
    if not r.ok:
        raise SealError(r.code, r.reason)
    return out


def verify_stamped(data, blob, public_keys, anchors=None, now=None) -> Result:
    """SPEC §10. `anchors`: the PEM trust anchors of the TSA, bytes; None = the stamp is not checked, and then a stamped
    seal is not valid. `now`: seconds since 1970 as an int, default the clock. Never raises on bad input."""
    if now is None:
        now = int(_clock.time())
    elif type(now) is not int or not 0 <= now < 253402300800:   # a float or a bool is not a verdict on the token
        return Result(False, "MALFORMED_INPUT", "now: an integer of seconds from 1970 to 9999")
    try:
        token, seal = split_stamped(bytes(memoryview(blob)))
    except TypeError:
        return Result(False, "MALFORMED_INPUT", f"seal must be bytes, got {type(blob).__name__}")
    except SealError as e:
        return Result(False, e.code, e.reason)
    r = verify(data, seal, public_keys)
    if not r.ok and r.code != "BACKEND_UNAVAILABLE":
        return r
    if token is None:
        if anchors is not None and r.ok:
            r.ok, r.code, r.reason = False, "TIME_MISSING", "anchors given, and the seal has no time-stamp"
        return r
    if anchors is None:
        if r.ok:
            r.ok, r.code, r.reason = False, "TIME_NOT_CHECKED", "stamped seal: the trust anchors of the TSA are needed"
        return r
    try:
        ts = _rfc3161()
    except BackendUnavailable as e:
        r.ok, r.code, r.reason = False, e.code, e.reason
        return r
    try:
        roots = ts.carica_radici(anchors)
    except (ts.MarcaError, TypeError):
        r.ok, r.code, r.reason = False, "BAD_ANCHORS", "the trust anchors are not PEM certificates"
        return r
    try:
        stamped = _stamped_bytes(_data(data), seal, load_public_keys(public_keys))
        m, _, path = ts._verifica(token, lambda name: ts.impronta(stamped, name), roots, ts._giorno(now))
        if _named_off_the_path(ts, token, path):
            raise ts.MarcaError("marca_non_valida", "the token names a certificate that is not of the path of its signer")
        if m.istante > now + MAX_AHEAD:
            raise ts.MarcaError("marca_non_valida", "the time of the token is in the future")
    except ts.MarcaError as e:   # proved wrong: before a layer that could not be evaluated
        r.ok, r.code, r.reason = False, "TIME_INVALID", f"time-stamp: {e.dettaglio}"
        return r
    r.time = (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=m.entro)).strftime("%Y-%m-%dT%H:%M:%SZ")
    r.tsa = m.tsa
    return r
