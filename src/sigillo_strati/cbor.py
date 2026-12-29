# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Roberto Locatelli
"""Minimal CBOR (RFC 8949) for COSE_Sign: deterministic encoder (§4.2.1), strict decoder (definite lengths only)."""
from __future__ import annotations

import struct


class CBORError(ValueError):
    def __init__(self, code: str, reason: str):
        super().__init__(f"{code}: {reason}")
        self.code, self.reason = code, reason


class Tag:
    def __init__(self, tag: int, value):
        self.tag, self.value = tag, value

    def __eq__(self, o):
        return isinstance(o, Tag) and (o.tag, o.value) == (self.tag, self.value)


def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for ai, fmt, lim in ((24, ">B", 1 << 8), (25, ">H", 1 << 16), (26, ">I", 1 << 32), (27, ">Q", 1 << 64)):
        if n < lim:
            return bytes([major << 5 | ai]) + struct.pack(fmt, n)
    raise CBORError("CBOR_RANGE", "integer too large")


def dumps(v) -> bytes:
    if isinstance(v, bool):
        return b"\xf5" if v else b"\xf4"
    if v is None:
        return b"\xf6"
    if isinstance(v, int):
        return _head(0, v) if v >= 0 else _head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)):
        return _head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(v, (list, tuple)):
        return _head(4, len(v)) + b"".join(dumps(x) for x in v)
    if isinstance(v, dict):
        items = sorted((dumps(k), dumps(x)) for k, x in v.items())   # §4.2.1: bytewise order of encoded keys
        return _head(5, len(items)) + b"".join(k + x for k, x in items)
    if isinstance(v, Tag):
        return _head(6, v.tag) + dumps(v.value)
    raise CBORError("CBOR_TYPE", f"cannot encode {type(v).__name__}")


def loads(b: bytes, max_depth: int = 16):
    v, pos = _item(bytes(b), 0, max_depth)
    if pos != len(b):
        raise CBORError("TRAILING_BYTES", f"{len(b) - pos} bytes after the CBOR item")
    return v


def _need(b, pos, n):
    if pos + n > len(b):
        raise CBORError("TRUNCATED", "CBOR item cut")


def _item(b: bytes, pos: int, depth: int):
    if depth < 0:
        raise CBORError("CBOR_DEPTH", "nesting too deep")
    _need(b, pos, 1)
    ib = b[pos]
    major, ai = ib >> 5, ib & 31
    pos += 1
    if major == 7:
        if ai in (20, 21, 22):
            return {20: False, 21: True, 22: None}[ai], pos
        raise CBORError("UNSUPPORTED_CBOR", f"simple/float value 0x{ib:02x}")
    if ai < 24:
        n = ai
    elif ai in (24, 25, 26, 27):
        k = 1 << (ai - 24)
        _need(b, pos, k)
        n = int.from_bytes(b[pos:pos + k], "big")
        pos += k
    else:
        raise CBORError("UNSUPPORTED_CBOR", f"indefinite length or reserved additional info {ai}")
    if major == 0:
        return n, pos
    if major == 1:
        return -1 - n, pos
    if major in (2, 3):
        _need(b, pos, n)
        raw = b[pos:pos + n]
        pos += n
        if major == 2:
            return raw, pos
        try:
            return raw.decode("utf-8"), pos
        except UnicodeDecodeError:
            raise CBORError("BAD_CBOR", "text string not UTF-8") from None
    if major == 4:
        out = []
        for _ in range(n):
            x, pos = _item(b, pos, depth - 1)
            out.append(x)
        return out, pos
    if major == 5:
        out = {}
        for _ in range(n):
            k, pos = _item(b, pos, depth - 1)
            if isinstance(k, bool) or not isinstance(k, (int, str)):   # True would be the label 1
                raise CBORError("BAD_CBOR", f"map key of type {type(k).__name__}")
            if k in out:
                raise CBORError("DUPLICATE_KEY", f"map key {k!r} twice")
            out[k], pos = _item(b, pos, depth - 1)
        return out, pos
    x, pos = _item(b, pos, depth - 1)   # major 6
    return Tag(n, x), pos
