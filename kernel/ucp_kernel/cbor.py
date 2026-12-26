"""CBOR (RFC 8949) for WebAuthn: a strict decoder for untrusted input and a deterministic encoder.

The decoder accepts the definite-length forms authenticators produce (integers, byte and text strings, arrays, maps,
tags, simple values, floats), rejects indefinite lengths and duplicate map keys, and bounds depth and item counts so a
hostile attestation object cannot exhaust memory. `decode_prefix` returns the item and the bytes that follow it (WebAuthn
authenticator data carries a CBOR public key followed by extensions).
"""
from __future__ import annotations

import struct

MAX_DEPTH = 16
MAX_ITEMS = 10_000


class CborError(ValueError):
    pass


class Tag:
    __slots__ = ("tag", "value")

    def __init__(self, tag, value):
        self.tag, self.value = tag, value

    def __eq__(self, other):
        return isinstance(other, Tag) and (self.tag, self.value) == (other.tag, other.value)

    def __repr__(self):
        return f"Tag({self.tag}, {self.value!r})"


class _Reader:
    def __init__(self, data: bytes):
        self.b, self.i, self.items = data, 0, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.b):
            raise CborError("truncated")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def arg(self, info: int) -> int:
        if info < 24:
            return info
        if info == 24:
            return self.take(1)[0]
        if info == 25:
            return struct.unpack(">H", self.take(2))[0]
        if info == 26:
            return struct.unpack(">I", self.take(4))[0]
        if info == 27:
            return struct.unpack(">Q", self.take(8))[0]
        raise CborError("indefinite or reserved length")

    def item(self, depth: int = 0):
        if depth > MAX_DEPTH:
            raise CborError("nesting too deep")
        self.items += 1
        if self.items > MAX_ITEMS:
            raise CborError("too many items")
        ib = self.take(1)[0]
        major, info = ib >> 5, ib & 31
        if major == 7:
            if info == 20:
                return False
            if info == 21:
                return True
            if info == 22:
                return None
            if info == 25:
                return _half(self.take(2))
            if info == 26:
                return struct.unpack(">f", self.take(4))[0]
            if info == 27:
                return struct.unpack(">d", self.take(8))[0]
            raise CborError(f"unsupported simple value {info}")
        n = self.arg(info)
        if major == 0:
            return n
        if major == 1:
            return -1 - n
        if major == 2:
            return self.take(n)
        if major == 3:
            try:
                return self.take(n).decode("utf-8")
            except UnicodeDecodeError:
                raise CborError("invalid UTF-8 text") from None
        if major == 4:
            if n > MAX_ITEMS:
                raise CborError("array too long")
            return [self.item(depth + 1) for _ in range(n)]
        if major == 5:
            if n > MAX_ITEMS:
                raise CborError("map too long")
            out = {}
            for _ in range(n):
                k = self.item(depth + 1)
                if isinstance(k, (list, dict)):
                    raise CborError("map keys must be scalars")
                if k in out:
                    raise CborError("duplicate map key")
                out[k] = self.item(depth + 1)
            return out
        return Tag(n, self.item(depth + 1))


def _half(b: bytes) -> float:
    h = struct.unpack(">H", b)[0]
    exp, frac = (h >> 10) & 0x1F, h & 0x3FF
    v = frac * 2 ** -24 if exp == 0 else (frac + 1024) * 2 ** (exp - 25) if exp != 31 else (float("nan") if frac else float("inf"))
    return -v if h & 0x8000 else v


def decode_prefix(data: bytes):
    r = _Reader(bytes(data))
    return r.item(), r.b[r.i:]


def decode(data: bytes):
    item, rest = decode_prefix(data)
    if rest:
        raise CborError("trailing bytes")
    return item


def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for info, fmt in ((24, ">B"), (25, ">H"), (26, ">I"), (27, ">Q")):
        if n < 1 << (8 * struct.calcsize(fmt)):
            return bytes([major << 5 | info]) + struct.pack(fmt, n)
    raise CborError("integer too large")


def encode(v) -> bytes:
    """Deterministic encoding (RFC 8949 §4.2.1: shortest heads, map keys sorted by their encoding)."""
    if v is False:
        return b"\xf4"
    if v is True:
        return b"\xf5"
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
        return _head(4, len(v)) + b"".join(encode(x) for x in v)
    if isinstance(v, dict):
        items = sorted((encode(k), encode(x)) for k, x in v.items())
        return _head(5, len(items)) + b"".join(k + x for k, x in items)
    if isinstance(v, Tag):
        return _head(6, v.tag) + encode(v.value)
    if isinstance(v, float):
        return b"\xfb" + struct.pack(">d", v)
    raise CborError(f"cannot encode {type(v).__name__}")
