"""ECDSA over NIST P-256 with SHA-256 (FIPS 186-5), verification only, for WebAuthn ES256 and X.509 attestation chains.

Public keys are checked to be on the curve (and not the point at infinity); signatures are DER (r, s) or raw 64-byte
r‖s, with 1 ≤ r, s < n. Pure Python reference: it handles public data only, so constant time is not required.
"""
from __future__ import annotations

import hashlib

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
     0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)


def on_curve(x: int, y: int) -> bool:
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def point_from_bytes(b: bytes) -> tuple[int, int]:
    """Uncompressed SEC1 (0x04‖X‖Y), or X‖Y as COSE carries it."""
    if len(b) == 65 and b[0] == 4:
        b = b[1:]
    if len(b) != 64:
        raise ValueError("P-256 public key must be 64 bytes (or 65 with the 0x04 prefix)")
    x, y = int.from_bytes(b[:32], "big"), int.from_bytes(b[32:], "big")
    if not on_curve(x, y):
        raise ValueError("point is not on P-256")
    return x, y


def _jadd(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1z1, z2z2 = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2z2 % P, x2 * z1z1 % P
    s1, s2 = y1 * z2 * z2z2 % P, y2 * z1 * z1z1 % P
    if u1 == u2:
        return _jdouble(p) if s1 == s2 else None
    h, r = (u2 - u1) % P, (s2 - s1) % P
    hh = h * h % P
    hhh = h * hh % P
    v = u1 * hh % P
    x3 = (r * r - hhh - 2 * v) % P
    return x3, (r * (v - x3) - s1 * hhh) % P, h * z1 * z2 % P


def _jdouble(p):
    if p is None:
        return None
    x, y, z = p
    if y == 0:
        return None
    yy = y * y % P
    s = 4 * x * yy % P
    zz = z * z % P
    m = 3 * (x - zz) * (x + zz) % P
    x3 = (m * m - 2 * s) % P
    return x3, (m * (s - x3) - 8 * yy * yy) % P, 2 * y * z % P


def _affine(p):
    if p is None:
        return None
    x, y, z = p
    zi = pow(z, -1, P)
    return x * zi * zi % P, y * zi * zi * zi % P


def _shamir(u1, g, u2, q):
    """u1·G + u2·Q in one pass."""
    gj, qj = (g[0], g[1], 1), (q[0], q[1], 1)
    gq = _jadd(gj, qj)
    r = None
    for i in range(max(u1.bit_length(), u2.bit_length()) - 1, -1, -1):
        r = _jdouble(r)
        b1, b2 = (u1 >> i) & 1, (u2 >> i) & 1
        if b1 and b2:
            r = _jadd(r, gq)
        elif b1:
            r = _jadd(r, gj)
        elif b2:
            r = _jadd(r, qj)
    return _affine(r)


def parse_der_signature(sig: bytes) -> tuple[int, int]:
    """ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }, strict DER."""
    def read_int(b, i):
        if b[i] != 0x02:
            raise ValueError("expected INTEGER")
        ln = b[i + 1]
        if ln == 0 or ln > 33 or i + 2 + ln > len(b):
            raise ValueError("bad INTEGER length")
        v = b[i + 2:i + 2 + ln]
        if v[0] & 0x80 or (len(v) > 1 and v[0] == 0 and not v[1] & 0x80):
            raise ValueError("non-minimal or negative INTEGER")
        return int.from_bytes(v, "big"), i + 2 + ln
    if len(sig) < 8 or sig[0] != 0x30 or sig[1] != len(sig) - 2:
        raise ValueError("bad signature SEQUENCE")
    r, i = read_int(sig, 2)
    s, i = read_int(sig, i)
    if i != len(sig):
        raise ValueError("trailing bytes in signature")
    return r, s


def verify(public: bytes | tuple, msg: bytes, signature: bytes, prehashed: bool = False) -> bool:
    try:
        q = public if isinstance(public, tuple) else point_from_bytes(public)
        r, s = (int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")) if len(signature) == 64 \
            else parse_der_signature(signature)
    except (ValueError, IndexError):
        return False
    if not (1 <= r < N and 1 <= s < N):
        return False
    e = int.from_bytes(msg if prehashed else hashlib.sha256(msg).digest(), "big")
    w = pow(s, -1, N)
    pt = _shamir(e * w % N, G, r * w % N, q)
    return pt is not None and pt[0] % N == r
