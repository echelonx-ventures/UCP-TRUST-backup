"""Minimal ASN.1 DER encoding and decoding for public keys and self-signed X.509 certificates (RFC 5280), enough for
SAML metadata and for HSM-held RSA keys. Encoding is deterministic DER; the decoder reads what the encoder writes."""
from __future__ import annotations

import time

OID_RSA = "1.2.840.113549.1.1.1"
OID_SHA256_RSA = "1.2.840.113549.1.1.11"
OID_CN = "2.5.4.3"
OID_O = "2.5.4.10"


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def integer(v: int) -> bytes:
    b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True)
    while len(b) > 1 and b[0] == 0 and b[1] < 0x80:
        b = b[1:]
    return tlv(0x02, b)


def seq(*items: bytes) -> bytes:
    return tlv(0x30, b"".join(items))


def set_(*items: bytes) -> bytes:
    return tlv(0x31, b"".join(sorted(items)))


def null() -> bytes:
    return b"\x05\x00"


def oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    body = bytes([40 * parts[0] + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(chunk))
    return tlv(0x06, body)


def bit_string(b: bytes) -> bytes:
    return tlv(0x03, b"\x00" + b)


def utf8(s: str) -> bytes:
    return tlv(0x0C, s.encode())


def utc_time(ns: int) -> bytes:
    t = time.gmtime(ns // 1_000_000_000)
    if t.tm_year < 2050:
        return tlv(0x17, time.strftime("%y%m%d%H%M%SZ", t).encode())
    return tlv(0x18, time.strftime("%Y%m%d%H%M%SZ", t).encode())


def name(cn: str, org: str | None = None) -> bytes:
    rdns = [set_(seq(oid(OID_CN), utf8(cn)))]
    if org:
        rdns.insert(0, set_(seq(oid(OID_O), utf8(org))))
    return seq(*rdns)


def rsa_spki(n: int, e: int) -> bytes:
    return seq(seq(oid(OID_RSA), null()), bit_string(seq(integer(n), integer(e))))


def self_signed_certificate(cn: str, org: str, n: int, e: int, serial: int, not_before_ns: int, not_after_ns: int, signer) -> bytes:
    """signer(tbs_der) -> RSASSA-PKCS1-v1_5 SHA-256 signature (from the key manager)."""
    alg = seq(oid(OID_SHA256_RSA), null())
    subject = name(cn, org)
    tbs = seq(tlv(0xA0, integer(2)), integer(serial), alg, subject, seq(utc_time(not_before_ns), utc_time(not_after_ns)), subject,
              rsa_spki(n, e))
    return seq(tbs, alg, bit_string(signer(tbs)))


# ---- decoding (just enough for public keys) -----------------------------------------------------------------------
def read(b: bytes, i: int = 0) -> tuple[int, bytes, int]:
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    return tag, b[i:i + ln], i + ln


def children(body: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i < len(body):
        tag, v, i = read(body, i)
        out.append((tag, v))
    return out


def rsa_public_from_spki(spki: bytes) -> tuple[int, int]:
    _, body, _ = read(spki)
    items = children(body)
    key = items[1][1][1:]                       # BIT STRING without the unused-bits byte
    _, kbody, _ = read(key)
    n, e = children(kbody)
    return int.from_bytes(n[1], "big"), int.from_bytes(e[1], "big")
