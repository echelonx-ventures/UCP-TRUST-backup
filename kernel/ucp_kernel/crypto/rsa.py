"""RSA signatures, RSASSA-PKCS1-v1_5 with SHA-256 (RFC 8017 §8.2), for ecosystems that require RSA (SAML, legacy
X.509). Pure Python reference: key generation with Miller–Rabin, CRT signing. Not constant-time; production keys
live in an HSM or KMS behind the KeyManager contract."""
from __future__ import annotations

import hashlib
import secrets

DIGEST_INFO_SHA256 = bytes.fromhex("3031300d060960864801650304020105000420")
_SMALL_PRIMES = [p for p in range(3, 2000, 2) if all(p % q for q in range(3, int(p ** 0.5) + 1, 2))]


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits: int, e: int) -> int:
    while True:
        c = secrets.randbits(bits) | (3 << (bits - 2)) | 1        # top two bits set: the modulus has full length
        if c % e != 1 and is_probable_prime(c):
            return c


def generate(bits: int = 2048, e: int = 65537) -> dict:
    while True:
        p, q = _prime(bits // 2, e), _prime(bits // 2, e)
        if p == q:
            continue
        n = p * q
        if n.bit_length() != bits:
            continue
        phi = (p - 1) * (q - 1)
        d = pow(e, -1, phi)
        return {"n": n, "e": e, "d": d, "p": p, "q": q, "dp": d % (p - 1), "dq": d % (q - 1), "qinv": pow(q, -1, p)}


def _k(n: int) -> int:
    return (n.bit_length() + 7) // 8


def _encode(msg: bytes, k: int) -> int:
    t = DIGEST_INFO_SHA256 + hashlib.sha256(msg).digest()
    if k < len(t) + 11:
        raise ValueError("key too short")
    return int.from_bytes(b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t, "big")


def sign(key: dict, msg: bytes) -> bytes:
    k = _k(key["n"])
    m = _encode(msg, k)
    m1, m2 = pow(m, key["dp"], key["p"]), pow(m, key["dq"], key["q"])
    s = m2 + key["q"] * ((key["qinv"] * (m1 - m2)) % key["p"])
    if pow(s, key["e"], key["n"]) != m:                        # fault check before releasing a CRT signature
        raise ValueError("signature self-check failed")
    return s.to_bytes(k, "big")


def verify(n: int, e: int, msg: bytes, signature: bytes) -> bool:
    k = _k(n)
    if len(signature) != k:
        return False
    s = int.from_bytes(signature, "big")
    if s >= n:
        return False
    return pow(s, e, n) == _encode(msg, k)
