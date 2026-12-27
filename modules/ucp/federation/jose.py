"""Minimal JWS compact serialization for the OpenID Connect adapter: RS256, which every OpenID Connect application must
support, and EdDSA (Ed25519, RFC 8037).

A key works with one algorithm: the verifier finds the key by its id and checks with that key's algorithm, whatever the token
claims, which rules out algorithm-confusion attacks ("none", HMAC-with-public-key).
"""
from __future__ import annotations

import base64
import hashlib
import json

from ucp_kernel import der


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def kid_for(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()[:16]


def jwk(public_key: bytes) -> dict:
    return {"kty": "OKP", "crv": "Ed25519", "x": b64u(public_key), "kid": kid_for(public_key), "use": "sig", "alg": "EdDSA"}


def rsa_jwk(spki: bytes) -> dict:
    n, e = der.rsa_public_from_spki(spki)
    num = lambda x: b64u(x.to_bytes((x.bit_length() + 7) // 8, "big"))      # noqa: E731
    return {"kty": "RSA", "n": num(n), "e": num(e), "kid": kid_for(spki), "use": "sig", "alg": "RS256"}


def encode(claims: dict, kid: str, sign, typ: str = "JWT", alg: str = "EdDSA") -> str:
    """sign(bytes) -> signature (performed by the key manager; the key never leaves it)."""
    header = {"alg": alg, "kid": kid, "typ": typ}
    signing_input = b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        b64u(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    return signing_input + "." + b64u(sign(signing_input.encode()))


def decode(token: str, verify, typ: str | None = None, algs: tuple = ("EdDSA",)) -> dict:
    """verify(kid, signing_input, signature) -> bool. Raises ValueError on any defect."""
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3:
        raise ValueError("malformed token")
    try:
        header = json.loads(b64u_decode(parts[0]))
        claims = json.loads(b64u_decode(parts[1]))
        sig = b64u_decode(parts[2])
    except ValueError as ex:
        raise ValueError("malformed token") from ex
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise ValueError("malformed token")
    if header.get("alg") not in algs:
        raise ValueError("unsupported algorithm")
    if typ and header.get("typ") != typ:
        raise ValueError("wrong token type")
    if not verify(header.get("kid"), (parts[0] + "." + parts[1]).encode(), sig):
        raise ValueError("bad signature")
    return claims
