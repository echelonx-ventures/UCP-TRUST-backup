"""Minimal JWS compact serialization with EdDSA (Ed25519, RFC 8037) for the OpenID Connect adapter.

Only EdDSA is accepted: the algorithm is fixed by the verifier, never taken from the token, which rules
out algorithm-confusion attacks ("none", HMAC-with-public-key).
"""
from __future__ import annotations

import base64
import hashlib
import json


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def kid_for(public_key: bytes) -> str:
    return hashlib.sha256(public_key).hexdigest()[:16]


def jwk(public_key: bytes) -> dict:
    return {"kty": "OKP", "crv": "Ed25519", "x": b64u(public_key), "kid": kid_for(public_key), "use": "sig", "alg": "EdDSA"}


def encode(claims: dict, kid: str, sign, typ: str = "JWT") -> str:
    """sign(bytes) -> 64-byte Ed25519 signature (performed by the key manager; the key never leaves it)."""
    header = {"alg": "EdDSA", "kid": kid, "typ": typ}
    signing_input = b64u(json.dumps(header, separators=(",", ":")).encode()) + "." + \
        b64u(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode())
    return signing_input + "." + b64u(sign(signing_input.encode()))


def decode(token: str, verify, typ: str | None = None) -> dict:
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
    if header.get("alg") != "EdDSA":
        raise ValueError("unsupported algorithm")
    if typ and header.get("typ") != typ:
        raise ValueError("wrong token type")
    if not verify(header.get("kid"), (parts[0] + "." + parts[1]).encode(), sig):
        raise ValueError("bad signature")
    return claims
