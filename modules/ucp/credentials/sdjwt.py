"""SD-JWT VC (IETF SD-JWT and SD-JWT VC) with EdDSA, and Token Status Lists — the credential format adapter
(RGY-CFMT). Pure functions: no storage, no keys held here.

Issuer-signed JWT (typ dc+sd-jwt) carries `_sd` digests of salted disclosures [salt, name, value]; a holder
reveals only the disclosures it chooses and appends a key-binding JWT (typ kb+jwt) signed with the key in `cnf`,
covering the verifier's audience and nonce and a hash of exactly what was presented.
"""
from __future__ import annotations

import hashlib
import json
import os
import zlib

from ucp_kernel.crypto import ed25519

from ..federation import jose

KB_MAX_AGE_S = 300


class InvalidPresentation(ValueError):
    pass


def _digest(s: str) -> str:
    return jose.b64u(hashlib.sha256(s.encode()).digest())


def make_disclosure(name: str, value) -> str:
    return jose.b64u(json.dumps([jose.b64u(os.urandom(16)), name, value], separators=(",", ":")).encode())


def issue(plain: dict, selectively_disclosable: dict, kid: str, sign) -> str:
    """Returns `<jwt>~<d1>~...~<dn>~` (every disclosure, for the holder to keep)."""
    disclosures = [make_disclosure(k, v) for k, v in selectively_disclosable.items()]
    payload = {**plain, "_sd": sorted(_digest(d) for d in disclosures), "_sd_alg": "sha-256"}
    return jose.encode(payload, kid, sign, typ="dc+sd-jwt") + "~" + "".join(d + "~" for d in disclosures)


def disclosure_name(d: str) -> str:
    return json.loads(jose.b64u_decode(d))[1]


def present(sd_jwt: str, keep: list[str], holder_secret: bytes, aud: str, nonce: str, now_s: int) -> str:
    parts = sd_jwt.split("~")
    jwt, disclosures = parts[0], [d for d in parts[1:] if d]
    kept = [d for d in disclosures if disclosure_name(d) in keep]
    presented = jwt + "~" + "".join(d + "~" for d in kept)
    kb = jose.encode({"iat": now_s, "aud": aud, "nonce": nonce, "sd_hash": _digest(presented)}, "holder",
                     lambda b: ed25519.sign(holder_secret, b), typ="kb+jwt")
    return presented + kb


def verify(presentation: str, issuer_key_for, now_s: int, aud: str, nonce: str, require_kb: bool = True) -> dict:
    """issuer_key_for(iss, kid) -> 32-byte Ed25519 public key or None. Returns {payload, claims, disclosed, cnf}.
    Anything structurally wrong (JSON of the wrong shape anywhere) is an InvalidPresentation, never another exception."""
    try:
        return _verify(presentation, issuer_key_for, now_s, aud, nonce, require_kb)
    except (TypeError, AttributeError, KeyError, IndexError) as ex:
        raise InvalidPresentation(f"malformed presentation ({type(ex).__name__})") from None


def _verify(presentation: str, issuer_key_for, now_s: int, aud: str, nonce: str, require_kb: bool = True) -> dict:
    if not isinstance(presentation, str):
        raise InvalidPresentation("not an SD-JWT presentation")
    parts = presentation.split("~")
    if len(parts) < 2:
        raise InvalidPresentation("not an SD-JWT presentation")
    jwt, kb, disclosures = parts[0], parts[-1], [d for d in parts[1:-1] if d]
    try:
        header = json.loads(jose.b64u_decode(jwt.split(".")[0]))
        unverified = json.loads(jose.b64u_decode(jwt.split(".")[1]))
    except (ValueError, IndexError):
        raise InvalidPresentation("malformed issuer JWT") from None
    key = issuer_key_for(unverified.get("iss"), header.get("kid"))
    if key is None:
        raise InvalidPresentation("issuer is not trusted")
    try:
        payload = jose.decode(jwt, lambda kid, data, sig: ed25519.verify(key, data, sig), typ="dc+sd-jwt")
    except ValueError as ex:
        raise InvalidPresentation(f"issuer signature: {ex}") from None
    if payload.get("_sd_alg", "sha-256") != "sha-256":
        raise InvalidPresentation("unsupported digest algorithm")
    if payload.get("exp") is not None and now_s >= payload["exp"]:
        raise InvalidPresentation("credential expired")
    if payload.get("nbf") is not None and now_s < payload["nbf"]:
        raise InvalidPresentation("credential not yet valid")
    allowed = set(payload.get("_sd", []))
    seen, claims = set(), {k: v for k, v in payload.items() if k not in ("_sd", "_sd_alg")}
    for d in disclosures:
        dg = _digest(d)
        if dg not in allowed or dg in seen:
            raise InvalidPresentation("a disclosure was not issued with this credential (or is repeated)")
        seen.add(dg)
        try:
            _, name, value = json.loads(jose.b64u_decode(d))
        except (ValueError, TypeError):
            raise InvalidPresentation("malformed disclosure") from None
        if name in claims:
            raise InvalidPresentation("a disclosure tries to overwrite an issuer-asserted claim")
        claims[name] = value
    cnf = payload.get("cnf", {}).get("jwk")
    if require_kb:
        if not kb or not cnf:
            raise InvalidPresentation("key binding is required")
        try:
            holder = jose.b64u_decode(cnf["x"])
            kbp = jose.decode(kb, lambda kid, data, sig: ed25519.verify(holder, data, sig), typ="kb+jwt")
        except (ValueError, KeyError) as ex:
            raise InvalidPresentation(f"key binding: {ex}") from None
        if kbp.get("aud") != aud or kbp.get("nonce") != nonce:
            raise InvalidPresentation("key binding is for another verifier or request")
        if abs(now_s - int(kbp.get("iat", 0))) > KB_MAX_AGE_S:
            raise InvalidPresentation("key binding is stale")
        presented = presentation[: len(presentation) - len(kb)]
        if kbp.get("sd_hash") != _digest(presented):
            raise InvalidPresentation("key binding does not cover what was presented")
    return {"payload": payload, "claims": claims, "disclosed": sorted(n for n in claims if n not in payload), "cnf": cnf}


# ---- Token Status List (one bit per credential: 1 = revoked) ------------------------------------------------------------
def encode_status(bits: bytearray) -> str:
    return jose.b64u(zlib.compress(bytes(bits)))


def status_bit(lst: str, idx: int) -> int:
    raw = zlib.decompress(jose.b64u_decode(lst))
    if idx // 8 >= len(raw):
        raise InvalidPresentation("status index outside the list")
    return (raw[idx // 8] >> (idx % 8)) & 1


def thumbprint(jwk: dict) -> str:
    return jose.b64u(hashlib.sha256(json.dumps({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"]}, separators=(",", ":"),
                                               sort_keys=True).encode()).digest())
