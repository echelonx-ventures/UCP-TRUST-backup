"""Reference holder wallet (architecture §06.9.3): keeps credentials and their holder key, requests credentials
(OpenID4VCI pre-authorized code with a key-proof JWT) and presents only the claims a verifier asks for
(OpenID4VP-style vp_token with key binding). Wallet vendors implement the same protocol."""
from __future__ import annotations

import os

from ucp_kernel.crypto import ed25519

from ..federation import jose
from . import sdjwt


class ReferenceWallet:
    def __init__(self):
        self.secret = os.urandom(32)
        self.jwk = {k: v for k, v in jose.jwk(ed25519.public_key(self.secret)).items() if k in ("kty", "crv", "x")}
        self.credentials: list[str] = []

    def proof(self, issuer: str, c_nonce: str, now_s: int) -> str:
        """openid4vci-proof+jwt: the key the credential will be bound to signs the issuer's nonce."""
        header_claims = {"aud": issuer, "nonce": c_nonce, "iat": now_s, "jwk": self.jwk}
        return jose.encode(header_claims, "holder", lambda b: ed25519.sign(self.secret, b), typ="openid4vci-proof+jwt")

    def store(self, credential: str) -> None:
        self.credentials.append(credential)

    def find(self, vct: str) -> str | None:
        for c in reversed(self.credentials):
            payload = jose.decode(c.split("~")[0], lambda *a: True, typ="dc+sd-jwt")     # wallet trusts its own store
            if payload.get("vct") == vct:
                return c
        return None

    def present(self, request: dict, now_s: int, extra: list[str] | None = None) -> str:
        want = request["requested"][0]
        cred = self.find(want["vct"])
        if cred is None:
            raise LookupError(f"no {want['vct']} credential in the wallet")
        return sdjwt.present(cred, list(want["claims"]) + list(extra or []), self.secret, request["aud"], request["nonce"], now_s)
