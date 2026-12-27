"""OpenID Connect / OAuth 2.x protocol adapter (architecture §17.8, RGY-PROTO code "OIDC").

Translates the wire protocol to the canonical federation operations in ucp.federation.service:
discovery, JWKS, authorization code flow with mandatory PKCE (S256), token endpoint (authorization_code,
refresh_token with rotation and reuse detection), userinfo, introspection (RFC 7662), revocation
(RFC 7009) and RP-initiated logout. Tokens are JWS compact with RS256 or EdDSA, as set per application; access tokens follow RFC 9068.

Handlers take the HTTP binding's Request and return (status, body, headers).
"""
from __future__ import annotations

import base64
from urllib.parse import unquote, urlencode

from ..core.store import Call
from . import jose
from .service import ACR_RANK, SCOPES, FederationError


KMS_ALG = {"RS256": "RSA-2048", "EdDSA": "ED25519"}


def _redirect(uri: str, params: dict) -> tuple[int, dict, dict]:
    loc = uri + ("&" if "?" in uri else "?") + urlencode({k: v for k, v in params.items() if v is not None})
    return 302, {"redirect": loc}, {"Location": loc}


def _oauth_error(ex: FederationError) -> tuple[int, dict, dict]:
    body = {"error": ex.error, "error_description": ex.message}
    headers = {"WWW-Authenticate": f'Basic error="{ex.error}"'} if ex.error == "invalid_client" else {}
    return ex.status, body, headers


class OidcAdapter:
    def __init__(self, container):
        self.c = container
        self.fed = container.federation

    # ---- helpers ----------------------------------------------------------------------------------
    def _call(self, req) -> Call:
        req.ctx = self.c.ctx_for(req.params["tenant"])
        return Call(ctx=req.ctx, actor="anonymous")

    def _session_token(self, req) -> str | None:
        auth = req.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:].strip()
        for part in req.headers.get("cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "ucp_session" and v:
                return v
        return None

    def _client_credentials(self, req) -> tuple[str | None, str | None]:
        auth = req.headers.get("authorization", "")
        if auth.startswith("Basic "):
            try:
                cid, _, secret = base64.b64decode(auth[6:].strip()).decode().partition(":")
            except (ValueError, UnicodeDecodeError):
                raise FederationError("invalid_client", "malformed Basic credentials", 401, redirectable=False) from None
            return unquote(cid), unquote(secret)
        return req.form.get("client_id"), req.form.get("client_secret")

    def _verifier(self, call: Call):
        keys = {jose.kid_for(pub): (alg, pub) for alg, pub in self.fed.token_keys(call).items()}
        return lambda k, data, sig: k in keys and self.fed.kms.verify(call.ctx, KMS_ALG[keys[k][0]], keys[k][1], data, sig)

    def _sign(self, call: Call, p: dict, claims: dict, typ: str = "JWT") -> str:
        alg = p.get("token_alg", "EdDSA")                  # applications registered before there was a choice
        kid = jose.kid_for(self.fed.token_keys(call)[alg])
        return jose.encode(dict(claims, iss=self.fed.issuer(call.ctx.tenant)), kid, lambda b: self.fed.sign_token(call, alg, b), typ, alg)

    def _decode_access(self, call: Call, token: str) -> dict | None:
        try:
            claims = jose.decode(token, self._verifier(call), typ="at+jwt", algs=tuple(KMS_ALG))
        except ValueError:
            return None
        return claims if claims.get("iss") == self.fed.issuer(call.ctx.tenant) else None

    # ---- metadata -------------------------------------------------------------------------------------
    def discovery(self, req):
        call = self._call(req)
        iss = self.fed.issuer(call.ctx.tenant)
        return 200, {
            "issuer": iss, "authorization_endpoint": f"{iss}/authorize", "token_endpoint": f"{iss}/token",
            "userinfo_endpoint": f"{iss}/userinfo", "jwks_uri": f"{iss}/jwks", "introspection_endpoint": f"{iss}/introspect",
            "revocation_endpoint": f"{iss}/revoke", "end_session_endpoint": f"{iss}/logout",
            "response_types_supported": ["code"], "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"], "code_challenge_methods_supported": ["S256"],
            "subject_types_supported": ["pairwise", "public"], "id_token_signing_alg_values_supported": list(KMS_ALG),
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
            "scopes_supported": sorted(SCOPES), "acr_values_supported": sorted(ACR_RANK, key=ACR_RANK.get),
            "claims_supported": ["sub", "name", "email", "email_verified", "roles", "acr", "amr", "auth_time", "sid", "nonce"],
            "authorization_response_iss_parameter_supported": True}, {"Cache-Control": "max-age=300"}

    def jwks(self, req):
        call = self._call(req)
        return 200, {"keys": [(jose.jwk if alg == "EdDSA" else jose.rsa_jwk)(pub) for alg, pub in self.fed.token_keys(call).items()]}, {"Cache-Control": "max-age=300"}

    # ---- authorization endpoint -------------------------------------------------------------------------
    def authorize(self, req):
        call = self._call(req)
        q = req.query
        if q.get("response_type") != "code":
            try:
                self.fed.check_client(call, q.get("client_id"), q.get("redirect_uri"))
            except FederationError as ex:
                return _oauth_error(ex)
            return _redirect(q["redirect_uri"], {"error": "unsupported_response_type", "state": q.get("state"),
                                                 "iss": self.fed.issuer(call.ctx.tenant)})
        try:
            max_age = int(q["max_age"]) if q.get("max_age") else None
            code = self.fed.authorize(call, self._session_token(req), q.get("client_id"), q.get("redirect_uri"),
                                      q.get("scope", "").split(), q.get("code_challenge"), q.get("code_challenge_method"),
                                      nonce=q.get("nonce"), acr_values=q.get("acr_values", "").split() or None, max_age=max_age,
                                      prompt=q.get("prompt"), device_id=req.headers.get("x-device-id"), ip=req.client_ip)
        except ValueError:
            return 400, {"error": "invalid_request", "error_description": "max_age must be an integer"}, {}
        except FederationError as ex:
            if not ex.redirectable:
                return _oauth_error(ex)                   # never redirect to an unverified target
            if ex.error == "login_required" and q.get("prompt") != "none" and self.c.login_url:
                return 302, {"redirect": self.c.login_url(req)}, {"Location": self.c.login_url(req)}
            return _redirect(q["redirect_uri"], {"error": ex.error, "error_description": ex.message, "state": q.get("state"),
                                                 "iss": self.fed.issuer(call.ctx.tenant)})
        return _redirect(q["redirect_uri"], {"code": code, "state": q.get("state"), "iss": self.fed.issuer(call.ctx.tenant)})

    # ---- token endpoint -----------------------------------------------------------------------------
    def token(self, req):
        call = self._call(req)
        f = req.form
        try:
            p = self.fed.authenticate_partner(call, *self._client_credentials(req))
            grant_type = f.get("grant_type")
            if grant_type == "authorization_code":
                out = self.fed.redeem_code(call, p, f.get("code"), f.get("redirect_uri"), f.get("code_verifier"))
            elif grant_type == "refresh_token":
                out = self.fed.refresh(call, p, f.get("refresh_token"), req.headers.get("x-device-id"), req.client_ip)
            else:
                raise FederationError("unsupported_grant_type", "grant_type must be authorization_code or refresh_token")
        except FederationError as ex:
            return _oauth_error(ex)
        body = {"token_type": "Bearer", "access_token": self._sign(call, p, out["access"], "at+jwt"), "expires_in": out["expires_in"],
                "scope": out["scope"]}
        if "id" in out:
            body["id_token"] = self._sign(call, p, out["id"])
        if "refresh_token" in out:
            body["refresh_token"] = out["refresh_token"]
        return 200, body, {"Pragma": "no-cache"}

    # ---- resource-side endpoints ---------------------------------------------------------------------
    def userinfo(self, req):
        call = self._call(req)
        auth = req.headers.get("authorization", "")
        claims = self._decode_access(call, auth[7:].strip()) if auth.startswith("Bearer ") else None
        active, grant = self.fed.access_token_active(call, claims) if claims else (False, None)
        if not active:
            return 401, {"error": "invalid_token"}, {"WWW-Authenticate": 'Bearer error="invalid_token"'}
        p = self.fed.partner(call, grant["partner"])
        return 200, self.fed._claims(call, p, grant["principal"], grant["scopes"]), {}

    def introspect(self, req):
        call = self._call(req)
        try:
            p = self.fed.authenticate_partner(call, *self._client_credentials(req))
        except FederationError as ex:
            return _oauth_error(ex)
        claims = self._decode_access(call, req.form.get("token", ""))
        if claims is None or claims.get("client_id") != p["client_id"]:
            return 200, {"active": False}, {}
        active, _ = self.fed.access_token_active(call, claims)
        if not active:
            return 200, {"active": False}, {}
        return 200, {"active": True, "token_type": "access_token", **{k: claims[k] for k in
                     ("sub", "client_id", "scope", "exp", "iat", "iss", "acr", "aud") if k in claims}}, {}

    def revoke(self, req):
        call = self._call(req)
        try:
            p = self.fed.authenticate_partner(call, *self._client_credentials(req))
        except FederationError as ex:
            return _oauth_error(ex)
        token = req.form.get("token", "")
        self.fed.revoke_token(call, p, token, self._decode_access(call, token))
        return 200, {}, {}

    # ---- RP-initiated logout -------------------------------------------------------------------------
    def logout(self, req):
        call = self._call(req)
        q = {**req.query, **req.form}
        session_uid, partner = None, None
        if q.get("id_token_hint"):
            try:
                claims = jose.decode(q["id_token_hint"], self._verifier(call), typ="JWT", algs=tuple(KMS_ALG))     # expiry deliberately not checked
            except ValueError:
                return 400, {"error": "invalid_request", "error_description": "id_token_hint is not valid"}, {}
            grant = self.fed.grant_by_sid(call, claims.get("sid", ""))
            if grant:
                session_uid, partner = grant["session"], self.fed.partner(call, grant["partner"])
        token = self._session_token(req)
        if session_uid is None and token:
            try:
                session_uid = self.c.authn.validate(call, token)["uid"]
            except Exception:  # noqa: BLE001 — an expired session is already logged out
                session_uid = None
        ended = self.fed.logout(call, session_uid) if session_uid else []
        target = q.get("post_logout_redirect_uri")
        if target:
            if partner is None or target not in partner["post_logout_redirect_uris"]:
                return 400, {"error": "invalid_request", "error_description": "post_logout_redirect_uri is not registered"}, {}
            return _redirect(target, {"state": q.get("state")})
        return 200, {"logged_out": session_uid is not None, "applications": ended}, {}

