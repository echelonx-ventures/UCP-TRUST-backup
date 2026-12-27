"""Federation (architecture §05.4, §17.8, CAP-FED-01.2/.3): single sign-on for applications.

This is the protocol-neutral core. It holds the partner registry, authorization codes, grants (one per
application sign-in, carrying the released claims), refresh-token rotation, access-token status, and
single logout. Protocol adapters (ucp.federation.oidc today; SAML or others later) translate wire
formats to these canonical operations and sign assertions through the key manager.

Application access is an ordinary action: registering an application creates the action
`sso:<slug>.sign_in`, so roles, birthright, access requests, SoD, leaver revocation, trust, risk and
tenant policy all govern who can sign in to which application, with every decision in the evidence log.
"""
from __future__ import annotations

import base64
import hashlib
import re
import secrets
from urllib.parse import urlparse

from ..core.errors import AlreadyExists, DomainError, InvalidRequest, NotFound, Unauthenticated
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import HOUR, MINUTE, SECOND, new_uid
from ..authentication import factors

SLUG_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
SCOPES = {"openid", "profile", "email", "roles", "offline_access"}
CLAIMS_BY_SCOPE = {"openid": ["sub"], "profile": ["name"], "email": ["email", "email_verified"], "roles": ["roles"]}
ACR_PHR, ACR_AAL2, ACR_AAL1 = "urn:ucp:acr:phr", "urn:ucp:acr:aal2", "urn:ucp:acr:aal1"
ACR_RANK = {ACR_AAL1: 1, ACR_AAL2: 2, ACR_PHR: 3}
CODE_TTL, ACCESS_TTL, ID_TTL, REFRESH_TTL = 60 * SECOND, 5 * MINUTE, 5 * MINUTE, 8 * HOUR

PARTNER_SM = StateMachine("FederationPartner", {("ACTIVE", "suspend"): "SUSPENDED", ("SUSPENDED", "activate"): "ACTIVE",
                                                ("ACTIVE", "rotate_secret"): "ACTIVE", ("SUSPENDED", "rotate_secret"): "SUSPENDED"})
CODE_SM = StateMachine("AuthorizationCode", {("ISSUED", "redeem"): "REDEEMED"})
GRANT_SM = StateMachine("FederationGrant", {("ACTIVE", "rotate"): "ACTIVE", ("ACTIVE", "revoke"): "REVOKED"})
TOKEN_SM = StateMachine("FederationToken", {("ACTIVE", "use"): "USED", ("ACTIVE", "revoke"): "REVOKED", ("USED", "revoke"): "USED"})


class FederationError(DomainError):
    """A protocol-level error. `error` is the canonical error code that adapters map to their wire format;
    `redirectable` is False when the client or redirect target itself is untrusted (never redirect then)."""
    code, status = "FEDERATION_ERROR", 400

    def __init__(self, error: str, description: str = "", status: int = 400, redirectable: bool = True, **details):
        super().__init__(description or error, **details)
        self.error, self.status, self.redirectable = error, status, redirectable


def _h(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _valid_redirect(uri: str) -> bool:
    u = urlparse(uri)
    if u.fragment or not u.netloc:
        return False
    return u.scheme == "https" or (u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1"))


class FederationService:
    def __init__(self, store, kms, identity, authentication, entitlements, decisions, clock, tenant_keys, system, issuer_base: str):
        self.kms = kms
        self.identity = identity
        self.authn = authentication
        self.entitlements = entitlements
        self.decisions = decisions
        self.clock = clock
        self.tenant_keys = tenant_keys
        self.system = system
        self.issuer_base = issuer_base.rstrip("/")
        self.partners = Repository(store, "federation_partner", clock)
        self.codes = Repository(store, "federation_code", clock)
        self.grants = Repository(store, "federation_grant", clock)
        self.refresh_tokens = Repository(store, "federation_refresh", clock)
        self.access_tokens = Repository(store, "federation_access", clock)

    # ---- keys -----------------------------------------------------------------------------------
    def _key(self, call: Call) -> str:
        ref = self.tenant_keys(call.ctx).get("federation")
        if not ref:
            raise FederationError("server_error", "federation is not enabled for this tenant", 500, redirectable=False)
        return ref

    def public_key(self, call: Call) -> bytes:
        return self.kms.get_public(call.ctx, self._key(call))

    def sign(self, call: Call, data: bytes) -> bytes:
        return self.kms.sign(call.ctx, self._key(call), data)

    def verify(self, call: Call, data: bytes, signature: bytes) -> bool:
        return self.kms.verify(call.ctx, "ED25519", self.public_key(call), data, signature)

    def _lazy(self, call: Call, kind: str, event: str, make) -> dict:
        """A record created on first use; when two requests make it at once, one of them wins."""
        repo = Repository(self.partners.store, kind, self.clock)
        try:
            return repo.get(call, "default")[0]
        except NotFound:
            try:
                repo.create(system_call(call.ctx, "federation"), "default", {**make(), "state": "ACTIVE"}, event, {})
            except AlreadyExists:
                pass
            return repo.get(call, "default")[0]

    def _rsa_key(self, call: Call) -> str:
        return self._lazy(call, "oidc_rsa", "federation.token_key_created", lambda: {
            "key_ref": self.kms.generate(call.ctx, "RSA-2048", {"SIGN"}, "SOFTWARE", f"kd-{call.ctx.sovereign}")})["key_ref"]

    def token_keys(self, call: Call) -> dict:
        """Algorithm -> public key, for every key tokens may be signed with. Both are published from the start: applications
        remember the key set, and must find the key of a token issued later."""
        return {"EdDSA": self.public_key(call), "RS256": self.kms.get_public(call.ctx, self._rsa_key(call))}

    def sign_token(self, call: Call, alg: str, data: bytes) -> bytes:
        return self.sign(call, data) if alg == "EdDSA" else self.kms.sign(call.ctx, self._rsa_key(call), data)

    def issuer(self, tenant: str) -> str:
        return f"{self.issuer_base}/oidc/{tenant}"

    # ---- partner registry (RGY-FED) ------------------------------------------------------------------
    def register_partner(self, call: Call, name: str, slug: str, redirect_uris: list[str], client_type: str = "CONFIDENTIAL",
                         scope: str | None = None, allowed_scopes: list[str] | None = None, subject_type: str = "PAIRWISE",
                         released_roles: list[str] | None = None, post_logout_redirect_uris: list[str] | None = None,
                         criticality: str = "LOW", classification: str = "INTERNAL", min_acr: str | None = None,
                         supported_obligations: list[str] | None = None, protocol: str = "OIDC", token_alg: str = "RS256") -> tuple[dict, str | None]:
        if not SLUG_RE.match(slug or ""):
            raise InvalidRequest("slug must be 2–32 lower-case letters, digits or '_' and start with a letter")
        if protocol != "OIDC":
            raise InvalidRequest("protocol adapters available: OIDC")
        if token_alg not in ("RS256", "EdDSA"):
            raise InvalidRequest("token_alg must be RS256 or EdDSA")
        if client_type not in ("CONFIDENTIAL", "PUBLIC"):
            raise InvalidRequest("client_type must be CONFIDENTIAL or PUBLIC")
        if subject_type not in ("PAIRWISE", "PUBLIC"):
            raise InvalidRequest("subject_type must be PAIRWISE or PUBLIC")
        if not redirect_uris or not all(_valid_redirect(u) for u in redirect_uris + (post_logout_redirect_uris or [])):
            raise InvalidRequest("redirect URIs must be absolute https URLs without fragments (http only for localhost)")
        allowed = set(allowed_scopes or ["openid", "profile", "email"])
        if not allowed <= SCOPES or "openid" not in allowed:
            raise InvalidRequest(f"allowed_scopes must include openid and be drawn from {sorted(SCOPES)}")
        if min_acr and min_acr not in ACR_RANK:
            raise InvalidRequest(f"min_acr must be one of {sorted(ACR_RANK)}")
        # released_roles is a disclosure filter only (roles granting this application's action are usually
        # defined after it is registered), so names are not required to exist yet.
        if self.partners.find(call, "slug", slug):
            raise InvalidRequest("an application with this slug already exists")
        action = f"sso:{slug}.sign_in"
        self.entitlements.register_action(call, action, ["application"], criticality, "REVERSIBLE")
        client_id = "app_" + secrets.token_hex(8)
        secret = secrets.token_urlsafe(32) if client_type == "CONFIDENTIAL" else None
        doc = {"client_id": client_id, "uid": new_uid("federation_partner", call.ctx.sovereign, call.ctx.tenant, self.clock.now()),
               "role": "RP", "protocol_adapter": protocol, "name": name, "slug": slug, "action": action, "client_type": client_type,
               "secret_verifier": factors.hash_secret(secret) if secret else None, "redirect_uris": redirect_uris,
               "post_logout_redirect_uris": post_logout_redirect_uris or [], "allowed_scopes": sorted(allowed),
               "subject_type": subject_type, "sector": urlparse(redirect_uris[0]).hostname, "released_roles": released_roles or [],
               "scope": scope or self.system(call.ctx)["root_scope"], "classification": classification, "min_acr": min_acr,
               "supported_obligations": supported_obligations or ["LOG_ENHANCED"], "token_alg": token_alg, "fal_ceiling": "FAL2", "state": "ACTIVE"}
        self.partners.create(call, client_id, doc, "federation.partner.registered",
                             {"client_id": client_id, "slug": slug, "action": action, "protocol": protocol})
        return self._public(doc), secret

    @staticmethod
    def _public(doc: dict) -> dict:
        return {k: v for k, v in doc.items() if k != "secret_verifier"}

    def partner(self, call: Call, client_id: str) -> dict:
        return self.partners.get(call, client_id)[0]

    def list_partners(self, call: Call) -> list[dict]:
        out = []
        for state in ("ACTIVE", "SUSPENDED"):
            out += [self._public(self.partner(call, c)) for c in self.partners.find(call, "state", state)]
        return sorted(out, key=lambda d: d["slug"])

    def set_partner_state(self, call: Call, client_id: str, event: str) -> dict:
        """suspend is the kill switch (RGY-FED): every token for the application stops working at once."""
        d = self.partners.transition(call, client_id, PARTNER_SM, event, f"federation.partner.{'suspended' if event == 'suspend' else 'updated'}",
                                     payload={"client_id": client_id, "event": event})
        return self._public(d)

    def rotate_secret(self, call: Call, client_id: str) -> str:
        if self.partner(call, client_id)["client_type"] != "CONFIDENTIAL":
            raise InvalidRequest("public clients have no secret")
        secret = secrets.token_urlsafe(32)
        self.partners.transition(call, client_id, PARTNER_SM, "rotate_secret", "federation.partner.updated",
                                 mutate=lambda d: d.update(secret_verifier=factors.hash_secret(secret)),
                                 payload={"client_id": client_id, "event": "rotate_secret"})
        return secret

    def authenticate_partner(self, call: Call, client_id: str | None, secret: str | None) -> dict:
        try:
            p = self.partner(call, client_id or "")
        except NotFound:
            factors.verify_secret(secret or "", factors.hash_secret("timing-equalization-only"))
            raise FederationError("invalid_client", "client authentication failed", 401, redirectable=False) from None
        if p["client_type"] == "CONFIDENTIAL" and not (secret and factors.verify_secret(secret, p["secret_verifier"])):
            raise FederationError("invalid_client", "client authentication failed", 401, redirectable=False)
        if p["client_type"] == "PUBLIC" and secret:
            raise FederationError("invalid_client", "public clients must not send a secret", 401, redirectable=False)
        if p["state"] != "ACTIVE":
            raise FederationError("invalid_client", "application is suspended", 401, redirectable=False)
        return p

    # ---- authorization ------------------------------------------------------------------------------
    def check_client(self, call: Call, client_id: str, redirect_uri: str) -> dict:
        """Validates the client and redirect target before anything is sent to that target."""
        try:
            p = self.partner(call, client_id or "")
        except NotFound:
            raise FederationError("invalid_request", "unknown client_id", redirectable=False) from None
        if redirect_uri not in p["redirect_uris"]:
            raise FederationError("invalid_request", "redirect_uri is not registered for this client", redirectable=False)
        if p["state"] != "ACTIVE":
            raise FederationError("unauthorized_client", "application is suspended")
        return p

    def authorize(self, call: Call, session_token: str | None, client_id: str, redirect_uri: str, scopes: list[str],
                  code_challenge: str | None, code_challenge_method: str | None, nonce: str | None = None,
                  acr_values: list[str] | None = None, max_age: int | None = None, prompt: str | None = None,
                  device_id: str | None = None, ip: str | None = None) -> str:
        p = self.check_client(call, client_id, redirect_uri)
        if "openid" not in scopes:
            raise FederationError("invalid_scope", "the openid scope is required")
        if not set(scopes) <= set(p["allowed_scopes"]):
            raise FederationError("invalid_scope", f"scopes not allowed for this application: {sorted(set(scopes) - set(p['allowed_scopes']))}")
        if code_challenge_method != "S256" or not code_challenge or not 43 <= len(code_challenge) <= 128:
            raise FederationError("invalid_request", "PKCE with code_challenge_method=S256 is required")
        call, s, acr, d = self._admit(call, p, session_token, acr_values, max_age, prompt, device_id, ip)
        now = self.clock.now()
        code = secrets.token_urlsafe(32)
        self.codes.create(call, _h(code), {"partner": client_id, "principal": s["principal"], "session": s["uid"], "redirect_uri": redirect_uri,
                                           "scopes": sorted(set(scopes)), "challenge": code_challenge, "nonce": nonce, "acr": acr,
                                           "amr": s["amr"], "auth_time": s["auth_time"], "expires_at": now + CODE_TTL, "state": "ISSUED",
                                           "grant": None, "decision": d["decision_id"]},
                          "federation.code.issued", {"client_id": client_id, "principal_ref": s["principal"], "decision_ref": d["decision_id"]},
                          evidence={"evidence_class": "FEDERATION", "subject_refs": [s["principal"]]})
        return code

    def _admit(self, call: Call, p: dict, session_token: str | None, acr_values, max_age, prompt, device_id, ip):
        """Shared by every protocol adapter: a live session, freshness, required assurance, and the access decision."""
        if not session_token:
            raise FederationError("login_required", "sign in to continue", 401)
        try:
            s = self.authn.validate(call, session_token)
        except Unauthenticated as ex:
            raise FederationError("login_required", ex.message, 401) from None
        call = Call(ctx=call.ctx, actor=s["principal"], session=s["uid"])
        now = self.clock.now()
        if prompt == "login" or (max_age is not None and now - s["auth_time"] > max_age * SECOND):
            raise FederationError("login_required", "a fresh sign-in is required", 401)
        acr = self._acr(s)
        wanted = max([ACR_RANK.get(a, 0) for a in (acr_values or [])] + [ACR_RANK.get(p["min_acr"], 0)])
        if wanted > ACR_RANK[acr]:
            raise FederationError("interaction_required", "step-up required: DEVICE_KEY" if wanted == 3 else "step-up required: TOTP",
                                  401, challenge={"methods": ["DEVICE_KEY"] if wanted == 3 else ["TOTP", "DEVICE_KEY"]})
        d = self._decide(call, p, {"session_token": session_token}, device_id, ip)
        if d["outcome"] == "CHALLENGE":
            raise FederationError("interaction_required", "step-up required: " + ", ".join(d["challenge"]["methods"]), 401,
                                  challenge=d["challenge"], decision_id=d["decision_id"])
        if d["outcome"] not in ("PERMIT", "PERMIT_WITH_OBLIGATIONS"):
            raise FederationError("access_denied", "; ".join(d["explanation"]["reasons"]) or "not allowed", 403, decision_id=d["decision_id"])
        return call, s, acr, d

    # ---- SAML service providers ----------------------------------------------------------------------------------------
    def register_saml_sp(self, call: Call, name: str, slug: str, entity_id: str, acs_urls: list[str], nameid_format: str | None = None,
                         released_roles: list[str] | None = None, min_acr: str | None = None, criticality: str = "LOW",
                         classification: str = "INTERNAL") -> dict:
        if not SLUG_RE.match(slug or ""):
            raise InvalidRequest("slug must be 2–32 lower-case letters, digits or '_' and start with a letter")
        if not entity_id or not acs_urls or not all(_valid_redirect(u) for u in acs_urls):
            raise InvalidRequest("an entity_id and https AssertionConsumerService URLs are required")
        if self.partners.find(call, "entity_id", entity_id) or self.partners.find(call, "slug", slug):
            raise InvalidRequest("that SP or slug is already registered")
        if min_acr and min_acr not in ACR_RANK:
            raise InvalidRequest(f"min_acr must be one of {sorted(ACR_RANK)}")
        action = f"sso:{slug}.sign_in"
        self.entitlements.register_action(call, action, ["application"], criticality, "REVERSIBLE")
        cid = "sp_" + secrets.token_hex(8)
        doc = {"client_id": cid, "uid": new_uid("federation_partner", call.ctx.sovereign, call.ctx.tenant, self.clock.now()), "role": "RP",
               "protocol_adapter": "SAML", "name": name, "slug": slug, "action": action, "entity_id": entity_id, "redirect_uris": acs_urls,
               "nameid_format": nameid_format or "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", "client_type": "PUBLIC",
               "allowed_scopes": ["openid", "profile", "email", "roles"], "subject_type": "PAIRWISE", "sector": entity_id,
               "released_roles": released_roles or [], "scope": self.system(call.ctx)["root_scope"], "classification": classification,
               "min_acr": min_acr, "supported_obligations": ["LOG_ENHANCED"], "post_logout_redirect_uris": [], "secret_verifier": None,
               "fal_ceiling": "FAL2", "state": "ACTIVE"}
        self.partners.create(call, cid, doc, "federation.partner.registered", {"client_id": cid, "slug": slug, "action": action, "protocol": "SAML"})
        return self._public(doc)

    def saml_sp_by_entity(self, call: Call, entity_id: str) -> dict:
        found = self.partners.find(call, "entity_id", entity_id)
        if not found:
            raise FederationError("invalid_request", "unknown SAML service provider", redirectable=False)
        p = self.partner(call, found[0])
        if p["state"] != "ACTIVE":
            raise FederationError("unauthorized_client", "the application is suspended", redirectable=False)
        return p

    def authorize_assertion(self, call: Call, session_token, p: dict, acr_values, prompt, device_id, ip, request_id: str) -> dict:
        call, s, acr, d = self._admit(call, p, session_token, acr_values, None, prompt, device_id, ip)
        sc = system_call(call.ctx, "federation")
        try:                       # answered once: recorded when the assertion is issued, so a request resumed after sign-in still works
            self.codes.create(sc, _h(request_id), {"partner": p["client_id"], "state": "ANSWERED", "expires_at": self.clock.now()},
                              "federation.saml.request_answered", {"client_id": p["client_id"]})
        except AlreadyExists:
            raise FederationError("invalid_request", "this AuthnRequest was already answered", redirectable=False) from None
        claims = self._claims(call, p, s["principal"], p["allowed_scopes"])
        sid = _h(f"{s['uid']}|{p['client_id']}")[:32]
        gid = new_uid("federation_grant", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        self.grants.create(call, gid, {"uid": gid, "partner": p["client_id"], "principal": s["principal"], "session": s["uid"], "sid_hash": sid,
                                       "scopes": p["allowed_scopes"], "claims_released": sorted(claims), "acr": acr, "amr": s["amr"],
                                       "auth_time": s["auth_time"], "state": "ACTIVE", "refresh_count": 0, "protocol": "SAML"},
                           "federation.assertion.issued", {"client_id": p["client_id"], "principal_ref": s["principal"], "claims_released": sorted(claims),
                                                           "acr": acr, "decision_ref": d["decision_id"]},
                           evidence={"evidence_class": "FEDERATION", "subject_refs": [s["principal"], gid]})
        return {"claims": claims, "acr": acr, "auth_time": s["auth_time"], "sid": sid}

    def _saml_key(self, call: Call) -> dict:
        def make():
            from .saml import certificate_for
            ref = self.kms.generate(call.ctx, "RSA-2048", {"SIGN"}, "SOFTWARE", f"kd-{call.ctx.sovereign}")
            spki = self.kms.get_public(call.ctx, ref)
            cert = certificate_for(f"{self.issuer_base}/saml/{call.ctx.tenant}"[-64:], call.ctx.tenant, spki, self.clock.now(),
                                   lambda tbs: self.kms.sign(call.ctx, ref, tbs))
            return {"key_ref": ref, "certificate": cert.hex()}
        return self._lazy(call, "saml_idp", "federation.saml.key_created", make)

    def saml_certificate(self, call: Call) -> bytes:
        return bytes.fromhex(self._saml_key(call)["certificate"])

    def saml_sign(self, call: Call, data: bytes) -> bytes:
        return self.kms.sign(call.ctx, self._saml_key(call)["key_ref"], data)

    def _decide(self, call: Call, p: dict, subject: dict, device_id, ip) -> dict:
        req = dict(subject, action=p["action"], resource={"type": "application", "uid": p["uid"], "scope": p["scope"],
                                                          "classification": p["classification"], "name": p["slug"]},
                   context={"ip": ip, "device_id": device_id, "channel": "SSO"}, supported_obligations=p["supported_obligations"])
        return self.decisions.decide(Call(ctx=call.ctx, actor=self.system(call.ctx)["pep_principal"]), req)

    @staticmethod
    def _acr(s: dict) -> str:
        return ACR_PHR if s["phishing_resistant"] else ACR_AAL2 if s["aal"] in ("AAL2", "AAL3") else ACR_AAL1

    # ---- token issuance ----------------------------------------------------------------------------
    def redeem_code(self, call: Call, p: dict, code: str, redirect_uri: str, code_verifier: str) -> dict:
        try:
            c, _ = self.codes.get(call, _h(code or ""))
        except NotFound:
            raise FederationError("invalid_grant", "unknown or expired code", redirectable=False) from None
        if c["partner"] != p["client_id"]:
            raise FederationError("invalid_grant", "code was issued to another client", redirectable=False)
        if c["state"] != "ISSUED":
            # replay: the code was already used, so revoke everything issued from it (RFC 6749 §4.1.2)
            if c["grant"]:
                self._revoke_grant(call, c["grant"], "CODE_REPLAY")
            raise FederationError("invalid_grant", "code already used; tokens issued from it have been revoked", redirectable=False)
        if self.clock.now() > c["expires_at"]:
            raise FederationError("invalid_grant", "code expired", redirectable=False)
        if redirect_uri != c["redirect_uri"]:
            raise FederationError("invalid_grant", "redirect_uri does not match the authorization request", redirectable=False)
        if not code_verifier or s256(code_verifier) != c["challenge"]:
            raise FederationError("invalid_grant", "PKCE verification failed", redirectable=False)
        try:
            s = self.authn.session_by_ref(call, c["session"])
        except Unauthenticated as ex:
            raise FederationError("invalid_grant", ex.message, redirectable=False) from None
        gid = new_uid("federation_grant", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        self.codes.transition(call, _h(code), CODE_SM, "redeem", "federation.code.redeemed", mutate=lambda d: d.update(grant=gid),
                              payload={"client_id": p["client_id"], "grant_ref": gid})
        claims = self._claims(call, p, c["principal"], c["scopes"])
        sid_hash = _h(f"{s['uid']}|{p['client_id']}")[:32]
        grant = {"uid": gid, "partner": p["client_id"], "principal": c["principal"], "session": s["uid"], "sid_hash": sid_hash,
                 "scopes": c["scopes"], "claims_released": sorted(claims), "acr": c["acr"], "amr": c["amr"], "auth_time": c["auth_time"],
                 "state": "ACTIVE", "refresh_count": 0}
        self.grants.create(call, gid, grant, "federation.assertion.issued",
                           {"client_id": p["client_id"], "principal_ref": c["principal"], "claims_released": sorted(claims), "acr": c["acr"]},
                           evidence={"evidence_class": "FEDERATION", "subject_refs": [c["principal"], gid]})
        return self._tokens(call, p, grant, claims, c["nonce"])

    def refresh(self, call: Call, p: dict, refresh_token: str, device_id: str | None = None, ip: str | None = None) -> dict:
        try:
            rt, _ = self.refresh_tokens.get(call, _h(refresh_token or ""))
        except NotFound:
            raise FederationError("invalid_grant", "unknown refresh token", redirectable=False) from None
        grant = self.grants.get(call, rt["grant"])[0]
        if grant["partner"] != p["client_id"]:
            raise FederationError("invalid_grant", "refresh token was issued to another client", redirectable=False)
        if rt["state"] == "USED":
            self._revoke_grant(call, grant["uid"], "REFRESH_TOKEN_REUSE")     # a stolen token was replayed
            raise FederationError("invalid_grant", "refresh token reuse detected; the sign-in has been revoked", redirectable=False)
        if rt["state"] != "ACTIVE" or grant["state"] != "ACTIVE" or self.clock.now() > rt["expires_at"]:
            raise FederationError("invalid_grant", "refresh token is no longer valid", redirectable=False)
        try:
            self.authn.session_by_ref(call, grant["session"])
        except Unauthenticated as ex:
            self._revoke_grant(call, grant["uid"], "SESSION_ENDED")
            raise FederationError("invalid_grant", ex.message, redirectable=False) from None
        # continuous access evaluation: the user must still be allowed into this application
        d = self._decide(call, p, {"session_ref": grant["session"]}, device_id, ip)
        if d["outcome"] not in ("PERMIT", "PERMIT_WITH_OBLIGATIONS"):
            self._revoke_grant(call, grant["uid"], "ACCESS_NO_LONGER_PERMITTED")
            raise FederationError("invalid_grant", "access to this application is no longer permitted", redirectable=False,
                                  decision_id=d["decision_id"])
        self.refresh_tokens.transition(call, _h(refresh_token), TOKEN_SM, "use", "federation.refresh.rotated",
                                       payload={"grant_ref": grant["uid"]})
        grant = self.grants.transition(call, grant["uid"], GRANT_SM, "rotate", "federation.assertion.refreshed",
                                       mutate=lambda g: g.update(refresh_count=g["refresh_count"] + 1),
                                       payload={"client_id": p["client_id"], "decision_ref": d["decision_id"]})
        return self._tokens(call, p, grant, self._claims(call, p, grant["principal"], grant["scopes"]), None, id_token=False)

    def _claims(self, call: Call, p: dict, principal_uid: str, scopes: list[str]) -> dict:
        """Minimal disclosure (LAW 15): only the claims the granted scopes name, roles filtered to the release list."""
        pr = self.identity.get(call, principal_uid)
        if p["subject_type"] == "PAIRWISE":
            salt = self.system(call.ctx)["pairwise_salt"]
            sub = _h(f"{salt}|{p['sector']}|{principal_uid}")[:40]
        else:
            sub = principal_uid
        claims = {"sub": sub}
        if "profile" in scopes:
            claims["name"] = pr["display_name"]
        if "email" in scopes:
            email = next((i for i in pr["identifiers"] if i["namespace"] == "EMAIL"), None)
            if email:
                claims["email"] = email["value"]
                claims["email_verified"] = email["verification"]["status"] == "VERIFIED"
        if "roles" in scopes:
            held = {r["role"] for r in self.entitlements.effective_roles(call, principal_uid)}
            claims["roles"] = sorted(held & set(p["released_roles"]))
        return claims

    def _tokens(self, call: Call, p: dict, grant: dict, claims: dict, nonce: str | None, id_token: bool = True) -> dict:
        now = self.clock.now()
        sec = now // SECOND
        jti = secrets.token_urlsafe(16)
        self.access_tokens.create(call, jti, {"grant": grant["uid"], "expires_at": now + ACCESS_TTL, "state": "ACTIVE"},
                                  "federation.access_token.issued", {"grant_ref": grant["uid"]})
        out = {"access": dict(claims, aud=p["client_id"], client_id=p["client_id"], iat=sec, exp=sec + ACCESS_TTL // SECOND, jti=jti,
                              scope=" ".join(grant["scopes"]), acr=grant["acr"], auth_time=grant["auth_time"] // SECOND,
                              sid=grant["sid_hash"]),
               "expires_in": ACCESS_TTL // SECOND, "scope": " ".join(grant["scopes"])}
        if id_token:
            idc = dict(claims, aud=p["client_id"], iat=sec, exp=sec + ID_TTL // SECOND, auth_time=grant["auth_time"] // SECOND,
                       acr=grant["acr"], amr=grant["amr"], sid=grant["sid_hash"], azp=p["client_id"])
            if nonce:
                idc["nonce"] = nonce
            out["id"] = idc
        if "offline_access" in grant["scopes"] or p["client_type"] == "CONFIDENTIAL":
            rt = secrets.token_urlsafe(32)
            s = self.authn.session_by_ref(call, grant["session"])
            exp = min(now + REFRESH_TTL, s["created_at"] + s["absolute_timeout"])
            self.refresh_tokens.create(call, _h(rt), {"grant": grant["uid"], "expires_at": exp, "state": "ACTIVE"},
                                       "federation.refresh.issued", {"grant_ref": grant["uid"]})
            out["refresh_token"] = rt
        return out

    # ---- status, revocation and logout -----------------------------------------------------------------
    def access_token_active(self, call: Call, claims: dict) -> tuple[bool, dict | None]:
        """Status of an access token whose signature the adapter has verified."""
        if claims.get("exp", 0) * SECOND <= self.clock.now():
            return False, None
        try:
            at = self.access_tokens.get(call, claims.get("jti", ""))[0]
            grant = self.grants.get(call, at["grant"])[0]
            p = self.partner(call, grant["partner"])
            self.authn.session_by_ref(call, grant["session"])
        except (NotFound, Unauthenticated):
            return False, None
        if at["state"] != "ACTIVE" or grant["state"] != "ACTIVE" or p["state"] != "ACTIVE":
            return False, None
        return True, grant

    def revoke_token(self, call: Call, p: dict, token: str, access_claims: dict | None) -> None:
        """RFC 7009 semantics: unknown tokens are not an error. Revoking a refresh token ends the whole grant."""
        if access_claims is not None:
            try:
                at = self.access_tokens.get(call, access_claims.get("jti", ""))[0]
            except NotFound:
                return
            if self.grants.get(call, at["grant"])[0]["partner"] == p["client_id"] and at["state"] == "ACTIVE":
                self.access_tokens.transition(call, access_claims["jti"], TOKEN_SM, "revoke", "federation.access_token.revoked",
                                              payload={"grant_ref": at["grant"]})
            return
        try:
            rt = self.refresh_tokens.get(call, _h(token))[0]
        except NotFound:
            return
        if self.grants.get(call, rt["grant"])[0]["partner"] == p["client_id"]:
            self._revoke_grant(call, rt["grant"], "CLIENT_REVOKED")

    def _revoke_grant(self, call: Call, gid: str, reason: str) -> None:
        g = self.grants.get(call, gid)[0]
        if g["state"] == "ACTIVE":
            self.grants.transition(call, gid, GRANT_SM, "revoke", "federation.assertion.revoked",
                                   payload={"grant_ref": gid, "client_id": g["partner"], "reason": reason})

    def grant_by_sid(self, call: Call, sid_hash: str) -> dict | None:
        found = self.grants.find(call, "sid_hash", sid_hash)
        return self.grants.get(call, found[0])[0] if found else None

    def logout(self, call: Call, session_uid: str, reason: str = "SINGLE_LOGOUT") -> list[str]:
        """Single logout: ends the platform session and every application sign-in made from it.
        Returns the client_ids whose sign-ins ended (the targets for back-channel logout notices)."""
        sc = system_call(call.ctx, "federation")
        ended = []
        for gid in self.grants.find(sc, "session", session_uid):
            g = self.grants.get(sc, gid)[0]
            if g["state"] == "ACTIVE":
                self._revoke_grant(sc, gid, reason)
                ended.append(g["partner"])
        self.authn.revoke_session(sc, session_uid, reason)
        return sorted(set(ended))


def s256(verifier: str) -> str:
    """PKCE S256 transform (RFC 7636 §4.2)."""
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
