"""Signing in with an account from another service (Google, Microsoft, any OpenID Connect provider) the operator configured
and the person's organization allowed.

- Authorization code flow with PKCE, state and nonce. The attempt is also bound to the browser that started it by a cookie, so
  nobody can finish their own sign-in in someone else's browser.
- The ID token is verified here: signature with the service's published keys (RS256 or ES256 only), issuer, audience, time, nonce.
- Who it is: the connection stored earlier under (issuer, subject). Without one, a verified email address counts only for services
  marked as vouching for addresses; for others the person connects the account while signed in. An email is never enough otherwise.
- The session is one-factor (AAL1): the other service's own checks are not ours to assert. Second factors and administration work
  as with a password.
- A connection is an authenticator like any other: listed on the Account page, removed by a sign-in reset or when leaving."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import threading
import time
from urllib.parse import urlencode

from ucp_contracts import ContractError
from ucp_kernel.crypto import p256, rsa

from ..billing import engine
from ..core.errors import DomainError, GuardFailed, InvalidRequest, NotFound, StepUpRequired, Unauthenticated
from ..core.store import Call, Repository, system_call
from ..core.util import MINUTE, SECOND

log = logging.getLogger("ucp.signin")
ATTEMPT_TTL, HANDOVER_TTL, SKEW_S, FRESH_S = 10 * MINUTE, 60 * SECOND, 120, 3600.0
GUID = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
ISSUER = re.compile(r"^https://[^/?#\s]+(/[^?#\s]*)?$")
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()                  # noqa: E731
_h = lambda s: hashlib.sha256(s.encode()).hexdigest()                               # noqa: E731


def _unb64(s) -> bytes:
    if not isinstance(s, str):
        raise ValueError("not text")
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class SignInRefused(DomainError):
    code, status = "EXTERNAL_SIGN_IN", 401


def issuer_of(d: dict, values: dict) -> str:
    return engine.render(str(d.get("issuer", "")), {**{f["name"]: "" for f in d.get("fields", [])}, **values}).rstrip("/")


def check(d: dict, values: dict) -> None:
    engine.check_fields(d)
    names = {f["name"] for f in d["fields"]}
    if not {"client_id", "client_secret"} <= names:
        raise InvalidRequest("provider description: fields must include client_id and client_secret")
    if not isinstance(d.get("scopes"), str) or "openid" not in d["scopes"].split() or not isinstance(d.get("match_verified_email"), bool):
        raise InvalidRequest("provider description: scopes must include openid, and match_verified_email must be true or false")
    iss = issuer_of(d, values)
    if all(values.get(n) for n in names if "{" + n + "}" in d["issuer"]) and not (ISSUER.match(iss) or iss.startswith("http://127.0.0.1:")):
        raise InvalidRequest("the issuer must be an https address")


class ExternalSignIn:
    def __init__(self, store, settings, authn, identity, notifications, clock, call_out, origin: str):
        self.settings, self.authn, self.identity, self.notifications, self.clock, self.call_out = settings, authn, identity, notifications, clock, call_out
        self.origin = origin.rstrip("/")
        self.attempts = Repository(store, "external_attempt", clock)
        self.options = Repository(store, "sign_in_options", clock)
        self._cache: dict = {}                       # url -> (document, read at)
        self._lock = threading.Lock()

    @property
    def return_url(self) -> str:
        return f"{self.origin}/v1/auth/external/callback"

    # ---- what an organization allows ----------------------------------------------------------------------------------
    def allowed(self, call: Call) -> list[str]:
        try:
            return self.options.get(call, "options")[0]["external"]
        except NotFound:
            return []

    def available(self, call: Call | None = None) -> list[dict]:
        on = [{"uid": d["uid"], "name": d["name"]} for d in self.settings.list("SIGN_IN") if d["state"] == "ENABLED"]
        return on if call is None else [x for x in on if x["uid"] in self.allowed(call)]

    def allow(self, call: Call, uids: list) -> list[str]:
        known = {x["uid"] for x in self.available()}
        if not isinstance(uids, list) or not set(uids) <= known:
            raise InvalidRequest("unknown sign-in service")
        doc = {"external": sorted(set(uids)), "state": "ACTIVE"}
        try:
            _, v = self.options.get(call, "options")
            self.options.update(call, "options", v, doc, "authn.external.allowed", {"services": doc["external"]}, evidence={"evidence_class": "GOVERNANCE"})
        except NotFound:
            self.options.create(call, "options", doc, "authn.external.allowed", {"services": doc["external"]}, evidence={"evidence_class": "GOVERNANCE"})
        return doc["external"]

    # ---- the other service ------------------------------------------------------------------------------------------------
    def _get(self, url: str, fresh: bool = False) -> dict:
        with self._lock:
            hit = self._cache.get(url)
        if hit and time.monotonic() - hit[1] < (60.0 if fresh else FRESH_S):
            return hit[0]
        try:
            status, doc = self.call_out("GET", url, {}, None)
        except ContractError as e:
            log.warning("sign-in service: %s", e)
            raise SignInRefused("the other service cannot be reached right now") from None
        if status != 200 or not isinstance(doc, dict):
            raise SignInRefused("the other service did not answer as expected")
        with self._lock:
            self._cache[url] = (doc, time.monotonic())
        return doc

    def _service(self, uid: str) -> tuple[dict, dict, dict, str]:
        doc, values = self.settings.opened(uid)
        if doc["kind"] != "SIGN_IN" or doc["state"] != "ENABLED":
            raise GuardFailed("this way to sign in is not available")
        issuer = issuer_of(doc["definition"], values)
        return doc, values, self._get(f"{issuer}/.well-known/openid-configuration"), issuer

    def test(self, uid: str) -> dict:
        doc, values = self.settings.opened(uid)
        try:
            meta = self._get(f"{issuer_of(doc['definition'], values)}/.well-known/openid-configuration", fresh=True)
            ok = all(isinstance(meta.get(k), str) for k in ("authorization_endpoint", "token_endpoint", "jwks_uri", "issuer"))
            return {"ok": ok, "message": "The service was found. Its client ID and secret are checked at the first sign-in." if ok else "The address is not an OpenID Connect service."}
        except DomainError as e:
            return {"ok": False, "message": e.message}

    # ---- the way out and back ------------------------------------------------------------------------------------------------
    def start(self, call: Call, uid: str, link_for: str | None = None) -> tuple[str, str]:
        """The address to send the browser to, and the value of the cookie that ties the attempt to it."""
        if uid not in {x["uid"] for x in self.available(call)}:
            raise GuardFailed("your organization does not offer this way to sign in")
        doc, values, meta, _ = self._service(uid)
        secret, cookie, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(4))
        self.attempts.create(call, _h(secret), {"provider": uid, "cookie": _h(cookie), "nonce": nonce, "verifier": verifier, "link_for": link_for, "expires_at": self.clock.now() + ATTEMPT_TTL,
                                                "state": "STARTED"}, "authn.external.started", {"provider": uid})
        q = {"response_type": "code", "client_id": values["client_id"], "redirect_uri": self.return_url, "scope": doc["definition"]["scopes"], "state": f"{call.ctx.tenant}.{secret}", "nonce": nonce,
             "code_challenge": b64u(hashlib.sha256(verifier.encode()).digest()), "code_challenge_method": "S256", "prompt": "select_account"}
        where = str(meta.get("authorization_endpoint", ""))
        if not (where.startswith("https://") or (self.call_out.allow_loopback and where.startswith("http://127.0.0.1:"))):
            raise SignInRefused("the other service did not answer as expected")
        return where + ("&" if "?" in where else "?") + urlencode(q), cookie

    def link(self, call: Call, token: str, uid: str) -> tuple[str, str]:
        """Connects an account to the signed-in person. With a second factor on the account, this session must have used it."""
        s = self.authn.validate(call, token)
        if self.authn.working_second_factors(call, s["principal"]) and s["aal"] == "AAL1":
            raise StepUpRequired("confirm with your second factor first", required_aal="AAL2")
        return self.start(call, uid, link_for=s["principal"])

    def _take(self, call: Call, key: str, cookie: str, state: str) -> dict:
        """One use, by the browser that started it."""
        try:
            d, v = self.attempts.get(call, key)
        except NotFound:
            raise SignInRefused("this sign-in has expired; start again") from None
        if d["state"] != state or self.clock.now() > d["expires_at"] or not hmac.compare_digest(d["cookie"], _h(cookie or "")):
            raise SignInRefused("this sign-in has expired or was started in another browser; start again")
        self.attempts.update(call, key, v, {**d, "state": "USED", "verifier": None}, "authn.external.used", {"provider": d["provider"]})
        return d

    def callback(self, call: Call, secret: str, code: str, cookie: str) -> dict:
        d = self._take(call, _h(secret), cookie, "STARTED")
        doc, values, meta, issuer = self._service(d["provider"])
        body = urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": self.return_url, "client_id": values["client_id"], "client_secret": values["client_secret"],
                          "code_verifier": d["verifier"]}).encode()
        try:
            status, answer = self.call_out("POST", str(meta.get("token_endpoint")), {"Content-Type": "application/x-www-form-urlencoded"}, body)
        except ContractError as e:
            log.warning("sign-in service %s: %s", doc["name"], e)
            raise SignInRefused(f"{doc['name']} cannot be reached right now") from None
        if status != 200 or not isinstance(answer, dict) or not isinstance(answer.get("id_token"), str):
            log.warning("sign-in service %s refused the code: %d %s", doc["name"], status, str((answer or {}).get("error") if isinstance(answer, dict) else "")[:80])
            raise SignInRefused(f"{doc['name']} did not confirm the sign-in")
        try:
            claims = self._claims(answer["id_token"], meta, issuer, values["client_id"], d["nonce"])
        except (ValueError, TypeError, KeyError) as e:
            log.warning("sign-in service %s: ID token refused: %s", doc["name"], e)
            raise SignInRefused(f"the confirmation from {doc['name']} is not valid") from None
        sc = system_call(call.ctx, "authentication")
        key = _h(f"{claims['iss']}|{claims['sub']}")
        if d["link_for"]:
            self._connect(sc, d["link_for"], doc, key, claims)
            return {"linked": doc["name"]}
        principal = self._who(sc, doc, key, claims)
        hand = secrets.token_urlsafe(32)
        self.attempts.create(sc, _h(hand), {"provider": doc["uid"], "cookie": d["cookie"], "principal": principal, "expires_at": self.clock.now() + HANDOVER_TTL, "state": "CONFIRMED"},
                             "authn.external.confirmed", {"provider": doc["uid"], "principal_ref": principal})
        return {"code": hand}

    def finish(self, call: Call, code: str, cookie: str, device_id: str | None, ip: str | None) -> dict:
        d = self._take(call, _h(code), cookie, "CONFIRMED")
        p = self.authn._check_state(call, self.identity.get(call, d["principal"]))
        self.authn._record_success(call, p["uid"], device_id, ip, "EXTERNAL", "AAL1")
        return self.authn._new_session(call, p["uid"], "AAL1", ["fed"], False, device_id, ip)

    # ---- the ID token --------------------------------------------------------------------------------------------------------------
    def _claims(self, token: str, meta: dict, issuer: str, client_id: str, nonce: str) -> dict:
        head, payload, sig = token.split(".")
        h, c = json.loads(_unb64(head)), json.loads(_unb64(payload))
        if not isinstance(h, dict) or not isinstance(c, dict) or h.get("alg") not in ("RS256", "ES256"):
            raise ValueError("unsupported algorithm")
        signed, raw = f"{head}.{payload}".encode(), _unb64(sig)
        if not (self._signed(meta["jwks_uri"], h, signed, raw) or self._signed(meta["jwks_uri"], h, signed, raw, fresh=True)):
            raise ValueError("bad signature")
        want = str(meta.get("issuer", ""))
        if "{tenantid}" in want:                              # Microsoft's shared address: each directory is an issuer of its own
            if not GUID.match(str(c.get("tid", ""))):
                raise ValueError("no directory")
            want = want.replace("{tenantid}", c["tid"])
        elif want.rstrip("/") != issuer:
            raise ValueError("the service describes itself as another issuer")
        if c.get("iss") != want:
            raise ValueError("wrong issuer")
        aud = c.get("aud") if isinstance(c.get("aud"), list) else [c.get("aud")]
        if client_id not in aud or (len(aud) > 1 and c.get("azp") != client_id):
            raise ValueError("wrong audience")
        now = self.clock.now() // SECOND
        if not int(c["exp"]) > now - SKEW_S or int(c["iat"]) > now + SKEW_S:
            raise ValueError("expired or from the future")
        if not isinstance(c.get("nonce"), str) or not hmac.compare_digest(c["nonce"].encode(), nonce.encode()):
            raise ValueError("wrong nonce")
        if not isinstance(c.get("sub"), str) or not c["sub"]:
            raise ValueError("no subject")
        return c

    def _signed(self, url: str, head: dict, signed: bytes, sig: bytes, fresh: bool = False) -> bool:
        for k in self._get(url, fresh).get("keys", []):
            if not isinstance(k, dict) or (head.get("kid") and k.get("kid") != head["kid"]) or k.get("use", "sig") != "sig":
                continue
            if head["alg"] == "RS256" and k.get("kty") == "RSA":
                n, e = (int.from_bytes(_unb64(k[x]), "big") for x in ("n", "e"))
                if n.bit_length() >= 2048 and rsa.verify(n, e, signed, sig):
                    return True
            if head["alg"] == "ES256" and k.get("kty") == "EC" and k.get("crv") == "P-256" and len(sig) == 64 and p256.verify(_unb64(k["x"]) + _unb64(k["y"]), signed, sig):
                return True
        return False

    # ---- who it is ----------------------------------------------------------------------------------------------------------------------
    def _connected(self, call: Call, key: str) -> dict | None:
        return next((a for a in (self.authn.authenticators.get(call, u)[0] for u in self.authn.authenticators.find(call, "external_key", key)) if a["state"] == "ACTIVE"), None)

    def _who(self, call: Call, doc: dict, key: str, claims: dict) -> str:
        a = self._connected(call, key)
        if a:
            p = self.identity.get(call, a["principal"])
        else:
            if not doc["definition"]["match_verified_email"] or claims.get("email_verified") not in (True, "true") or not isinstance(claims.get("email"), str):
                raise SignInRefused(f"this {doc['name']} account is not connected to an account here. Sign in another way first, then connect it on the Account page")
            try:
                p = self.identity.get(call, self.identity.resolve(call, "EMAIL", claims["email"]))
            except NotFound:
                raise SignInRefused(f"there is no account here for this {doc['name']} account") from None
            if not p["principal_type"].startswith("PRN.HUM.") or not any(i["namespace"] == "EMAIL" and i["verification"]["status"] == "VERIFIED" for i in p["identifiers"]):
                raise SignInRefused(f"there is no account here for this {doc['name']} account")
        try:
            p = self.authn._check_state(call, p)
        except Unauthenticated:
            raise SignInRefused("this account cannot sign in at the moment") from None
        if not a:
            self._connect(call, p["uid"], doc, key, claims)
        return p["uid"]

    def _connect(self, call: Call, principal: str, doc: dict, key: str, claims: dict) -> None:
        a = self._connected(call, key)
        if a and a["principal"] == principal:
            return
        if a:
            raise SignInRefused(f"this {doc['name']} account is already connected to someone else")
        self.authn._add(call, principal, "EXTERNAL", "FEDERATED", {"provider": doc["uid"], "label": doc["name"]}, external_key=key, label=doc["name"])
        p = self.identity.get(call, principal)
        email = next((i["value"] for i in p["identifiers"] if i["namespace"] == "EMAIL"), None)
        if email:
            self.notifications.send(call, "external_connected", email, {"service": doc["name"]}, self.identity.attr(p, "locale") or "en", recipient=principal)

    def disconnect(self, call: Call, token: str, uid: str) -> None:
        s = self.authn.validate(call, token)
        a = self.authn.authenticators.get(call, uid)[0]
        if a["principal"] != s["principal"] or a["method"] != "EXTERNAL" or a["state"] != "ACTIVE":
            raise NotFound("no such connection")
        if len(self.authn._active(call, s["principal"])) < 2:
            raise GuardFailed("set a password first: this is your only way to sign in")
        from .service import AUTHENTICATOR_SM
        self.authn.authenticators.transition(call, uid, AUTHENTICATOR_SM, "revoke", "authn.authenticator.revoked", payload={"reason": "DISCONNECTED"})
