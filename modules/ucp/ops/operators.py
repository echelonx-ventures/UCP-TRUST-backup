"""The people who run the platform (architecture §28): accounts of their own, always with a second factor.

- They live beside the tenants, in the platform's own space, and use the same sign-in code: scrypt passwords, authenticator
  codes that work once, lockout after wrong guesses, sessions that end when idle.
- OWNER does everything, including managing operators; MANAGER everything else; VIEWER looks.
- The platform key (UCP_PLATFORM_KEY) opens the console the first time and serves scripts. An owner can switch it off; then
  every change is made, and recorded, by a person who proved who they are. If every owner is locked out, whoever controls the
  server starts it once with UCP_PLATFORM_KEY_RECOVERY=1.
"""
from __future__ import annotations

import os
from urllib.parse import urlencode

from ucp_contracts import ContractError

from ..authentication.service import AuthenticationService
from ..core.errors import AlreadyExists, Forbidden, GuardFailed, InvalidRequest, NotFound, Unauthenticated
from ..core.store import Call, system_call
from ..core.util import HOUR, MINUTE
from ..identity.service import IdentityService
from .platform_settings import PLATFORM

ROLES = ("OWNER", "MANAGER", "VIEWER")
CODE_TTL = 24 * HOUR


class OperatorService:
    def __init__(self, store, kms, clock, settings, mail, notifications, origin: str):
        self.settings, self.mail, self.notifications, self.origin = settings, mail, notifications, origin.rstrip("/")
        self.identity = IdentityService(store, clock)
        self.authn = AuthenticationService(store, kms, self.identity, clock, lambda ctx: {"data": settings._key()}, origin,
                                           idle_timeout=30 * MINUTE, absolute_timeout=10 * HOUR)

    @staticmethod
    def _sys() -> Call:
        return system_call(PLATFORM, "operators")

    def _view(self, p: dict) -> dict:
        return {"uid": p["uid"], "name": p["display_name"], "email": p["identifiers"][0]["value"], "role": self.identity.attr(p, "operator_role"),
                "state": p["state"], "ready": bool(self.authn.working_second_factors(self._sys(), p["uid"]))}

    def list(self) -> list[dict]:
        c = self._sys()
        return sorted((self._view(self.identity.get(c, u)) for st in ("ACTIVE", "LOCKED") for u in self.identity.principals_in_state(c, st)),
                      key=lambda o: o["email"])

    def known(self, email: str) -> bool:
        try:
            self.identity.resolve(self._sys(), "EMAIL", email)
            return True
        except NotFound:
            return False

    # ---- the platform key -----------------------------------------------------------------------------------------
    def key_allowed(self) -> bool:
        return os.environ.get("UCP_PLATFORM_KEY_RECOVERY") == "1" or (self.settings.get("operator-access") or {"key": True})["key"]

    def set_key_allowed(self, call: Call, by: dict | None, allowed: bool) -> dict:
        if by is None:
            raise GuardFailed("sign in with your operator account to change this, so that at least one owner is known to have a working one")
        return self.settings.put(call, "operator-access", {"key": bool(allowed)})

    # ---- managing ---------------------------------------------------------------------------------------------------
    def _need_owner_left(self, uid: str) -> None:
        if not any(o["role"] == "OWNER" and o["ready"] and o["uid"] != uid for o in self.list()):
            raise GuardFailed("another owner with a working sign-in must remain")

    def invite(self, call: Call, name: str, email: str, role: str) -> dict:
        if role not in ROLES:
            raise InvalidRequest(f"role must be one of {', '.join(ROLES)}")
        try:
            uid = self.identity.create_principal(call, "PRN.HUM.WRK.EMPLOYEE", name, [{"namespace": "EMAIL", "value": email}], {"operator_role": role},
                                                 verified_by="PLATFORM_OPERATOR")
            self.identity.activate(call, uid)
        except AlreadyExists:
            uid = self.identity.resolve(call, "EMAIL", email)
            if self.identity.get(call, uid)["state"] != "DEACTIVATED":
                raise GuardFailed("this person is an operator already") from None
            self.identity.reactivate(call, uid, "INVITED_AGAIN")
            self.identity.rename(call, uid, name)
            self.identity.set_attributes(call, uid, {"operator_role": role}, "PLATFORM_OPERATOR")
        return self._send_code(call, uid)

    def _send_code(self, call: Call, uid: str) -> dict:
        p = self.identity.get(call, uid)
        email = p["identifiers"][0]["value"]
        self.authn.void_enrollments(call, self.authn.open_enrollments(call, uid))
        code = self.authn.issue_enrollment(call, uid, CODE_TTL)
        link = f"{self.origin}/ui/#operator?{urlencode({'email': email, 'code': code})}"
        if self.mail.ready:
            try:
                _, subject, body = self.notifications.render(call, "operator_invite", {"name": p["display_name"], "link": link}, ["en"])
                self.mail.send(PLATFORM, "EMAIL", email, subject, body)
                return {**self._view(p), "emailed": True}
            except ContractError:
                pass
        return {**self._view(p), "emailed": False, "link": link}     # before email is set up, the inviter passes the link on

    def _person(self, call: Call, by: dict | None, uid: str) -> dict:
        p = self.identity.get(call, uid)
        if by and by["uid"] == uid:
            raise GuardFailed("ask another owner to change your own account")
        if p["state"] == "DEACTIVATED":
            raise NotFound("no such operator")
        return p

    def reset(self, call: Call, by: dict | None, uid: str) -> dict:
        p = self._person(call, by, uid)
        if p["state"] == "LOCKED":
            self.identity.unlock(call, uid, "SIGN_IN_RESET")
        self.authn.reopen(call, uid)
        self.authn.revoke_all_authenticators(call, uid, "SIGN_IN_RESET")
        self.authn.revoke_all_sessions(call, uid, "SIGN_IN_RESET")
        return self._send_code(call, uid)

    def set_role(self, call: Call, by: dict | None, uid: str, role: str) -> dict:
        if role not in ROLES:
            raise InvalidRequest(f"role must be one of {', '.join(ROLES)}")
        p = self._person(call, by, uid)
        if self.identity.attr(p, "operator_role") == "OWNER" and role != "OWNER":
            self._need_owner_left(uid)
        return self._view(self.identity.set_attributes(call, uid, {"operator_role": role}, "PLATFORM_OPERATOR"))

    def remove(self, call: Call, by: dict | None, uid: str) -> dict:
        p = self._person(call, by, uid)
        if self.identity.attr(p, "operator_role") == "OWNER" and not self.key_allowed():
            self._need_owner_left(uid)
        self.identity.deactivate(call, uid, "REMOVED")
        self.authn.revoke_all_sessions(call, uid, "REMOVED")
        self.authn.revoke_all_authenticators(call, uid, "REMOVED")
        self.authn.void_enrollments(call, self.authn.open_enrollments(call, uid))
        return {"removed": uid}

    # ---- signing in --------------------------------------------------------------------------------------------------
    def enroll(self, code: str, password: str) -> dict:
        c = self._sys()
        self.authn.enroll_password(c, password, code)
        _, secret = self.authn.enroll_totp(c, code)
        return {"secret_base32": secret, "period": 30, "digits": 6, "algorithm": "SHA1"}

    def login(self, email: str, password: str, totp: str, ip: str | None, device_id: str | None = None) -> dict:
        s = self.authn.login_password(Call(ctx=PLATFORM, actor="anonymous"), email, password, totp or "-", device_id, ip)
        return {"token": s["token"], "expires_at": s["expires_at"], **self._view(self.identity.get(self._sys(), self.authn.validate(self._sys(), s["token"])["principal"]))}

    def authenticate(self, token: str) -> dict:
        s = self.authn.validate(Call(ctx=PLATFORM, actor="anonymous"), token)
        if s["aal"] == "AAL1":
            raise Unauthenticated("a second factor is required")
        return {**self._view(self.identity.get(self._sys(), s["principal"])), "session": s["uid"]}

    def logout(self, by: dict) -> None:
        self.authn.revoke_session(self._sys(), by["session"], "USER_LOGOUT")

    @staticmethod
    def check_role(by: dict, method: str) -> None:
        if by["role"] not in ROLES or (by["role"] == "VIEWER" and method != "GET"):
            raise Forbidden("your operator account can only look; ask an owner for more rights")
