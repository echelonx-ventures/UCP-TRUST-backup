"""Changing the email address of one's own customer account (architecture §05.3). Every recovery goes to that address, so:
- the person proves who they are again: with the second factor if there is one, otherwise with the password;
- the new address is confirmed with a code before anything changes;
- the old address is told, links sent to it stop working, and all other sessions end.
People who work in an organization cannot do this themselves; two administrators do it (authentication/recovery.py).
"""
from __future__ import annotations

import hmac
import secrets

from ..core.errors import GuardFailed, InvalidRequest, NotFound, StepUpRequired, Unauthenticated
from ..core.store import Call, Repository, system_call
from ..core.util import HOUR, MINUTE
from . import factors

CODE_TTL, ATTEMPTS, PER_HOUR = 10 * MINUTE, 5, 5


class EmailChangeService:
    def __init__(self, store, authn, identity, notifications, recovery, clock):
        self.authn, self.identity, self.notifications, self.recovery, self.clock = authn, identity, notifications, recovery, clock
        self.pending = Repository(store, "email_change", clock)

    def _person(self, call: Call, token: str) -> tuple[dict, dict]:
        s = self.authn.validate(call, token)
        p = self.identity.get(call, s["principal"])
        if not p["principal_type"].startswith("PRN.HUM.CUS."):
            raise GuardFailed("ask an administrator to change your email address")
        return s, p

    def start(self, call: Call, token: str, email: str, password: str | None) -> dict:
        s, p = self._person(call, token)
        if self.authn.working_second_factors(call, p["uid"]):
            if s["aal"] == "AAL1":
                raise StepUpRequired("confirm with your second factor first", required_aal="AAL2")
        else:
            pw = self.authn._active(call, p["uid"], "PASSWORD")
            lane = f"session:{s['uid']}"                # a stolen session must not be a way to guess the password
            self.authn._need_open_lane(self.authn.profile(call, p["uid"]), lane)
            if pw and not (password and factors.verify_password(password, pw[0]["material"]["verifier"])):
                self.authn._record_failure(call, p, "PASSWORD", lane)
                raise InvalidRequest("that password is not correct")
            if not pw and self.clock.now() - s["auth_time"] > CODE_TTL:
                raise Unauthenticated("sign in again first")
        now = self.clock.now()
        try:
            d, v = self.pending.get(call, p["uid"])
        except NotFound:
            d, v = {"sent": []}, 0
        sent = [t for t in d["sent"] if t > now - HOUR]
        if len(sent) >= PER_HOUR:
            raise GuardFailed("too many codes were requested; try again in an hour")
        code, salt = f"{secrets.randbelow(1_000_000):06d}", secrets.token_hex(8)
        doc = {"sent": sent + [now], "email": email, "salt": salt, "code_hash": self.authn.token_digest(f"{salt}|{code}"), "attempts": 0,
               "expires_at": now + CODE_TTL, "state": "SENT"}
        (self.pending.update(call, p["uid"], v, doc, "identity.email_change.requested", {"principal_ref": p["uid"]}) if v
         else self.pending.create(call, p["uid"], doc, "identity.email_change.requested", {"principal_ref": p["uid"]}))
        try:                                       # whose address it is stays between the platform and its owner
            self.identity.resolve(call, "EMAIL", email)
            self.notifications.send(call, "account_exists", email, {}, self.recovery._locale(p))
        except NotFound:
            self.notifications.send(call, "email_change_code", email, {"code": code}, self.recovery._locale(p), recipient=p["uid"])
        return {"next": "ENTER_CODE", "expires_at": doc["expires_at"]}

    def confirm(self, call: Call, token: str, code: str) -> dict:
        s, p = self._person(call, token)
        try:
            d, v = self.pending.get(call, p["uid"])
        except NotFound:
            raise GuardFailed("ask for a code first") from None
        if d["state"] != "SENT" or d["attempts"] >= ATTEMPTS or self.clock.now() > d["expires_at"]:
            raise GuardFailed("the code has expired or too many attempts were made; ask for a new one")
        ok = hmac.compare_digest(self.authn.token_digest(f"{d['salt']}|{code}"), d["code_hash"])
        self.pending.update(call, p["uid"], v, {**d, "attempts": d["attempts"] + 1, "state": "USED" if ok else "SENT"},      # one attempt per guess
                            "identity.email_change.confirmed" if ok else "identity.email_change.failed", {"principal_ref": p["uid"]})
        if not ok:
            raise InvalidRequest("that code is not correct")
        self.recovery.move_email(call, p, d["email"], "EMAIL_CODE")
        ended = self.authn.revoke_all_sessions(system_call(call.ctx, "recovery"), p["uid"], "EMAIL_CHANGED", s["uid"])
        return {"email": d["email"], "sessions_ended": ended}
