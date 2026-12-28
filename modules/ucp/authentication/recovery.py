"""Account recovery (architecture §05.3, §07.3): for people who forgot their password or lost everything they sign in with.

Password reset, by the person
- A link with a random single-use token goes to the account's verified email. The answer to the request is the same, and takes
  the same time, whether or not the address has an account.
- The link replaces the password only. If the account has a working authenticator app, its code is needed as well; an account
  whose second factor is a passkey or device key signs in with that and changes the password from there. So control of the
  mailbox alone never defeats a second factor.
- Afterwards every session has ended, other links are void, and the person is told by email.

Sign-in reset, by an administrator (lost phone, expired enrollment code)
- Every sign-in method, session and earlier enrollment code of the person stops working, and a new enrollment code goes to
  their verified email. The administrator never sees the code, so a reset does not let them sign in as that person.
- Resetting another administrator needs a second administrator, unless that one never set up a sign-in (there is nothing to
  take over; it is a new invitation). Nobody resets themselves.
- If the email cannot be handed to the mail server, nothing changes.
- For someone who lost their mailbox, the reset also moves the account to a new address. That always needs two administrators,
  since whoever reads the new mailbox gets in, and the old address is told.
- The platform operator can reset a tenant's root administrators, for a tenant whose administrators are all locked out.
"""
from __future__ import annotations

import secrets
from urllib.parse import urlencode

from ..core.errors import ConflictVersion, GuardFailed, IllegalTransition, InvalidRequest, NotFound, StepUpRequired
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import HOUR, MINUTE, new_uid
from . import factors

LINK_TTL, LINKS_PER_HOUR, LINK_ATTEMPTS, CODE_TTL = 30 * MINUTE, 5, 5, 24 * HOUR
RESET_SM = StateMachine("SignInReset", {("PENDING_APPROVAL", "approve"): "DONE", ("PENDING_APPROVAL", "reject"): "REJECTED"})
INVALID_LINK = "this link has expired or was already used; ask for a new one"


class RecoveryService:
    def __init__(self, store, authn, identity, notifications, clock, origin: str, is_administrator, root_admins):
        self.authn, self.identity, self.notifications, self.clock, self.origin = authn, identity, notifications, clock, origin.rstrip("/")
        self.is_administrator = is_administrator          # fn(call, principal) -> bool
        self.root_admins = root_admins                    # fn(ctx) -> [principal]
        self.links = Repository(store, "password_reset", clock)
        self.resets = Repository(store, "sign_in_reset", clock)

    def _link(self, page: str, call: Call, code: str) -> str:
        """The code sits in the fragment, which browsers send neither to servers nor in Referer headers."""
        return f"{self.origin}/ui/#{page}?{urlencode({'tenant': call.ctx.tenant, 'code': code})}"

    @staticmethod
    def _email(p: dict) -> str | None:
        return next((i["value"] for i in p["identifiers"] if i["namespace"] == "EMAIL" and i["verification"]["status"] == "VERIFIED"), None)

    def _locale(self, p: dict) -> str:
        return self.identity.attr(p, "locale") or "en"

    # ---- password reset ------------------------------------------------------------------------------------------
    def start(self, call: Call, email: str) -> bool:
        """Sends a link if the address belongs to a person with a password. The result is for logs and tests; callers must
        not tell the requester."""
        try:
            p = self.identity.get(call, self.identity.resolve(call, "EMAIL", email))
        except NotFound:
            return False
        address = self._email(p)
        if not p["principal_type"].startswith("PRN.HUM.") or p["state"] not in ("ACTIVE", "LOCKED") or address is None \
                or not self.authn._active(call, p["uid"], "PASSWORD"):
            return False
        now = self.clock.now()
        recent = [u for u in self.links.find(call, "principal", p["uid"]) if self.links.get(call, u)[0]["issued_at"] > now - HOUR]
        if len(recent) >= LINKS_PER_HOUR:              # bounds the mail someone else can cause; the links already sent still work
            return False
        code = secrets.token_urlsafe(32)
        self.links.create(call, self.authn.token_digest(code), {"principal": p["uid"], "issued_at": now, "expires_at": now + LINK_TTL,
                                                                "attempts": 0, "state": "ISSUED"},
                          "authn.password_reset.requested", {"principal_ref": p["uid"]})
        self.notifications.send(call, "password_reset", address, {"link": self._link("recover", call, code)}, self._locale(p), recipient=p["uid"])
        return True

    def confirm(self, call: Call, code: str, password: str, totp: str | None = None) -> dict:
        key = self.authn.token_digest(code)
        try:
            d, v = self.links.get(call, key)
        except NotFound:
            raise GuardFailed(INVALID_LINK) from None
        if d["state"] != "ISSUED" or self.clock.now() > d["expires_at"] or d["attempts"] >= LINK_ATTEMPTS:
            raise GuardFailed(INVALID_LINK)
        uid = d["principal"]
        p = self.identity.get(call, uid)
        if p["state"] not in ("ACTIVE", "LOCKED"):
            raise GuardFailed(INVALID_LINK)
        problems = self.authn.password_problems(password, self._email(p))
        if problems:
            raise InvalidRequest("password " + "; ".join(problems))
        strong = self.authn.working_second_factors(call, uid)
        if "TOTP" in strong:
            if not totp:
                raise StepUpRequired("enter the code from your authenticator app as well", methods=["TOTP"])
            d["attempts"] += 1                            # counted before checking, against the version read: guesses cannot share one
            v = self.links.update(call, key, v, d, "authn.password_reset.attempted", {"principal_ref": uid})
            if not self.authn._verify_totp(call, uid, totp):
                raise InvalidRequest("that authenticator code is not correct")
        elif strong:
            raise GuardFailed("this account has a passkey or device key: sign in with it, then change your password on the Account page")
        d["state"] = "USED"
        self.links.update(call, key, v, d, "authn.password_reset.used", {"principal_ref": uid})        # one winner
        sc = system_call(call.ctx, "recovery")
        for other in self.links.find(sc, "principal", uid):
            o, ov = self.links.get(sc, other)
            if o["state"] == "ISSUED":
                try:
                    self.links.update(sc, other, ov, {**o, "state": "VOID"}, "authn.password_reset.voided", {"principal_ref": uid})
                except ConflictVersion:
                    pass                                  # someone used it at this moment; it changes the password as its holder asked
        if p["state"] == "LOCKED":
            self.identity.unlock(sc, uid, "PASSWORD_RESET")
        self.authn.reopen(sc, uid)                        # the owner is back; the guesses were at the old password
        self.authn.replace_password(sc, uid, password)
        ended = self.authn.revoke_all_sessions(sc, uid, "PASSWORD_RESET")
        self.notifications.send(sc, "password_changed", self._email(p), {}, self._locale(p), recipient=uid)
        return {"next": "SIGN_IN", "sessions_ended": ended}

    # ---- sign-in reset ---------------------------------------------------------------------------------------------
    def _target(self, call: Call, principal: str) -> dict:
        p = self.identity.get(call, principal)
        if not p["principal_type"].startswith("PRN.HUM."):
            raise GuardFailed("only a person's sign-in can be reset")
        if p["state"] not in ("ACTIVE", "LOCKED"):
            raise GuardFailed(f"the account is {p['state'].lower()}")
        if self._email(p) is None:
            raise GuardFailed("the person has no verified email address to send a new enrollment code to")
        return p

    def move_email(self, call: Call, p: dict, email: str, method: str) -> None:
        """Changes the address, makes links that went to the old one useless and tells its owner."""
        sc = system_call(call.ctx, "recovery")
        old = self.identity.change_email(sc, p["uid"], email, method)
        self._void_links(sc, p["uid"])
        self.notifications.send(sc, "email_changed", old, {}, self._locale(p), recipient=p["uid"])

    def _void_links(self, sc: Call, uid: str) -> None:
        for u in self.links.find(sc, "principal", uid):
            d, v = self.links.get(sc, u)
            if d["state"] == "ISSUED":
                self.links.update(sc, u, v, {**d, "state": "VOID"}, "authn.password_reset.voided", {"principal_ref": uid})

    def _free(self, call: Call, email: str) -> None:
        try:
            self.identity.resolve(call, "EMAIL", email)
        except NotFound:
            return
        raise GuardFailed("another account already has this address")

    def request(self, call: Call, principal: str, reason: str, new_email: str | None = None) -> dict:
        if not reason:
            raise InvalidRequest("a reason is required")
        if principal == call.actor:
            raise GuardFailed("ask another administrator to reset your sign-in")
        p = self._target(call, principal)
        if new_email:
            self._free(call, new_email)
        return self._open(call, p, reason, bool(new_email) or self.is_administrator(call, principal) and bool(self.authn._active(call, principal)), new_email)

    def operator_reset(self, call: Call, email: str, reason: str, new_email: str | None = None) -> dict:
        """call: TenancyService.operator_call. For root administrators only; they reset everyone else."""
        if not reason:
            raise InvalidRequest("a reason is required")
        p = self._target(call, self.identity.resolve(call, "EMAIL", email))
        if p["uid"] not in self.root_admins(call.ctx):
            raise GuardFailed("the operator resets root administrators only; they can reset everyone else in the tenant")
        if new_email:
            self._free(call, new_email)
        return self._open(call, p, reason, False, new_email)

    def _open(self, call: Call, p: dict, reason: str, needs_approval: bool, new_email: str | None) -> dict:
        uid = new_uid("sign_in_reset", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "principal": p["uid"], "name": p["display_name"], "reason": reason, "new_email": new_email, "requested_by": call.actor,
               "requested_at": self.clock.now(), "approved_by": None, "state": "PENDING_APPROVAL" if needs_approval else "DONE"}
        if not needs_approval:
            self._issue(call, p, new_email)
        self.resets.create(call, uid, doc, "authn.sign_in_reset." + ("requested" if needs_approval else "done"),
                           {"reset_ref": uid, "principal_ref": p["uid"]},
                           evidence={"evidence_class": "ADMIN_CHANGE", "subject_refs": [uid, p["uid"]]})
        return doc

    def pending(self, call: Call) -> list[dict]:
        return [self.resets.get(call, u)[0] for u in self.resets.find(call, "state", "PENDING_APPROVAL")]

    def approve(self, call: Call, uid: str) -> dict:
        d, _ = self.resets.get(call, uid)
        if d["state"] != "PENDING_APPROVAL":
            raise IllegalTransition(f"the reset is {d['state']}")
        if call.actor in (d["requested_by"], d["principal"]):
            raise GuardFailed("this reset needs a second administrator who is not the person concerned")
        self._issue(call, self._target(call, d["principal"]), d.get("new_email"))
        return self.resets.transition(call, uid, RESET_SM, "approve", "authn.sign_in_reset.done", mutate=lambda x: x.update(approved_by=call.actor),
                                      payload={"reset_ref": uid, "principal_ref": d["principal"]},
                                      evidence={"evidence_class": "ADMIN_CHANGE", "subject_refs": [uid, d["principal"]]})

    def reject(self, call: Call, uid: str) -> dict:
        d, _ = self.resets.get(call, uid)
        return self.resets.transition(call, uid, RESET_SM, "reject", "authn.sign_in_reset.rejected", mutate=lambda x: x.update(rejected_by=call.actor),
                                      payload={"reset_ref": uid, "principal_ref": d["principal"]})

    def _issue(self, call: Call, p: dict, new_email: str | None = None) -> None:
        uid, sc = p["uid"], system_call(call.ctx, "recovery")
        old_email = self.identity.change_email(sc, uid, new_email, "ADMINISTRATORS") if new_email else None
        old_codes = self.authn.open_enrollments(sc, uid)
        if p["state"] == "LOCKED":
            self.identity.unlock(sc, uid, "SIGN_IN_RESET")
        self.authn.reopen(sc, uid)
        code = self.authn.issue_enrollment(sc, uid, CODE_TTL)
        sent = self.notifications.send(sc, "sign_in_reset", new_email or self._email(p), {"code": code, "link": self._link("enroll", call, code)},
                                       self._locale(p), recipient=uid)
        # First make sure the way back in is on its way; only then close the old ones.
        if not self.notifications.handed_over(sc, sent):
            self.authn.void_enrollments(sc, self.authn.open_enrollments(sc, uid) - old_codes)
            if old_email:
                self.identity.change_email(sc, uid, old_email, "RESTORED")
            raise GuardFailed("the email with the new code could not be sent, so nothing was changed; check the email settings and try again")
        self.authn.void_enrollments(sc, old_codes)
        self.authn.revoke_all_authenticators(sc, uid, "SIGN_IN_RESET")
        self.authn.revoke_all_sessions(sc, uid, "SIGN_IN_RESET")
        self._void_links(sc, uid)
        if old_email:
            self.notifications.send(sc, "email_changed", old_email, {}, self._locale(p), recipient=uid)
