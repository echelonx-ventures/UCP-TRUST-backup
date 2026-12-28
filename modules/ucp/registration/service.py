"""Customer self-registration (architecture §05.2, §06.2.5, §07.7).

Journey: start (email, password, profile, consent choices) → fraud check → email code → (guardian consent
for minors, per jurisdiction) → COMPLETED: an active PRN.HUM.CUS.CONSUMER with a verified email, a password,
consent records with signed receipts, and birthright access for the "Customers" department.

- Account enumeration: starting with an address that already has an account returns the same response; the
  address owner gets an "account exists" message instead of a code.
- One-time codes are stored as hashes, expire after 10 minutes and allow 5 attempts.
- The password is hashed when captured; no plaintext is kept while the address is being verified.
- The principal is created only at completion, so abandoned journeys do not squat identifiers.
"""
from __future__ import annotations

import hashlib
import secrets
from datetime import date

from ..authentication import factors
from ..core.errors import AlreadyExists, GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import HOUR, MINUTE, new_uid

REG_SM = StateMachine("RegistrationSession", {
    ("STARTED", "verify"): "IN_PROGRESS", ("STARTED", "complete"): "COMPLETED", ("IN_PROGRESS", "complete"): "COMPLETED",
    ("STARTED", "review"): "PENDING_REVIEW", ("PENDING_REVIEW", "approve"): "STARTED",
    ("STARTED", "reject"): "REJECTED", ("IN_PROGRESS", "reject"): "REJECTED", ("PENDING_REVIEW", "reject"): "REJECTED",
    ("STARTED", "abandon"): "ABANDONED", ("IN_PROGRESS", "abandon"): "ABANDONED", ("PENDING_REVIEW", "abandon"): "ABANDONED",
    ("STARTED", "attempt"): "STARTED", ("IN_PROGRESS", "attempt"): "IN_PROGRESS",
})
CODE_TTL, MAX_ATTEMPTS, SESSION_TTL = 10 * MINUTE, 5, 24 * HOUR
DEFAULT_SETTINGS = {"enabled": False, "jurisdiction": None, "consent_template": None, "allowed_domains": [], "department": "Customers"}


def _code() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def _hash(code: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}|{code}".encode()).hexdigest()


def _age(dob: str, today: date) -> int:
    d = date.fromisoformat(dob)
    return today.year - d.year - ((today.month, today.day) < (d.month, d.day))


class RegistrationService:
    def __init__(self, store, identity, authn, consent, fraud, notifications, jurisdiction, relationships, clock, birthright):
        self.identity, self.authn, self.consent, self.fraud = identity, authn, consent, fraud
        self.notifications, self.jurisdiction, self.relationships, self.clock = notifications, jurisdiction, relationships, clock
        self.birthright = birthright                     # fn(call, principal, department) -> granted grants
        self.sessions = Repository(store, "registration_session", clock)
        self.settings_repo = Repository(store, "registration_settings", clock)

    # ---- tenant settings -------------------------------------------------------------------------------
    def settings(self, call: Call) -> dict:
        try:
            return self.settings_repo.get(call, "default")[0]
        except NotFound:
            return dict(DEFAULT_SETTINGS, jurisdiction=self.jurisdiction.default_for(call.ctx.sovereign))

    def configure(self, call: Call, **changes) -> dict:
        unknown = set(changes) - set(DEFAULT_SETTINGS)
        if unknown:
            raise InvalidRequest(f"unknown settings: {sorted(unknown)}")
        doc = {**self.settings(call), **{k: v for k, v in changes.items() if v is not None}}
        self.jurisdiction.profile(doc["jurisdiction"])
        if doc["consent_template"]:
            self.consent.template(call, doc["consent_template"])
        try:
            _, v = self.settings_repo.get(call, "default")
            self.settings_repo.update(call, "default", v, doc, "registration.settings.changed", {"enabled": doc["enabled"]})
        except NotFound:
            self.settings_repo.create(call, "default", doc, "registration.settings.changed", {"enabled": doc["enabled"]})
        return doc

    # ---- journey -------------------------------------------------------------------------------------------
    def start(self, call: Call, email: str, password: str, display_name: str, locale: str = "en", date_of_birth: str | None = None,
              consents: dict | None = None, guardian_email: str | None = None, ip: str | None = None, device_id: str | None = None) -> dict:
        st = self.settings(call)
        if not st["enabled"]:
            raise GuardFailed("self-registration is not enabled for this organization")
        email = (email or "").strip().lower()
        if "@" not in email or email.startswith("@") or email.endswith("@") or len(email) > 254:
            raise InvalidRequest("a valid email address is required")
        if st["allowed_domains"] and email.rsplit("@", 1)[1] not in st["allowed_domains"]:
            raise InvalidRequest("registration with this email domain is not allowed")
        if not display_name or len(display_name) > 128:
            raise InvalidRequest("a display name of up to 128 characters is required")
        problems = self.authn.password_problems(password, email)
        if problems:
            raise InvalidRequest("password " + "; ".join(problems))
        jur = st["jurisdiction"]
        age = None
        if date_of_birth:
            try:
                age = _age(date_of_birth, date.fromtimestamp(self.clock.now() / 1e9))
            except ValueError:
                raise InvalidRequest("date_of_birth must be YYYY-MM-DD") from None
            if age < 0 or age > 130:
                raise InvalidRequest("date_of_birth is not plausible")
        needs_guardian = self.jurisdiction.needs_guardian(jur, age)
        if needs_guardian and not guardian_email:
            raise InvalidRequest(f"registrants under {self.jurisdiction.profile(jur)['guardian_below_age']} need a parent or guardian's email")
        if st["consent_template"]:
            t = self.consent.template(call, st["consent_template"])
            unknown = set(consents or {}) - {p["code"] for p in t["purposes"]}
            if unknown:
                raise InvalidRequest(f"unknown consent purposes: {sorted(unknown)}")
        risk = self.fraud.assess_registration(call, email, ip, device_id)
        now = self.clock.now()
        uid = new_uid("registration", call.ctx.sovereign, call.ctx.tenant, now)
        salt = secrets.token_hex(8)
        code = _code()
        exists = self._email_taken(call, email)
        doc = {"uid": uid, "journey": "CONSUMER_SELF", "channel": "WEB", "locale": locale, "jurisdiction": jur, "email": email,
               "display_name": display_name, "password_verifier": factors.hash_password(password), "date_of_birth": date_of_birth,
               "guardian_email": guardian_email.strip().lower() if needs_guardian else None, "needs_guardian": needs_guardian,
               "consents": consents or {}, "risk": risk, "steps": [{"step": "CAPTURE", "outcome": "OK", "at": now}],
               "code_hash": _hash(code, salt), "salt": salt, "code_expires_at": now + CODE_TTL, "attempts": 0,
               "guardian_code_hash": None, "state": "STARTED", "expires_at": now + SESSION_TTL, "principal": None,
               "duplicate": exists}
        if risk["action"] == "BLOCK":
            doc["state"] = "REJECTED"
            doc["steps"].append({"step": "FRAUD_CHECK", "outcome": "BLOCKED", "at": now})
        elif risk["action"] == "REVIEW":
            doc["state"] = "PENDING_REVIEW"
            doc["steps"].append({"step": "FRAUD_CHECK", "outcome": "REVIEW", "at": now})
        self.sessions.create(call, uid, doc, "registration.started", {"registration_ref": uid, "journey": "CONSUMER_SELF",
                                                                      "risk_action": risk["action"], "jurisdiction": jur})
        if doc["state"] == "STARTED":
            if exists:
                self.notifications.send(call, "account_exists", email, {}, locale)
            else:
                self.notifications.send(call, "verify_email", email, {"code": code}, locale)
        # identical answer whether or not the address is known, and whether or not the fraud check flagged it
        return {"registration": uid, "next": "VERIFY_EMAIL"}

    def _email_taken(self, call: Call, email: str) -> bool:
        try:
            self.identity.resolve(call, "EMAIL", email)
            return True
        except NotFound:
            return False

    def _check_code(self, call: Call, uid: str, code: str, field: str) -> dict:
        doc, _ = self.sessions.get(call, uid)
        now = self.clock.now()
        if doc["state"] not in ("STARTED", "IN_PROGRESS") or now > doc["expires_at"]:
            raise GuardFailed("this registration can no longer be continued; start again")
        if doc["attempts"] >= MAX_ATTEMPTS or now > doc["code_expires_at"] or doc.get(field) is None:
            raise GuardFailed("the code has expired or too many attempts were made; start again")
        if doc["duplicate"] or _hash(str(code), doc["salt"]) != doc[field]:
            self.sessions.transition(call, uid, REG_SM, "attempt", "registration.code.failed",
                                     mutate=lambda d: d.update(attempts=d["attempts"] + 1), payload={"registration_ref": uid})
            raise InvalidRequest("that code is not correct")
        return doc

    def verify_email(self, call: Call, uid: str, code: str) -> dict:
        doc = self._check_code(call, uid, code, "code_hash")
        now = self.clock.now()
        if doc["needs_guardian"]:
            gcode = _code()
            self.sessions.transition(call, uid, REG_SM, "verify", "registration.step_completed",
                                     mutate=lambda d: d.update(code_hash=None, attempts=0, guardian_code_hash=_hash(gcode, d["salt"]),
                                                               code_expires_at=now + CODE_TTL,
                                                               steps=d["steps"] + [{"step": "VERIFY_EMAIL", "outcome": "OK", "at": now}]),
                                     payload={"registration_ref": uid, "step": "VERIFY_EMAIL"})
            self.notifications.send(call, "guardian_consent", doc["guardian_email"], {"name": doc["display_name"], "code": gcode}, doc["locale"])
            return {"registration": uid, "next": "GUARDIAN_CONSENT"}
        return self._complete(call, uid, doc, guardian=None)

    def guardian_consent(self, call: Call, uid: str, code: str, guardian_name: str) -> dict:
        doc = self._check_code(call, uid, code, "guardian_code_hash")
        return self._complete(call, uid, doc, guardian={"email": doc["guardian_email"], "name": guardian_name or "Guardian"})

    def _complete(self, call: Call, uid: str, doc: dict, guardian: dict | None) -> dict:
        sc = system_call(call.ctx, "registration")
        st = self.settings(call)
        try:
            principal = self.identity.create_principal(
                sc, "PRN.HUM.CUS.CONSUMER", doc["display_name"], [{"namespace": "EMAIL", "value": doc["email"]}],
                {k: v for k, v in {"locale": doc["locale"], "jurisdiction": doc["jurisdiction"], "department": st["department"],
                                   "identity_assurance": "IAL1", "date_of_birth": doc["date_of_birth"]}.items() if v is not None},
                verified_by="EMAIL_OTP")
        except AlreadyExists:
            self.sessions.transition(sc, uid, REG_SM, "reject", "registration.rejected", payload={"registration_ref": uid, "reason": "DUPLICATE"})
            raise GuardFailed("this registration can no longer be completed; sign in instead") from None
        self.identity.activate(sc, principal)
        self.authn.enroll_password_verifier(sc, principal, doc["password_verifier"])
        consent_by, relationship = principal, None
        if guardian:
            try:
                g = self.identity.resolve(sc, "EMAIL", guardian["email"])
            except NotFound:
                g = self.identity.create_principal(sc, "PRN.HUM.CUS.CONSUMER", guardian["name"], [{"namespace": "EMAIL", "value": guardian["email"]}],
                                                   {"jurisdiction": doc["jurisdiction"]}, verified_by="EMAIL_OTP")
                self.identity.activate(sc, g)
            relationship = self.relationships.add(sc, "GUARDIAN_OF", g, principal, "EMAIL_OTP")
            consent_by = g
        if st["consent_template"]:
            self.consent.grant(Call(ctx=call.ctx, actor=consent_by), principal, st["consent_template"], doc["consents"], doc["locale"],
                               given_by=consent_by, guardian_relationship=relationship)
        granted = self.birthright(sc, principal, st["department"])
        now = self.clock.now()
        self.sessions.transition(sc, uid, REG_SM, "complete", "registration.completed",
                                 mutate=lambda d: d.update(principal=principal, code_hash=None, guardian_code_hash=None,
                                                           password_verifier=None, steps=d["steps"] + [{"step": "COMPLETE", "outcome": "OK", "at": now}]),
                                 payload={"registration_ref": uid, "principal_ref": principal, "guardian": bool(guardian)},
                                 evidence={"evidence_class": "REGISTRATION", "subject_refs": [uid, principal]})
        return {"registration": uid, "next": "SIGN_IN", "principal": principal, "birthright_grants": granted}

    def review(self, call: Call, uid: str, decision: str) -> dict:
        """A person reviews a registration the fraud check flagged; approving resumes it and sends the code."""
        doc, _ = self.sessions.get(call, uid)
        if decision == "REJECT":
            return self.sessions.transition(call, uid, REG_SM, "reject", "registration.rejected",
                                            payload={"registration_ref": uid, "reason": "FRAUD_REVIEW", "by": call.actor})
        if decision != "APPROVE":
            raise InvalidRequest("decision must be APPROVE or REJECT")
        code = _code()
        now = self.clock.now()
        d = self.sessions.transition(call, uid, REG_SM, "approve", "registration.review_approved",
                                     mutate=lambda d: d.update(code_hash=_hash(code, d["salt"]), code_expires_at=now + CODE_TTL, attempts=0),
                                     payload={"registration_ref": uid, "by": call.actor})
        if not doc["duplicate"]:
            self.notifications.send(call, "verify_email", doc["email"], {"code": code}, doc["locale"])
        return {k: v for k, v in d.items() if k not in ("password_verifier", "code_hash", "guardian_code_hash", "salt")}

    def pending_review(self, call: Call) -> list[dict]:
        return [{k: v for k, v in self.sessions.get(call, u)[0].items() if k not in ("password_verifier", "code_hash", "guardian_code_hash", "salt")}
                for u in self.sessions.find(call, "state", "PENDING_REVIEW")]
