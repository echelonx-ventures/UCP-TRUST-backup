"""Authentication domain (architecture §05.3, §06.2, §07.3–07.6): authenticators, enrollment,
login, step-up, sessions, lockout and machine clients.

Assurance mapping used by this slice:
  password only                        -> AAL1
  password + TOTP                      -> AAL2
  device key (origin-bound challenge)  -> AAL2, phishing-resistant
Hardware-attested keys (AAL3) need an attestation verifier adapter and are out of this slice.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets

from ucp_kernel.crypto import ed25519

from ..core.errors import AlreadyExists, ConflictVersion, GuardFailed, IllegalTransition, InvalidRequest, NotFound, StepUpRequired, Unauthenticated
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import MINUTE, HOUR, SECOND, canonical_json, new_uid
from . import factors

AUTHENTICATOR_SM = StateMachine("Authenticator", {
    ("ACTIVE", "suspend"): "SUSPENDED", ("SUSPENDED", "resume"): "ACTIVE",
    ("ACTIVE", "revoke"): "REVOKED", ("SUSPENDED", "revoke"): "REVOKED", ("ACTIVE", "compromise"): "COMPROMISED",
})
SESSION_SM = StateMachine("Session", {
    ("ACTIVE", "step_up"): "ACTIVE", ("ACTIVE", "touch"): "ACTIVE",
    ("ACTIVE", "revoke"): "REVOKED", ("ACTIVE", "expire"): "EXPIRED",
})
AAL_RANK = {"AAL1": 1, "AAL2": 2, "AAL3": 3}
FACTOR_CODE_TTL, FACTOR_CODE_ATTEMPTS, FACTOR_CODES_PER_HOUR = 10 * MINUTE, 5, 5
LOCKOUT_THRESHOLD, LOCKOUT_WINDOW, LOCKOUT_DURATION = 5, 15 * MINUTE, 15 * MINUTE
# Wrong guesses are counted per lane, and a full lane stops only itself. Nobody can shut a person out by guessing at their
# account: sessions go on, a browser they signed in with before has its own lane, and passkeys, device keys and outside
# sign-in services cannot be guessed, so they have none.
STRANGERS, CODES, LANES_KEPT = "strangers", "codes", 50


def _h(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class AuthenticationService:
    def __init__(self, store, kms, identity, clock, tenant_keys, rp_origin: str,
                 idle_timeout=15 * MINUTE, absolute_timeout=12 * HOUR):
        self.kms = kms
        self.identity = identity
        self.clock = clock
        self.tenant_keys = tenant_keys            # ctx -> {"data": key_ref, ...}
        self.rp_origin = rp_origin
        self.idle_timeout = idle_timeout
        self.absolute_timeout = absolute_timeout
        self.authenticators = Repository(store, "authenticator", clock)
        self.enrollments = Repository(store, "enrollment", clock)
        self.sessions = Repository(store, "session", clock)
        self.tokens = Repository(store, "session_token", clock)
        self.txns = Repository(store, "authn_txn", clock)
        self.profiles = Repository(store, "authn_profile", clock)
        self.clients = Repository(store, "client", clock)
        self.factor_codes = Repository(store, "factor_code", clock)
        self.notifications = None                 # set by the container: sends the code that lets a customer add a second factor
        self.leaked = None                        # set by the container: fn(password) -> is it in a known leak (a service set up on screen)
        self.failure_observers: list = []         # fraud detection subscribes: fn(ctx, ip, username)
        self.session_observers: list = []         # fn(call, principal, aal): e.g. a sign-in answers a life-event claim

    # ---- enrollment ------------------------------------------------------------------------
    def issue_enrollment(self, call: Call, principal: str, ttl_ns: int = 24 * HOUR, except_methods: tuple = ()) -> str:
        p = self.identity.get(call, principal)
        if p["state"] not in ("ACTIVE", "PENDING"):
            raise GuardFailed("principal is not active")
        code = secrets.token_urlsafe(24)
        self.enrollments.create(call, _h(code), {"principal": principal, "expires_at": self.clock.now() + ttl_ns, "used": list(except_methods),
                                                 "state": "ACTIVE"}, "authn.enrollment.issued", {"principal_ref": principal})
        return code

    token_digest = staticmethod(_h)

    def open_enrollments(self, call: Call, principal: str) -> set[str]:
        return {k for k in self.enrollments.find(call, "principal", principal) if self.enrollments.get(call, k)[0]["state"] == "ACTIVE"}

    def void_enrollments(self, call: Call, keys: set[str]) -> None:
        for k in keys:
            doc, v = self.enrollments.get(call, k)
            self.enrollments.update(call, k, v, {**doc, "state": "VOID"}, "authn.enrollment.voided", {"principal_ref": doc["principal"]})

    def _enrollment_principal(self, call: Call, code: str, method: str) -> str:
        try:
            doc, v = self.enrollments.get(call, _h(code))
        except NotFound:
            raise Unauthenticated("invalid or expired enrollment code") from None
        if doc["state"] != "ACTIVE" or doc["expires_at"] < self.clock.now() or method in doc["used"]:
            raise Unauthenticated("invalid or expired enrollment code")
        doc["used"].append(method)
        self.enrollments.update(call, _h(code), v, doc, "authn.enrollment.used", {"method": method, "principal_ref": doc["principal"]})
        return doc["principal"]

    def _authorize_enrollment(self, call: Call, method: str, enrollment_code: str | None, session_token: str | None) -> str:
        if enrollment_code:
            return self._enrollment_principal(call, enrollment_code, method)
        if session_token:
            s = self.validate(call, session_token)
            if AAL_RANK[s["aal"]] < 2:
                raise StepUpRequired("adding an authenticator requires an AAL2 session", required_aal="AAL2")
            return s["principal"]
        raise Unauthenticated("an enrollment code or an AAL2 session is required")

    # ---- a customer's first second factor ----------------------------------------------------
    # Adding an authenticator needs a two-factor session, which a self-registered customer (password only) can never have.
    # They prove control of their verified email address instead, on top of the password session: a stolen password alone
    # must not be enough to enroll a second factor. Workforce accounts keep using an administrator's enrollment code.
    def working_second_factors(self, call: Call, principal: str) -> set[str]:
        """An authenticator app that never produced a code was not finished setting up, so it does not count."""
        return {a["method"] for a in self._active(call, principal)
                if a["method"] in ("DEVICE_KEY", "PASSKEY") or (a["method"] == "TOTP" and a["material"]["last_step"] is not None)}

    def _first_factor_subject(self, call: Call, token: str) -> tuple[str, str]:
        s = self.validate(call, token)
        p = self.identity.get(call, s["principal"])
        if not p["principal_type"].startswith("PRN.HUM.CUS."):
            raise GuardFailed("ask your administrator for an enrollment code")
        if self.working_second_factors(call, p["uid"]):
            raise StepUpRequired("confirm with the second factor you already have", required_aal="AAL2")
        email = next((i["value"] for i in p["identifiers"] if i["namespace"] == "EMAIL" and i["verification"]["status"] == "VERIFIED"), None)
        if email is None:
            raise GuardFailed("the account has no verified email address")
        return p["uid"], email

    def send_factor_code(self, call: Call, token: str) -> dict:
        principal, email = self._first_factor_subject(call, token)
        now = self.clock.now()
        try:
            doc, v = self.factor_codes.get(call, principal)
        except NotFound:
            doc, v = {"uid": principal, "sent": []}, 0
        sent = [t for t in doc["sent"] if t > now - HOUR]
        if len(sent) >= FACTOR_CODES_PER_HOUR:               # also bounds guessing: attempts per code × codes per hour
            raise GuardFailed("too many codes were requested; try again in an hour")
        code, salt = f"{secrets.randbelow(1_000_000):06d}", secrets.token_hex(8)
        doc.update(sent=sent + [now], salt=salt, code_hash=_h(f"{salt}|{code}"), attempts=0, expires_at=now + FACTOR_CODE_TTL, state="SENT")
        if v:
            self.factor_codes.update(call, principal, v, doc, "authn.factor_code.sent", {"principal_ref": principal})
        else:
            self.factor_codes.create(call, principal, doc, "authn.factor_code.sent", {"principal_ref": principal})
        self.notifications.send(call, "add_second_factor", email, {"code": code},
                                self.identity.attr(self.identity.get(call, principal), "locale") or "en", recipient=principal)
        return {"sent": True, "expires_at": doc["expires_at"]}

    def confirm_factor_code(self, call: Call, token: str, code: str) -> dict:
        """Exchanges the emailed code for a short-lived enrollment code that adds second factors but never a password."""
        principal, _ = self._first_factor_subject(call, token)
        try:
            doc, v = self.factor_codes.get(call, principal)
        except NotFound:
            raise GuardFailed("ask for a code first") from None
        if doc["state"] != "SENT" or doc["attempts"] >= FACTOR_CODE_ATTEMPTS or self.clock.now() > doc["expires_at"]:
            raise GuardFailed("the code has expired or too many attempts were made; ask for a new one")
        ok = hmac.compare_digest(_h(f"{doc['salt']}|{code}"), doc["code_hash"])
        doc["attempts"] += 1
        if ok:
            doc["state"] = "USED"
        # saved before answering, against the version read: guesses sent at the same time cannot share one attempt
        self.factor_codes.update(call, principal, v, doc, "authn.factor_code.used" if ok else "authn.factor_code.failed", {"principal_ref": principal})
        if not ok:
            raise InvalidRequest("that code is not correct")
        for a in self._active(call, principal, "TOTP"):       # left over from an attempt that was never finished
            self.authenticators.transition(call, a["uid"], AUTHENTICATOR_SM, "revoke", "authn.authenticator.revoked", payload={"reason": "NOT_CONFIRMED"})
        return {"enrollment_code": self.issue_enrollment(call, principal, FACTOR_CODE_TTL, except_methods=("PASSWORD",))}

    def _add(self, call: Call, principal: str, method: str, tier: str, material: dict, **more) -> str:
        if self.identity.get(call, principal)["state"] != "ACTIVE":
            raise GuardFailed("principal is not active")
        uid = new_uid("authenticator", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        self.authenticators.create(call, uid, {"uid": uid, "principal": principal, "method": method, "tier": tier, "state": "ACTIVE",
                                               "material": material, "created_at": self.clock.now(), "last_used_at": None, **more},
                                   "authn.authenticator.enrolled", {"authenticator_ref": uid, "principal_ref": principal,
                                                                    "method": method, "tier": tier})
        return uid

    def enroll_password_verifier(self, call: Call, principal: str, verifier: str) -> str:
        """Enrolls a password from a verifier hashed earlier (self-registration hashes at capture, so the
        plaintext is never held while the email address is being verified)."""
        return self._add(call, principal, "PASSWORD", "STANDARD", {"verifier": verifier})

    def _login_email(self, call: Call, principal: str) -> str | None:
        return next((i["value"] for i in self.identity.get(call, principal)["identifiers"] if i["namespace"] == "EMAIL"), None)

    def password_problems(self, password: str, email: str | None = None) -> list[str]:
        """The rules for a new password, with the check against known leaks where the operator set one up."""
        problems = factors.password_problems(password, email)
        if not problems and self.leaked and self.leaked(password):
            problems.append("has appeared in a data leak, so attackers try it; choose another one")
        return problems

    def enroll_password(self, call: Call, password: str, enrollment_code: str | None = None, session_token: str | None = None) -> str:
        problems = factors.password_problems(password)              # before the code counts as used
        if not problems and enrollment_code:
            try:
                email = self._login_email(call, self.enrollments.get(call, _h(enrollment_code))[0]["principal"])
                problems = self.password_problems(password, email)
            except NotFound:
                pass                                                 # refused below
        if problems:
            raise InvalidRequest("password " + "; ".join(problems))
        principal = self._authorize_enrollment(call, "PASSWORD", enrollment_code, session_token)
        email = self._login_email(call, principal)
        problems = factors.password_problems(password, email) if enrollment_code else self.password_problems(password, email)
        if problems:
            raise InvalidRequest("password " + "; ".join(problems))
        had = bool(self._active(call, principal, "PASSWORD"))
        uid = self.replace_password(call, principal, password)
        if had:                                      # whoever knew the old one is signed out; the session making the change stays
            keep = self.validate(call, session_token)["uid"] if session_token and not enrollment_code else None
            self.revoke_all_sessions(system_call(call.ctx, "authentication"), principal, "PASSWORD_CHANGED", keep)
        return uid

    def replace_password(self, call: Call, principal: str, password: str) -> str:
        """The caller has checked the password's quality and the right to change it."""
        for a in self._active(call, principal, "PASSWORD"):
            self.authenticators.transition(call, a["uid"], AUTHENTICATOR_SM, "revoke", "authn.authenticator.revoked",
                                           payload={"reason": "REPLACED"})
        return self._add(call, principal, "PASSWORD", "STANDARD", {"verifier": factors.hash_password(password)})

    def enroll_totp(self, call: Call, enrollment_code: str | None = None, session_token: str | None = None) -> tuple[str, str]:
        principal = self._authorize_enrollment(call, "TOTP", enrollment_code, session_token)
        raw, b32 = factors.new_totp_secret()
        sealed = self.kms.encrypt(call.ctx, self.tenant_keys(call.ctx)["data"], raw, principal.encode())
        uid = self._add(call, principal, "TOTP", "STANDARD", {"sealed_secret": sealed.hex(), "last_step": None})
        return uid, b32

    def enroll_device_key(self, call: Call, public_key_hex: str, label: str, enrollment_code: str | None = None,
                          session_token: str | None = None) -> str:
        principal = self._authorize_enrollment(call, "DEVICE_KEY", enrollment_code, session_token)
        try:
            pk = bytes.fromhex(public_key_hex)
        except (ValueError, TypeError):
            raise InvalidRequest("device public key must be hex") from None
        if len(pk) != 32:
            raise InvalidRequest("device public key must be a 32-byte Ed25519 key")
        return self._add(call, principal, "DEVICE_KEY", "PHISHING_RESISTANT", {"public_key": pk.hex(), "label": label[:64]})

    def _active(self, call: Call, principal: str, method: str | None = None) -> list[dict]:
        out = []
        for uid in self.authenticators.find(call, "principal", principal):
            d = self.authenticators.get(call, uid)[0]
            if d["state"] == "ACTIVE" and (method is None or d["method"] == method):
                out.append(d)
        return out

    def list_authenticators(self, call: Call, principal: str) -> list[dict]:
        return [{k: v for k, v in d.items() if k not in ("material", "external_key")} for d in self._active(call, principal)]

    def revoke_all_authenticators(self, call: Call, principal: str, reason: str) -> int:
        n = 0
        for a in self._active(call, principal):
            self.authenticators.transition(call, a["uid"], AUTHENTICATOR_SM, "revoke", "authn.authenticator.revoked", payload={"reason": reason})
            n += 1
        return n

    # ---- login -------------------------------------------------------------------------------
    def _principal_for_login(self, call: Call, username: str) -> dict | None:
        for ns in ("EMAIL", "EMPLOYEE_NO"):
            try:
                return self.identity.get(call, self.identity.resolve(call, ns, username))
            except (NotFound, InvalidRequest):
                continue
        return None

    def _check_state(self, call: Call, p: dict) -> dict:
        if p["state"] == "LOCKED":                   # by an earlier release, which locked the whole account
            return self.identity.unlock(call, p["uid"], "LOCKOUT_EXPIRED")
        if p["state"] != "ACTIVE":
            raise Unauthenticated("invalid credentials")
        return p

    def _profile(self, call: Call, principal: str) -> tuple[dict, int]:
        try:
            return self.profiles.get(call, principal)
        except NotFound:
            try:
                self.profiles.create(call, principal, {"failures": [], "logins": [], "devices": {}, "last_login_at": None},
                                     "authn.profile.created", {"principal_ref": principal})
            except AlreadyExists:                    # two first attempts at once
                pass
            return self.profiles.get(call, principal)

    @staticmethod
    def _password_lane(prof: dict, device_id: str | None) -> str:
        """Its own lane for a browser that signed in before. Its ID is random and only that browser sends it."""
        return "known:" + _h(device_id)[:32] if device_id and device_id in prof["devices"] else STRANGERS

    def lane_of(self, call: Call, username: str, device_id: str | None) -> str:
        p = self._principal_for_login(call, username) if device_id else None
        try:
            return self._password_lane(self.profiles.get(call, p["uid"])[0], device_id) if p else STRANGERS
        except NotFound:
            return STRANGERS

    def _need_open_lane(self, prof: dict, lane: str) -> None:
        if prof.get("lanes", {}).get(lane, {}).get("closed_until", 0) > self.clock.now():
            raise Unauthenticated("account temporarily locked")

    def _record_failure(self, call: Call, p: dict, method: str, lane: str | None = None):
        """Without a lane the attempt is only recorded: a signature cannot be guessed."""
        now = self.clock.now()
        for _ in range(20):
            prof, v = self._profile(call, p["uid"])
            prof["failures"] = [t for t in prof["failures"] if t > now - LOCKOUT_WINDOW][-50:] + [now]
            closed = False
            if lane:
                lanes = {k: x for k, x in prof.get("lanes", {}).items() if x["closed_until"] > now or any(t > now - LOCKOUT_WINDOW for t in x["at"])}
                mine = lanes.setdefault(lane, {"at": [], "closed_until": 0})
                mine["at"] = [t for t in mine["at"] if t > now - LOCKOUT_WINDOW] + [now]
                if len(mine["at"]) >= LOCKOUT_THRESHOLD:
                    mine.update(at=[], closed_until=now + LOCKOUT_DURATION)
                    closed = True
                prof["lanes"] = dict(list(lanes.items())[-LANES_KEPT:])
            try:
                self.profiles.update(call, p["uid"], v, prof, "authn.attempt.failed",
                                     {"principal_ref": p["uid"], "method": method, "recent_failures": len(prof["failures"]), "guessing_stopped": closed},
                                     evidence={"evidence_class": "AUTHENTICATION", "outcome": "FAILED"})
                return
            except ConflictVersion:
                continue
        raise ConflictVersion("too many attempts at once; try again")     # never answer an attempt that was not counted

    def reopen(self, call: Call, principal: str) -> None:
        """The owner is back (password or sign-in reset): earlier guesses no longer count."""
        for _ in range(5):
            prof, v = self._profile(call, principal)
            if not prof.get("lanes"):
                return
            try:
                self.profiles.update(call, principal, v, {**prof, "lanes": {}, "failures": []}, "authn.attempts.forgotten", {"principal_ref": principal})
                return
            except ConflictVersion:
                continue

    def _record_success(self, call: Call, principal: str, device_id: str | None, ip: str | None, method: str, aal: str):
        now = self.clock.now()
        for _ in range(5):
            prof, v = self._profile(call, principal)
            how = (now // 1_000_000_000 // 3600 + 72) % 168          # hour of week (epoch started on a Thursday)
            prof["logins"] = (prof["logins"] + [{"at": now, "device_id": device_id, "ip": ip, "hour_of_week": how}])[-200:]
            if device_id and device_id not in prof["devices"]:
                prof["devices"][device_id] = now
            prof["failures"] = []
            # A correct password reopens the password lanes, a correct code also the lane of the codes: whoever knows only the
            # password must not get fresh guesses at the code by signing in again.
            if method == "PASSWORD" and prof.get("lanes"):
                prof["lanes"] = {k: x for k, x in prof["lanes"].items() if k == CODES and aal == "AAL1"}
            prof["previous_login_at"] = prof.get("last_login_at")
            prof["last_login_at"] = now
            try:
                self.profiles.update(call, principal, v, prof, "authn.attempt.succeeded",
                                     {"principal_ref": principal, "method": method, "aal": aal},
                                     evidence={"evidence_class": "AUTHENTICATION", "outcome": "SUCCEEDED"})
                return
            except ConflictVersion:
                continue

    def _observe_failure(self, call: Call, ip: str | None, username: str) -> None:
        for fn in self.failure_observers:
            fn(call.ctx, ip, username)

    def login_password(self, call: Call, username: str, password: str, totp_code: str | None = None,
                       device_id: str | None = None, ip: str | None = None) -> dict:
        p = self._principal_for_login(call, username)
        if p is None:
            factors.burn_password_check(password)
            self._observe_failure(call, ip, username)
            raise Unauthenticated("invalid credentials")
        p = self._check_state(call, p)
        prof = self._profile(call, p["uid"])[0]
        lane = self._password_lane(prof, device_id)
        self._need_open_lane(prof, lane)
        pw = self._active(call, p["uid"], "PASSWORD")
        if not pw or not factors.verify_password(password, pw[0]["material"]["verifier"]):
            if not pw:
                factors.burn_password_check(password)
            self._record_failure(call, p, "PASSWORD", lane)
            self._observe_failure(call, ip, username)
            raise Unauthenticated("invalid credentials")
        aal, amr = "AAL1", ["pwd"]
        if totp_code:
            self._need_open_lane(prof, CODES)
            if not self._verify_totp(call, p["uid"], totp_code):
                self._record_failure(call, p, "TOTP", CODES)
                raise Unauthenticated("invalid credentials")
            aal, amr = "AAL2", ["pwd", "otp"]
        self._record_success(call, p["uid"], device_id, ip, "PASSWORD", aal)
        return self._new_session(call, p["uid"], aal, amr, False, device_id, ip)

    def _verify_totp(self, call: Call, principal: str, code: str) -> bool:
        for a in self._active(call, principal, "TOTP"):
            raw = self.kms.decrypt(call.ctx, self.tenant_keys(call.ctx)["data"], bytes.fromhex(a["material"]["sealed_secret"]), principal.encode())
            step = factors.totp_verify(raw, code, self.clock.now(), a["material"]["last_step"])
            if step is not None:
                def mark(d, s=step):
                    d["material"]["last_step"] = s
                    d["last_used_at"] = self.clock.now()
                self.authenticators.transition(call, a["uid"], StateMachine("Authenticator", {("ACTIVE", "use"): "ACTIVE"}),
                                               "use", "authn.authenticator.used", mutate=mark, payload={"method": "TOTP"})
                return True
        return False

    def begin_device_challenge(self, call: Call, username: str) -> dict:
        p = self._principal_for_login(call, username)
        challenge = secrets.token_bytes(32)
        txn = new_uid("authn_txn", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        # Unknown users get an indistinguishable challenge that can never verify.
        self.txns.create(call, txn, {"principal": p["uid"] if p else None, "challenge": challenge.hex(), "state": "CHALLENGED",
                                     "expires_at": self.clock.now() + 2 * MINUTE}, "authn.attempt.challenged",
                         {"method": "DEVICE_KEY"})
        return {"txn_id": txn, "challenge": challenge.hex(), "origin": self.rp_origin}

    @staticmethod
    def device_message(txn_id: str, challenge_hex: str, origin: str) -> bytes:
        return canonical_json({"txn": txn_id, "challenge": challenge_hex, "origin": origin}).encode()

    def _consume_device_txn(self, call: Call, txn_id: str, signature_hex: str, origin: str) -> str:
        try:
            t, v = self.txns.get(call, txn_id)
        except NotFound:
            raise Unauthenticated("invalid credentials") from None
        if t["state"] != "CHALLENGED" or t["expires_at"] < self.clock.now():
            raise Unauthenticated("challenge expired")
        t["state"] = "USED"
        self.txns.update(call, txn_id, v, t, "authn.attempt.challenge_used", {})
        if t["principal"] is None:
            raise Unauthenticated("invalid credentials")
        if origin != self.rp_origin:
            raise Unauthenticated("origin mismatch (possible phishing)")
        msg = self.device_message(txn_id, t["challenge"], origin)
        try:
            sig = bytes.fromhex(signature_hex)
        except ValueError:
            raise Unauthenticated("invalid credentials") from None
        for a in self._active(call, t["principal"], "DEVICE_KEY"):
            if ed25519.verify(bytes.fromhex(a["material"]["public_key"]), msg, sig):
                return t["principal"]
        p = self.identity.get(call, t["principal"])
        self._record_failure(call, p, "DEVICE_KEY")
        raise Unauthenticated("invalid credentials")

    def login_device_key(self, call: Call, txn_id: str, signature_hex: str, origin: str,
                         device_id: str | None = None, ip: str | None = None) -> dict:
        principal = self._consume_device_txn(call, txn_id, signature_hex, origin)
        p = self._check_state(call, self.identity.get(call, principal))
        self._record_success(call, p["uid"], device_id, ip, "DEVICE_KEY", "AAL2")
        return self._new_session(call, p["uid"], "AAL2", ["hwk"], True, device_id, ip)

    # ---- sessions ------------------------------------------------------------------------------
    def _new_session(self, call: Call, principal: str, aal: str, amr: list, phishing_resistant: bool,
                     device_id: str | None, ip: str | None) -> dict:
        now = self.clock.now()
        sid = new_uid("session", call.ctx.sovereign, call.ctx.tenant, now)
        token = secrets.token_urlsafe(32)
        doc = {"uid": sid, "principal": principal, "state": "ACTIVE", "aal": aal, "amr": amr, "phishing_resistant": phishing_resistant,
               "auth_time": now, "created_at": now, "last_seen_at": now, "device_id": device_id, "ip": ip,
               "idle_timeout": self.idle_timeout, "absolute_timeout": self.absolute_timeout}
        self.sessions.create(call, sid, doc, "authn.session.created", {"principal_ref": principal, "aal": aal, "amr": amr})
        self.tokens.create(call, _h(token), {"session": sid}, "authn.session.token_issued", {"session_ref": sid})
        for fn in self.session_observers:
            fn(call, principal, aal)
        return {"session": sid, "token": token, "aal": aal, "phishing_resistant": phishing_resistant,
                "expires_at": now + self.absolute_timeout}

    def validate(self, call: Call, token: str) -> dict:
        try:
            sid = self.tokens.get(call, _h(token))[0]["session"]
            s, _ = self.sessions.get(call, sid)
        except NotFound:
            raise Unauthenticated("invalid session") from None
        if s["state"] != "ACTIVE":
            raise Unauthenticated(f"session {s['state'].lower()}")
        now = self.clock.now()
        if now - s["last_seen_at"] > s["idle_timeout"] or now - s["created_at"] > s["absolute_timeout"]:
            self.sessions.transition(call, sid, SESSION_SM, "expire", "authn.session.expired",
                                     payload={"kind": "IDLE" if now - s["last_seen_at"] > s["idle_timeout"] else "ABSOLUTE"})
            raise Unauthenticated("session expired")
        if self.identity.get(call, s["principal"])["state"] != "ACTIVE":
            self.revoke_session(system_call(call.ctx, "authentication"), sid, "PRINCIPAL_NOT_ACTIVE")
            raise Unauthenticated("session revoked")
        if now - s["last_seen_at"] > 60 * SECOND:
            try:
                s = self.sessions.transition(call, sid, SESSION_SM, "touch", "authn.session.refreshed",
                                             mutate=lambda d: d.update(last_seen_at=now))
            except ConflictVersion:
                pass
        return s

    def session_by_ref(self, call: Call, sid: str) -> dict:
        """Session state for a party that holds a reference rather than the bearer token (federation refresh).
        Enforces state, absolute lifetime and principal state; the idle timeout belongs to interactive use."""
        try:
            s, _ = self.sessions.get(call, sid)
        except NotFound:
            raise Unauthenticated("invalid session") from None
        if s["state"] != "ACTIVE":
            raise Unauthenticated(f"session {s['state'].lower()}")
        if self.clock.now() - s["created_at"] > s["absolute_timeout"]:
            raise Unauthenticated("session expired")
        if self.identity.get(call, s["principal"])["state"] != "ACTIVE":
            raise Unauthenticated("session revoked")
        return s

    def step_up_totp(self, call: Call, token: str, code: str) -> dict:
        s = self.validate(call, token)
        self._need_open_lane(self._profile(call, s["principal"])[0], CODES)
        if not self._verify_totp(call, s["principal"], code):
            self._record_failure(call, self.identity.get(call, s["principal"]), "TOTP", CODES)
            raise Unauthenticated("invalid code")
        for _ in range(5):                            # a correct code: earlier wrong ones no longer count
            prof, v = self._profile(call, s["principal"])
            if CODES not in prof.get("lanes", {}):
                break
            prof["lanes"].pop(CODES)
            try:
                self.profiles.update(call, s["principal"], v, prof, "authn.attempts.forgotten", {"principal_ref": s["principal"]})
                break
            except ConflictVersion:
                continue
        return self._raise_session(call, s, "AAL2", "otp", False)

    def step_up_device_key(self, call: Call, token: str, txn_id: str, signature_hex: str, origin: str) -> dict:
        s = self.validate(call, token)
        principal = self._consume_device_txn(call, txn_id, signature_hex, origin)
        if principal != s["principal"]:
            raise Unauthenticated("step-up must be performed by the session's principal")
        return self._raise_session(call, s, "AAL2", "hwk", True)

    def _raise_session(self, call: Call, s: dict, aal: str, amr: str, phishing_resistant: bool) -> dict:
        now = self.clock.now()

        def up(d):
            if AAL_RANK[aal] > AAL_RANK[d["aal"]]:
                d["aal"] = aal
            d["amr"] = sorted(set(d["amr"]) | {amr})
            d["phishing_resistant"] = d["phishing_resistant"] or phishing_resistant
            d["auth_time"] = now
            d["last_seen_at"] = now
        d = self.sessions.transition(call, s["uid"], SESSION_SM, "step_up", "authn.session.stepped_up", mutate=up,
                                     payload={"new_aal": aal, "method": amr})
        return {"session": d["uid"], "aal": d["aal"], "phishing_resistant": d["phishing_resistant"]}

    def revoke_session(self, call: Call, sid: str, reason: str) -> None:
        try:
            self.sessions.transition(call, sid, SESSION_SM, "revoke", "authn.session.revoked", payload={"reason": reason})
        except IllegalTransition:
            pass   # already revoked or expired

    def revoke_all_sessions(self, call: Call, principal: str, reason: str, keep: str | None = None) -> int:
        n = 0
        for sid in self.sessions.find(call, "principal", principal):
            if sid != keep and self.sessions.get(call, sid)[0]["state"] == "ACTIVE":
                self.revoke_session(call, sid, reason)
                n += 1
        return n

    def profile(self, call: Call, principal: str) -> dict:
        return self._profile(call, principal)[0]

    # ---- machine clients ---------------------------------------------------------------------
    def create_client(self, call: Call, principal: str) -> tuple[str, str]:
        client_id = "cli_" + secrets.token_hex(8)
        secret = secrets.token_urlsafe(32)
        self.clients.create(call, client_id, {"principal": principal, "verifier": factors.hash_secret(secret), "state": "ACTIVE"},
                            "machine.client.registered", {"client_ref": client_id, "principal_ref": principal})
        return client_id, secret

    def authenticate_client(self, call: Call, client_id: str, secret: str) -> str:
        try:
            c, v = self.clients.get(call, client_id)
        except NotFound:
            factors.verify_secret(secret, factors.hash_secret("timing-equalization-only"))
            raise Unauthenticated("invalid client credentials") from None
        if c["state"] != "ACTIVE" or not factors.verify_secret(secret, c["verifier"]):
            raise Unauthenticated("invalid client credentials")
        if c["verifier"].get("alg") != "SHA256-SALTED":         # upgrade an older scrypt verifier on its next successful use
            try:
                self.clients.update(call, client_id, v, {**c, "verifier": factors.hash_secret(secret)}, "machine.client.verifier_upgraded",
                                    {"client_ref": client_id})
            except ConflictVersion:
                pass
        if self.identity.get(call, c["principal"])["state"] != "ACTIVE":
            raise Unauthenticated("client principal is not active")
        return c["principal"]
