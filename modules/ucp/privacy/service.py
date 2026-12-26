"""Privacy (architecture §05.16, §06.6.2–06.6.7, §07.14): data-subject requests, legal holds, erasure, export.

DataSubjectRequest: RECEIVED → VERIFYING_IDENTITY → IN_PROGRESS → (EXTENDED) → FULFILLED | PARTIALLY_FULFILLED |
REJECTED. The deadline is the earliest statutory deadline of the jurisdictions involved; overdue requests raise
`privacy.dsr.deadline_breached`.

Identity verification is proportional: access, portability and erasure need a two-factor session; other
rights need any session. Every registered data asset holding subject data appears on the request. Internal
assets are handled automatically; external processors stay PENDING until someone (or a provisioning
connector) confirms them.

Erasure really erases: personal documents are hard-deleted with their version history, and the principal
is replaced by a pseudonymized stub so references stay valid. Evidence keeps its hash chain while the
subject's record details are crypto-shredded. Records the law requires to keep (consent and withdrawal
proof, grants and their revocations) hold identifiers only. A legal hold (G-HOLD) exempts everything in its
scope until released.
"""
from __future__ import annotations

import hashlib
import json
import secrets

from ucp_contracts import NotFound as StoreNotFound

from ..core.errors import GuardFailed, IllegalTransition, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import DAY, new_uid

DSR_SM = StateMachine("DataSubjectRequest", {
    ("RECEIVED", "verify_identity"): "VERIFYING_IDENTITY", ("RECEIVED", "start"): "IN_PROGRESS",
    ("VERIFYING_IDENTITY", "start"): "IN_PROGRESS", ("IN_PROGRESS", "extend"): "EXTENDED", ("EXTENDED", "progress"): "EXTENDED",
    ("IN_PROGRESS", "progress"): "IN_PROGRESS", ("IN_PROGRESS", "fulfill"): "FULFILLED", ("EXTENDED", "fulfill"): "FULFILLED",
    ("IN_PROGRESS", "partial"): "PARTIALLY_FULFILLED", ("EXTENDED", "partial"): "PARTIALLY_FULFILLED",
    ("RECEIVED", "reject"): "REJECTED", ("VERIFYING_IDENTITY", "reject"): "REJECTED", ("IN_PROGRESS", "reject"): "REJECTED",
    ("EXTENDED", "reject"): "REJECTED", ("IN_PROGRESS", "breach"): "IN_PROGRESS", ("EXTENDED", "breach"): "EXTENDED",
    ("VERIFYING_IDENTITY", "breach"): "VERIFYING_IDENTITY"})
HOLD_SM = StateMachine("LegalHold", {("ACTIVE", "release"): "RELEASED"})
OPEN = ("RECEIVED", "VERIFYING_IDENTITY", "IN_PROGRESS", "EXTENDED")
STRONG_RIGHTS = ("ACCESS", "PORTABILITY", "ERASURE")
REJECT_REASONS = ("IDENTITY_NOT_VERIFIED", "MANIFESTLY_UNFOUNDED", "EXCESSIVE", "LEGAL_EXEMPTION", "NOT_A_DATA_SUBJECT")
INTERNAL_ASSETS = ("identity", "authentication", "sessions", "access", "consent", "registration", "proofing", "notifications",
                   "evidence_details", "tokens")
SELF_EDITABLE = ("display_name", "locale")


class PrivacyService:
    def __init__(self, store, identity, authn, authority, consent, evidence, ledger, kms, jurisdiction, notifications,
                 clock, tenant_keys, system):
        self.store = store
        self.identity, self.authn, self.authority, self.consent = identity, authn, authority, consent
        self.evidence, self.ledger, self.kms, self.jurisdiction = evidence, ledger, kms, jurisdiction
        self.notifications, self.clock, self.tenant_keys, self.system = notifications, clock, tenant_keys, system
        self.requests = Repository(store, "dsr", clock)
        self.assets = Repository(store, "data_asset", clock)
        self.holds = Repository(store, "legal_hold", clock)
        self.external_erasers: list = []     # fn(call, subject) -> {asset_uid: DONE|FAILED}: connectors that erase downstream
        self.token_purger: list = []         # fn(call, subject) -> int: the tokenization vault is purged with the subject

    # ---- data asset registry (external processors and systems) --------------------------------------------
    def register_asset(self, call: Call, name: str, processor: str, categories: list[str], contact: str | None = None) -> dict:
        uid = new_uid("data_asset", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "name": name, "processor": processor, "categories": categories, "contact": contact, "handler": "EXTERNAL",
               "state": "ACTIVE"}
        self.assets.create(call, uid, doc, "privacy.asset.registered", {"asset_ref": uid, "name": name})
        return doc

    def _external_assets(self, call: Call) -> list[dict]:
        return [self.assets.get(call, u)[0] for u in self.assets.find(call, "state", "ACTIVE")]

    # ---- legal holds -----------------------------------------------------------------------------------------
    def place_hold(self, call: Call, subjects: list[str], basis: str, review_days: int = 90) -> dict:
        if not subjects or not basis:
            raise InvalidRequest("a legal hold needs subjects in scope and a basis")
        if not 1 <= review_days <= 90:
            raise InvalidRequest("review is due within 90 days of placing a hold")
        now = self.clock.now()
        uid = new_uid("legal_hold", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "scope": {"subjects": sorted(subjects)}, "subjects": sorted(subjects), "authority": call.actor, "basis": basis,
               "placed_at": now, "review_due_at": now + review_days * DAY, "state": "ACTIVE", "released_by": None}
        self.holds.create(call, uid, doc, "privacy.legal_hold.placed", {"hold_ref": uid, "subjects": len(subjects)},
                          evidence={"evidence_class": "PRIVACY", "subject_refs": [uid, *subjects]})
        return doc

    def release_hold(self, call: Call, uid: str) -> dict:
        doc, _ = self.holds.get(call, uid)
        if call.actor != doc["authority"]:
            raise GuardFailed("only the authority that placed the hold can release it")
        return self.holds.transition(call, uid, HOLD_SM, "release", "privacy.legal_hold.released",
                                     mutate=lambda d: d.update(released_by=call.actor, released_at=self.clock.now()), payload={"hold_ref": uid})

    def holds_for(self, call: Call, subject: str) -> list[dict]:
        return [h for h in (self.holds.get(call, u)[0] for u in self.holds.find(call, "state", "ACTIVE")) if subject in h["subjects"]]

    # ---- requests ----------------------------------------------------------------------------------------------
    def submit(self, call: Call, subject: str, right: str, session: dict | None, scope: dict | None = None,
               corrections: dict | None = None) -> dict:
        p = self.identity.get(call, subject)
        if call.actor != subject:
            raise GuardFailed("requests on someone else's behalf need a recorded authority (not supported in this slice)")
        jur = self.identity.attr(p, "jurisdiction") or self.jurisdiction.default_for(call.ctx.sovereign)
        if right not in self.jurisdiction.rights([jur]):
            raise InvalidRequest(f"{right} is not a right under {jur}; available: {sorted(self.jurisdiction.rights([jur]))}")
        if right == "RECTIFICATION" and not corrections:
            raise InvalidRequest("rectification needs the corrections requested")
        now = self.clock.now()
        uid = new_uid("dsr", call.ctx.sovereign, call.ctx.tenant, now)
        systems = [{"asset": a, "kind": "INTERNAL", "status": "PENDING"} for a in INTERNAL_ASSETS] + \
                  [{"asset": a["uid"], "name": a["name"], "kind": "EXTERNAL", "status": "PENDING"} for a in self._external_assets(call)]
        email = self._email(call, subject)
        doc = {"uid": uid, "subject": subject, "requester": call.actor, "right": right, "jurisdictions": [jur], "received_at": now,
               "deadline": self.jurisdiction.dsr_deadline([jur], now), "scope": scope, "corrections": corrections or {},
               "systems": systems, "identity_verification": None, "extension": None, "outcome": None, "response_ref": None,
               "state": "RECEIVED", "breached": False}
        self.requests.create(call, uid, doc, "privacy.dsr.received", {"dsr_ref": uid, "right": right, "deadline": doc["deadline"]},
                             evidence={"evidence_class": "PRIVACY", "subject_refs": [subject, uid]})
        if email:
            self.notifications.send(call, "dsr_received", email, {"right": right.lower(), "ref": uid.rsplit(":", 1)[-1],
                                                                  "deadline": _date(doc["deadline"])}, recipient=subject)
        return self.verify_identity(call, uid, session)

    def verify_identity(self, call: Call, uid: str, session: dict | None, code: str | None = None) -> dict:
        """Proportional verification: strong rights need a two-factor session, or a one-factor session plus a
        one-time code sent to the subject's verified email address."""
        doc, _ = self.requests.get(call, uid)
        if call.actor != doc["subject"]:
            raise GuardFailed("only the data subject can complete identity verification")
        if doc["state"] not in ("RECEIVED", "VERIFYING_IDENTITY"):
            raise IllegalTransition(f"request is {doc['state']}")
        strong = doc["right"] in STRONG_RIGHTS
        two_factor = session is not None and session["aal"] in ("AAL2", "AAL3")
        method = "SESSION_AAL2" if two_factor else "SESSION"
        if strong and session is not None and not two_factor:
            if code is None or doc.get("code_hash") is None:
                if self._email(call, doc["subject"]) is None:
                    return {**doc, "needs_step_up": True}
                new_code, salt = f"{secrets.randbelow(1_000_000):06d}", secrets.token_hex(8)
                upd = {"code_hash": hashlib.sha256(f"{salt}|{new_code}".encode()).hexdigest(), "code_salt": salt, "code_attempts": 0}
                ev = "verify_identity" if doc["state"] == "RECEIVED" else None
                if ev:
                    self.requests.transition(call, uid, DSR_SM, ev, "privacy.dsr.verification_required", mutate=lambda d: d.update(upd),
                                             payload={"dsr_ref": uid, "method": "EMAIL_OTP"})
                else:
                    d, v = self.requests.get(call, uid)
                    d.update(upd)
                    self.requests.update(call, uid, v, d, "privacy.dsr.verification_required", {"dsr_ref": uid, "method": "EMAIL_OTP"})
                self.notifications.send(call, "verify_email", self._email(call, doc["subject"]), {"code": new_code}, recipient=doc["subject"])
                return {**self.requests.get(call, uid)[0], "needs_code": True}
            if doc["code_attempts"] >= 5 or hashlib.sha256(f"{doc['code_salt']}|{code}".encode()).hexdigest() != doc["code_hash"]:
                d, v = self.requests.get(call, uid)
                d["code_attempts"] += 1
                self.requests.update(call, uid, v, d, "privacy.dsr.verification_failed", {"dsr_ref": uid})
                raise InvalidRequest("that code is not correct")
            method = "SESSION_AND_EMAIL_OTP"
        if session is None:
            return {**doc, "needs_step_up": True}
        verification = {"method": method, "assurance": session["aal"], "phishing_resistant": session["phishing_resistant"],
                        "session_ref": session["uid"]}
        self.requests.transition(call, uid, DSR_SM, "start", "privacy.dsr.verified",
                                 mutate=lambda d: d.update(identity_verification=verification, code_hash=None),
                                 payload={"dsr_ref": uid, "assurance": session["aal"]})
        return self.process(system_call(call.ctx, "privacy"), uid)

    def process(self, call: Call, uid: str) -> dict:
        """Runs every internal asset handler, then closes the request if nothing external is pending."""
        doc, _ = self.requests.get(call, uid)
        if doc["state"] not in ("IN_PROGRESS", "EXTENDED"):
            raise IllegalTransition(f"request is {doc['state']}")
        right, subject = doc["right"], doc["subject"]
        held = self.holds_for(call, subject)
        results, external = {}, {}
        if right in ("ACCESS", "PORTABILITY"):
            results = {a: ("DONE", None) for a in INTERNAL_ASSETS}
            ref = self._export(call, subject, portable=right == "PORTABILITY")
            self.requests.transition(call, uid, DSR_SM, "progress", "privacy.dsr.export_ready", mutate=lambda d: d.update(response_ref=ref),
                                     payload={"dsr_ref": uid})
        elif right == "ERASURE":
            if held:
                results = {a: ("EXEMPT", "LEGAL_HOLD") for a in INTERNAL_ASSETS}
            else:
                self._notify_done(call, doc, "fulfilled")          # tell the person before the address is erased
                external = {}
                for fn in self.external_erasers:                   # downstream first, while the account links still exist
                    external.update(fn(call, subject))
                results = self._erase(call, subject)
        elif right == "RECTIFICATION":
            allowed = {k: v for k, v in doc["corrections"].items() if k in SELF_EDITABLE}
            if allowed:
                if "display_name" in allowed:
                    self.identity.rename(call, subject, allowed.pop("display_name"))
                if allowed:
                    self.identity.set_attributes(call, subject, allowed, "DATA_SUBJECT")
            results = {a: ("DONE", None) if a == "identity" else ("EXEMPT", "NOT_APPLICABLE") for a in INTERNAL_ASSETS}
            if set(doc["corrections"]) - set(SELF_EDITABLE):
                results["identity"] = ("EXEMPT", "AUTHORITATIVE_SOURCE")            # HR- or proofing-sourced values
        elif right in ("RESTRICTION", "OBJECTION", "OPT_OUT_SALE"):
            for c in self.consent.for_subject(call, subject):
                if c["state"] in ("GRANTED", "PARTIALLY_WITHDRAWN") and any(p["granted"] for p in c["purposes"]):
                    self.consent.withdraw(call, c["uid"])
            self.identity.add_flag(call, subject, "PROCESSING_RESTRICTED")
            results = {a: ("DONE", None) if a in ("consent", "identity") else ("EXEMPT", "NOT_APPLICABLE") for a in INTERNAL_ASSETS}

        def apply(d):
            for s in d["systems"]:
                if s["kind"] == "INTERNAL" and s["asset"] in results:
                    s["status"], reason = results[s["asset"]]
                    if reason:
                        s["exemption_reason"] = reason
                if s["kind"] == "EXTERNAL" and right == "ERASURE" and not held and s["asset"] in external:
                    s["status"] = external[s["asset"]]
                if s["kind"] == "EXTERNAL" and right not in ("ERASURE", "RECTIFICATION", "RESTRICTION", "OBJECTION", "OPT_OUT_SALE"):
                    s["status"], s["exemption_reason"] = "EXEMPT", "NOT_APPLICABLE"
        self.requests.transition(call, uid, DSR_SM, "progress", "privacy.dsr.progressed", mutate=apply,
                                 payload={"dsr_ref": uid, "systems": {k: v[0] for k, v in results.items()}})
        return self._maybe_close(call, uid)

    def complete_external(self, call: Call, uid: str, asset: str, status: str = "DONE", reason: str | None = None) -> dict:
        if status not in ("DONE", "EXEMPT", "FAILED"):
            raise InvalidRequest("status must be DONE, EXEMPT or FAILED")

        def apply(d):
            hit = [s for s in d["systems"] if s["asset"] == asset and s["kind"] == "EXTERNAL"]
            if not hit:
                raise NotFound("no such external asset on this request")
            hit[0]["status"], hit[0]["exemption_reason"] = status, reason
        self.requests.transition(call, uid, DSR_SM, "progress", "privacy.dsr.progressed", mutate=apply,
                                 payload={"dsr_ref": uid, "asset_ref": asset, "status": status})
        return self._maybe_close(call, uid)

    def _maybe_close(self, call: Call, uid: str) -> dict:
        doc, _ = self.requests.get(call, uid)
        if any(s["status"] == "PENDING" for s in doc["systems"]):
            return doc
        partial = any(s["status"] in ("EXEMPT", "FAILED") and s.get("exemption_reason") not in (None, "NOT_APPLICABLE") for s in doc["systems"])
        outcome = "PARTIALLY_FULFILLED" if partial else "FULFILLED"
        done = self.requests.transition(call, uid, DSR_SM, "partial" if partial else "fulfill", f"privacy.dsr.{outcome.lower()}",
                                        mutate=lambda d: d.update(outcome=outcome, closed_at=self.clock.now()),
                                        payload={"dsr_ref": uid, "outcome": outcome},
                                        evidence={"evidence_class": "PRIVACY", "subject_refs": [doc["subject"], uid]})
        if doc["right"] != "ERASURE" or partial:
            self._notify_done(call, doc, outcome.lower().replace("_", " "))
        return done

    def _email(self, call: Call, subject: str) -> str | None:
        """The address is looked up when needed and never copied into the request (it would outlive an erasure)."""
        p = self.identity.get(call, subject)
        return next((i["value"] for i in p["identifiers"] if i["namespace"] == "EMAIL"), None)

    def _notify_done(self, call: Call, doc: dict, outcome: str) -> None:
        email = self._email(call, doc["subject"])
        if email:
            self.notifications.send(call, "dsr_completed", email, {"right": doc["right"].lower(), "ref": doc["uid"].rsplit(":", 1)[-1],
                                                                           "outcome": outcome}, recipient=doc["subject"])

    def extend(self, call: Call, uid: str, reason: str, days: int) -> dict:
        doc, _ = self.requests.get(call, uid)
        limit = self.jurisdiction.max_extension(doc["jurisdictions"])
        if not reason or days * DAY > limit:
            raise InvalidRequest(f"an extension needs a reason and may add at most {limit // DAY} days here")
        new = doc["deadline"] + days * DAY
        return self.requests.transition(call, uid, DSR_SM, "extend", "privacy.dsr.extended",
                                        mutate=lambda d: d.update(extension={"reason": reason, "new_deadline": new}, deadline=new),
                                        payload={"dsr_ref": uid, "new_deadline": new})

    def reject(self, call: Call, uid: str, reason_code: str) -> dict:
        if reason_code not in REJECT_REASONS:
            raise InvalidRequest(f"a rejection needs a lawful reason code: {REJECT_REASONS}")
        doc = self.requests.transition(call, uid, DSR_SM, "reject", "privacy.dsr.rejected",
                                       mutate=lambda d: d.update(outcome="REJECTED", rejection=reason_code), payload={"dsr_ref": uid, "reason": reason_code})
        self._notify_done(call, doc, f"rejected ({reason_code.lower().replace('_', ' ')})")
        return doc

    def overdue(self, call: Call) -> list[dict]:
        """Open requests past their deadline; each breach is recorded once as a compliance finding."""
        now, out = self.clock.now(), []
        for state in OPEN:
            for u in self.requests.find(call, "state", state):
                d = self.requests.get(call, u)[0]
                if now > d["deadline"]:
                    if not d["breached"]:
                        d = self.requests.transition(call, u, DSR_SM, "breach", "privacy.dsr.deadline_breached",
                                                     mutate=lambda x: x.update(breached=True), payload={"dsr_ref": u, "deadline": d["deadline"]})
                    out.append(d)
        return out

    def list(self, call: Call, subject: str | None = None) -> list[dict]:
        uids = self.requests.find(call, "subject", subject) if subject else [u for s in (*OPEN, "FULFILLED", "PARTIALLY_FULFILLED", "REJECTED")
                                                                               for u in self.requests.find(call, "state", s)]
        return sorted((self.requests.get(call, u)[0] for u in uids), key=lambda d: d["received_at"])

    def get(self, call: Call, uid: str) -> dict:
        return self.requests.get(call, uid)[0]

    # ---- export -------------------------------------------------------------------------------------------------
    def _export(self, call: Call, subject: str, portable: bool) -> str:
        p = self.identity.get(call, subject)
        find = lambda kind, field: [self.store.load(call.ctx, kind, u)[0] for u in self.store.query(call.ctx, kind, field, subject)]  # noqa: E731
        package = {
            "format": "ucp-dsr-export/1", "generated_at": self.clock.now(), "machine_readable": portable,
            "profile": {"display_name": p["display_name"], "state": p["state"], "type": p["principal_type"],
                        "identifiers": [{"namespace": i["namespace"], "value": i["value"]} for i in p["identifiers"]],
                        "attributes": {k: v["value"] for k, v in p["attributes"].items()}},
            "sign_in_methods": [{"method": a["method"], "created_at": a["created_at"], "state": a["state"]} for a in find("authenticator", "principal")],
            "sessions": [{"created_at": s["created_at"], "ip": s["ip"], "device_id": s["device_id"], "state": s["state"]}
                         for s in find("session", "principal")],
            "consents": [{"template": c["template"], "purposes": c["purposes"], "state": c["state"], "receipt": c["receipt"]}
                         for c in self.consent.for_subject(call, subject)],
            "access": [{"type": g["grant_type"], "role": g["payload"].get("role"), "state": g["state"]}
                       for g in self.authority.grants_of(call, subject, None, valid_only=False)],
            "proofing": [{"ial": c["ial_achieved"], "state": c["state"], "checks": [ch for e in c["evidence"] for ch in e["checks"]]}
                         for c in find("proofing_case", "principal")],
            "activity": [{"at": r["occurred_at"], "action": r["action"], "outcome": r["outcome"]} for r in self.evidence.query(call.ctx, subject)],
        }
        data = json.dumps(package, sort_keys=True, default=str).encode()
        sealed = self.kms.encrypt(call.ctx, self.tenant_keys(call.ctx)["data"], data, subject.encode())
        return self.ledger.put_payload(call.ctx, sealed)

    def export_package(self, call: Call, uid: str) -> dict:
        doc = self.get(call, uid)
        if call.actor != doc["subject"]:
            raise GuardFailed("only the data subject can download their export")
        if not doc["response_ref"]:
            raise NotFound("no export for this request")
        sealed = self.ledger.get_payload(call.ctx, doc["response_ref"])
        if sealed is None:
            raise NotFound("the export has been deleted")
        return json.loads(self.kms.decrypt(call.ctx, self.tenant_keys(call.ctx)["data"], sealed, doc["subject"].encode()))

    def export_ref(self, call: Call, subject: str, portable: bool = True) -> str:
        """A sealed export outside a data-subject request (succession: copies delivered to nominees, archives)."""
        return self._export(call, subject, portable)

    def open_export(self, call: Call, ref: str, subject: str) -> dict:
        sealed = self.ledger.get_payload(call.ctx, ref)
        if sealed is None:
            raise NotFound("the export has been deleted")
        return json.loads(self.kms.decrypt(call.ctx, self.tenant_keys(call.ctx)["data"], sealed, subject.encode()))

    def erase_subject(self, call: Call, subject: str, scope: str = "personal_data") -> dict:
        """Erasure outside a request (succession DELETE). Legal holds still apply."""
        if self.holds_for(call, subject):
            raise GuardFailed("the subject is under a legal hold")
        if scope == "activity_history":
            return {"evidence_details": ("DONE", self.evidence.shred(call.ctx, subject))}
        for fn in self.external_erasers:
            fn(call, subject)
        return self._erase(call, subject)

    # ---- erasure -------------------------------------------------------------------------------------------------
    def _purge(self, call: Call, kind: str, field: str, subject: str) -> int:
        n = 0
        for u in self.store.query(call.ctx, kind, field, subject):
            try:
                _, v = self.store.load(call.ctx, kind, u)
                self.store.delete(call.ctx, kind, u, v, "HARD")
                n += 1
            except StoreNotFound:
                continue
        return n

    def _purge_key(self, call: Call, kind: str, uid: str) -> None:
        try:
            _, v = self.store.load(call.ctx, kind, uid)
            self.store.delete(call.ctx, kind, uid, v, "HARD")
        except StoreNotFound:
            pass

    def _erase(self, call: Call, subject: str) -> dict:
        sc = system_call(call.ctx, "privacy")
        out = {}
        emails = [i["value"] for i in self.identity.get(sc, subject)["identifiers"] if i["namespace"] == "EMAIL"]
        self.authn.revoke_all_sessions(sc, subject, "ERASURE")
        self._purge(sc, "session", "principal", subject)
        self._purge_key(sc, "authn_profile", subject)          # sign-in history (addresses, devices) is keyed by principal
        out["sessions"] = ("DONE", None)
        self.authn.revoke_all_authenticators(sc, subject, "ERASURE")
        self._purge(sc, "authenticator", "principal", subject)
        self._purge(sc, "enrollment", "principal", subject)
        out["authentication"] = ("DONE", None)
        iga = Call(ctx=call.ctx, actor=self.system(call.ctx)["iga_principal"])
        self.authority.revoke_all_for(iga, subject, "ERASURE")
        out["access"] = ("DONE", None)
        for c in self.consent.for_subject(sc, subject):
            if c["state"] in ("GRANTED", "PARTIALLY_WITHDRAWN") and any(p["granted"] for p in c["purposes"]):
                self.consent.withdraw(sc, c["uid"])
        out["consent"] = ("DONE", None)                    # proof of consent and withdrawal is kept; it holds identifiers only
        self._purge(sc, "registration_session", "principal", subject)
        for e in emails:                                   # attempts never linked to the account (e.g. duplicates) too
            self._purge(sc, "registration_session", "email", e)
        out["registration"] = ("DONE", None)
        self._purge(sc, "proofing_case", "principal", subject)
        out["proofing"] = ("DONE", None)
        self.notifications.erase_principal(sc, subject)    # contact addresses and preferences
        out["notifications"] = ("DONE", None)
        self.identity.erase(sc, subject)                   # hard-deletes history, leaves a pseudonymized stub
        out["identity"] = ("DONE", None)
        self.evidence.shred(call.ctx, subject)
        out["evidence_details"] = ("DONE", None)
        for fn in self.token_purger:                        # CCS-37: tokenized values are destroyed with the subject
            fn(sc, subject)
        out["tokens"] = ("DONE", None)
        return out


def _date(ns: int) -> str:
    import time
    return time.strftime("%Y-%m-%d", time.gmtime(ns / 1e9))
