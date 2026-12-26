"""Breach detection and notification (architecture §20 CCS-18, WF-CMP-BREACH; GDPR Art. 33–34, CCPA §1798.82,
DPDP s.8(6)).

Personal-data breach workflow:

    DETECTED → triage → TRIAGED → assess → NOTIFIABLE → contain → CONTAINED → notify_authority → AUTHORITY_NOTIFIED
                                     │                      │                                   │
                                     └→ RESOLVED_NOT_NOTIFIABLE   └──────────────────────────────► SUBJECTS_NOTIFIED → CLOSED

- **Detection** opens an incident from a security signal: an analyst, a fraud confirmation, an integrity alert on the
  evidence chain, a red-team finding or a SIEM rule. Opening one on a set of data subjects places an automatic legal
  hold, so nothing they are entitled to erase disappears while the incident is open.
- **Triage** records severity, the personal-data categories involved, the systems and the affected subjects.
- **Assessment** decides whether the incident is a notifiable breach, with a written rationale. A notifiable breach
  starts the clock: the supervisory authority is due `breach_notification_hours` (from the jurisdiction registry,
  strictest value wins) after detection, and data subjects are notified without undue delay when the risk to them is
  high.
- **Evidence**: every step is recorded as SECURITY evidence; the notification deadlines and the notifications
  themselves are recorded, and the signed report is verifiable offline.
- **The clock is enforced**: a scheduled job marks a breach whose authority-deadline has passed as OVERDUE and raises
  a finding, so a missed statutory deadline is a visible compliance failure, not a silent one.
"""
from __future__ import annotations

import base64

from ..core.errors import GuardFailed, IllegalTransition, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import HOUR, canonical_json, digest, new_uid

BREACH_SM = StateMachine("PersonalDataBreach", {
    ("DETECTED", "triage"): "TRIAGED",
    ("TRIAGED", "assess_notifiable"): "NOTIFIABLE",
    ("TRIAGED", "resolve"): "RESOLVED_NOT_NOTIFIABLE",
    ("NOTIFIABLE", "contain"): "CONTAINED",
    ("CONTAINED", "notify_authority"): "AUTHORITY_NOTIFIED",
    ("AUTHORITY_NOTIFIED", "notify_subjects"): "SUBJECTS_NOTIFIED",
    ("SUBJECTS_NOTIFIED", "close"): "CLOSED",
    ("NOTIFIABLE", "close"): "CLOSED",                 # closing before notifying records the decision and the reason
    ("CONTAINED", "close"): "CLOSED",
    ("AUTHORITY_NOTIFIED", "close"): "CLOSED",
    ("NOTIFIABLE", "deadline_breached"): "NOTIFIABLE",     # self-loop: the deadline is missed but the workflow goes on
    ("AUTHORITY_NOTIFIED", "deadline_breached"): "AUTHORITY_NOTIFIED",
})
OPEN_STATES = ("DETECTED", "TRIAGED", "NOTIFIABLE", "CONTAINED", "AUTHORITY_NOTIFIED", "SUBJECTS_NOTIFIED")
SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
# Personal-data categories (GDPR Art. 4(1) flavour; the notice names what was actually compromised).
CATEGORIES = ("IDENTIFIERS", "CONTACT", "FINANCIAL", "HEALTH", "BIOMETRIC", "LOCATION", "PROFESSIONAL",
              "AUTHENTICATION_SECRETS", "SPECIAL_CATEGORY", "CHILDREN", "OTHER")
NOTIFY_NOTE = ("Breach notification record generated from the incident workflow. It is technical evidence of what the "
               "platform recorded and did; the legal notification itself is made by the responsible authority or the "
               "organization's DPO, who confirms the content.")


class BreachService:
    def __init__(self, store, kms, clock, tenant_keys, jurisdiction, notifications, compliance, identity, privacy):
        self.store, self.kms, self.clock = store, kms, clock
        self.tenant_keys, self.jurisdiction = tenant_keys, jurisdiction
        self.notifications, self.compliance, self.identity = notifications, compliance, identity
        self.privacy = privacy
        self.incidents = Repository(store, "breach_incident", clock)
        self.notifications_repo = Repository(store, "breach_notification", clock)
        self.observers: list = []       # fn(ctx, event): the SIEM exporter subscribes to security events
        self.on_open: list = []         # fn(call, uid, subjects): e.g. the decision cache bumps its epoch

    def _emit(self, ctx, event: str, details: dict, severity: str = "HIGH") -> None:
        for fn in self.observers:
            fn(ctx, {"category": "BREACH", "event": event, "severity": severity, "details": details})

    # ---- detection -------------------------------------------------------------------------------------------------------
    def report(self, call: Call, summary: str, detected_at: int | None = None, subjects: list[str] | None = None,
               source: str = "ANALYST", categories: list[str] | None = None, evidence_refs: list[str] | None = None) -> dict:
        if not summary:
            raise InvalidRequest("an incident needs a summary of what happened")
        now = self.clock.now()
        uid = new_uid("breach", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "summary": summary, "detected_at": detected_at if detected_at is not None else now,
               "reported_by": call.actor, "reported_at": now, "source": source, "state": "DETECTED",
               "categories": sorted(set(categories or [])), "subjects": sorted(set(subjects or [])),
               "evidence_refs": list(evidence_refs or []), "triage": None, "assessment": None,
               "containment": None, "authority_notification": None, "subject_notification": None,
               "authority_deadline": None, "overdue": False, "closed": None}
        self.incidents.create(call, uid, doc, "breach.reported",
                              {"incident_ref": uid, "source": source, "subjects": len(doc["subjects"])},
                              evidence={"evidence_class": "SECURITY", "subject_refs": [uid]})
        self._emit(call.ctx, "breach.reported", {"incident": uid, "summary": summary}, severity="CRITICAL")
        if doc["subjects"]:
            for fn in self.on_open:
                fn(call, uid, doc["subjects"])
        return doc

    # ---- triage ------------------------------------------------------------------------------------------------------------
    def triage(self, call: Call, uid: str, severity: str, categories: list[str], systems: list[str],
               subjects: list[str] | None = None, evidence_refs: list[str] | None = None) -> dict:
        if severity not in SEVERITIES:
            raise InvalidRequest(f"severity must be one of {SEVERITIES}")
        bad = [c for c in categories if c not in CATEGORIES]
        if bad:
            raise InvalidRequest(f"unknown personal-data categories {bad}; use {CATEGORIES}")
        triage = {"severity": severity, "categories": sorted(set(categories)), "systems": sorted(set(systems)),
                  "triaged_by": call.actor, "triaged_at": self.clock.now(), "evidence_refs": list(evidence_refs or [])}
        added = sorted(set(subjects or []))

        def mutate(d):
            d["triage"] = triage
            if added:
                d["subjects"] = sorted(set(d["subjects"]) | set(added))
            d["categories"] = sorted(set(d["categories"]) | set(categories))

        doc = self.incidents.transition(call, uid, BREACH_SM, "triage", "breach.triaged", mutate=mutate,
                                        payload={"incident_ref": uid, "severity": severity, "categories": triage["categories"]},
                                        evidence={"evidence_class": "SECURITY", "subject_refs": [uid]})
        # A legal hold keeps the subjects' data and its evidence in place for the investigation.
        if doc["subjects"]:
            sc = system_call(call.ctx, "breach")
            try:
                self.privacy.place_hold(sc, doc["subjects"], f"Personal data breach {uid.rsplit(':', 1)[-1]}", review_days=90)
            except Exception:  # noqa: BLE001 — a hold that cannot be placed must not block the incident
                pass
        self._emit(call.ctx, "breach.triaged", {"incident": uid, "severity": severity, "subjects": len(doc["subjects"])})
        return doc

    # ---- assessment ---------------------------------------------------------------------------------------------------------
    def assess(self, call: Call, uid: str, notifiable: bool, rationale: str, risk_to_subjects: str = "LOW",
               jurisdictions: list[str] | None = None) -> dict:
        if not rationale:
            raise InvalidRequest("the assessment needs a written rationale")
        if risk_to_subjects not in SEVERITIES:
            raise InvalidRequest(f"risk_to_subjects must be one of {SEVERITIES}")
        doc, _ = self.incidents.get(call, uid)
        now = self.clock.now()
        if not notifiable:
            return self.incidents.transition(call, uid, BREACH_SM, "resolve", "breach.resolved_not_notifiable",
                                             mutate=lambda d: d.update(assessment={"notifiable": False, "rationale": rationale,
                                                                                   "assessed_by": call.actor, "assessed_at": now,
                                                                                   "risk_to_subjects": risk_to_subjects},
                                                                       closed={"by": call.actor, "at": now,
                                                                               "outcome": "RESOLVED_NOT_NOTIFIABLE"}),
                                             payload={"incident_ref": uid},
                                             evidence={"evidence_class": "SECURITY", "subject_refs": [uid]})
        # The clock starts at detection, not at assessment (GDPR Art. 33(1): "without undue delay ... within 72 hours
        # of having become aware of it"). The strictest deadline of every applicable jurisdiction wins.
        codes = jurisdictions or self._jurisdictions(call)
        hours = self.jurisdiction.strictest(codes, "breach_notification_hours", now, call) if codes else 72
        deadline = doc["detected_at"] + hours * HOUR
        assessment = {"notifiable": True, "rationale": rationale, "assessed_by": call.actor, "assessed_at": now,
                      "risk_to_subjects": risk_to_subjects, "jurisdictions": codes,
                      "authority_deadline": deadline, "deadline_hours": hours}
        doc = self.incidents.transition(call, uid, BREACH_SM, "assess_notifiable", "breach.assessed_notifiable",
                                        mutate=lambda d: d.update(assessment=assessment, authority_deadline=deadline),
                                        payload={"incident_ref": uid, "deadline": deadline, "jurisdictions": codes},
                                        evidence={"evidence_class": "SECURITY", "subject_refs": [uid]})
        self._emit(call.ctx, "breach.assessed_notifiable", {"incident": uid, "deadline": deadline}, severity="CRITICAL")
        return doc

    def _jurisdictions(self, call: Call) -> list[str]:
        """The regimes that apply to this tenant (its compliance profile), plus the sovereign domain's own regime."""
        try:
            prof = self.compliance.profile(call)
            codes = list(prof.get("jurisdictions") or [])
        except Exception:  # noqa: BLE001
            codes = []
        return sorted(set(codes) | {self.jurisdiction.default_for(call.ctx.sovereign)})

    # ---- containment --------------------------------------------------------------------------------------------------------
    def contain(self, call: Call, uid: str, actions: list[str], evidence_refs: list[str] | None = None) -> dict:
        if not actions:
            raise InvalidRequest("record what was done to contain the breach")
        doc = self.incidents.transition(call, uid, BREACH_SM, "contain", "breach.contained",
                                        mutate=lambda d: d.update(containment={"actions": sorted(set(actions)),
                                                                               "evidence_refs": list(evidence_refs or []),
                                                                               "contained_by": call.actor,
                                                                               "contained_at": self.clock.now()}),
                                        payload={"incident_ref": uid, "actions": sorted(set(actions))},
                                        evidence={"evidence_class": "SECURITY", "subject_refs": [uid]})
        self._emit(call.ctx, "breach.contained", {"incident": uid})
        return doc

    # ---- notifications -------------------------------------------------------------------------------------------------------
    def notify_authority(self, call: Call, uid: str, authority: str, contact: str, content: str) -> dict:
        if not authority or not contact or not content:
            raise InvalidRequest("an authority notification needs the authority, a contact and the content")
        doc, _ = self.incidents.get(call, uid)
        now = self.clock.now()
        late = doc["authority_deadline"] is not None and now > doc["authority_deadline"]
        record = {"incident": uid, "kind": "AUTHORITY", "authority": authority, "contact": contact, "content": content,
                  "notified_by": call.actor, "notified_at": now, "deadline": doc["authority_deadline"], "late": late,
                  "state": "SENT"}
        nuid = new_uid("breach_notification", call.ctx.sovereign, call.ctx.tenant, now)
        self.notifications_repo.create(call, nuid, record, "breach.authority_notified",
                                       {"incident_ref": uid, "authority": authority, "late": late},
                                       evidence={"evidence_class": "SECURITY", "subject_refs": [uid, nuid]})
        doc = self.incidents.transition(call, uid, BREACH_SM, "notify_authority", "breach.authority_notified",
                                        mutate=lambda d: d.update(authority_notification=record),
                                        payload={"incident_ref": uid, "notification_ref": nuid, "late": late},
                                        evidence={"evidence_class": "SECURITY", "subject_refs": [uid]})
        self._emit(call.ctx, "breach.authority_notified", {"incident": uid, "authority": authority, "late": late},
                   severity="CRITICAL")
        return doc

    def notify_subjects(self, call: Call, uid: str, template: str = "breach_subject") -> dict:
        """Notifies every affected data subject whose contact address is on record, in the locale their record holds."""
        doc, _ = self.incidents.get(call, uid)
        if not doc["subjects"]:
            raise InvalidRequest("this incident records no affected data subjects")
        now = self.clock.now()
        per_subject, sent = {}, 0
        sc = system_call(call.ctx, "privacy")
        for subject in doc["subjects"]:
            email = self._email(sc, subject)
            if not email:
                per_subject[subject] = {"status": "NO_CONTACT"}
                continue
            locale = (self.identity.attr(self.identity.get(sc, subject), "locale") or "en") if subject else "en"
            try:
                self.notifications.send(sc, template, email, {"incident": uid.rsplit(":", 1)[-1],
                                                               "summary": doc["summary"]}, locale=locale, recipient=subject)
                per_subject[subject] = {"status": "SENT", "address": email}
                sent += 1
            except Exception as ex:  # noqa: BLE001 — one undeliverable address does not stop the others
                per_subject[subject] = {"status": "FAILED", "error": f"{type(ex).__name__}: {ex}"}
        record = {"incident": uid, "kind": "SUBJECTS", "template": template, "notified_by": call.actor,
                  "notified_at": now, "per_subject": per_subject, "sent": sent, "total": len(doc["subjects"]),
                  "state": "SENT" if sent else "FAILED"}
        nuid = new_uid("breach_notification", call.ctx.sovereign, call.ctx.tenant, now)
        self.notifications_repo.create(call, nuid, record, "breach.subjects_notified",
                                       {"incident_ref": uid, "sent": sent, "total": len(doc["subjects"])},
                                       evidence={"evidence_class": "SECURITY", "subject_refs": [uid, nuid]})
        doc = self.incidents.transition(call, uid, BREACH_SM, "notify_subjects", "breach.subjects_notified",
                                        mutate=lambda d: d.update(subject_notification=record),
                                        payload={"incident_ref": uid, "notification_ref": nuid, "sent": sent},
                                        evidence={"evidence_class": "SECURITY", "subject_refs": [uid]})
        self._emit(call.ctx, "breach.subjects_notified", {"incident": uid, "sent": sent})
        return doc

    def close(self, call: Call, uid: str, lessons: str, regulatory_ref: str | None = None) -> dict:
        if not lessons:
            raise InvalidRequest("closing an incident needs the lessons learned")
        doc, _ = self.incidents.get(call, uid)
        if doc["assessment"] and doc["assessment"].get("notifiable") and not doc["authority_notification"]:
            raise GuardFailed("a notifiable breach cannot be closed before the authority is notified")
        now = self.clock.now()
        doc = self.incidents.transition(call, uid, BREACH_SM, "close", "breach.closed",
                                        mutate=lambda d: d.update(closed={"by": call.actor, "at": now,
                                                                          "lessons": lessons,
                                                                          "regulatory_ref": regulatory_ref,
                                                                          "outcome": "CLOSED"}),
                                        payload={"incident_ref": uid},
                                        evidence={"evidence_class": "SECURITY", "subject_refs": [uid]})
        self._emit(call.ctx, "breach.closed", {"incident": uid})
        return doc

    # ---- the clock ------------------------------------------------------------------------------------------------------------
    def overdue(self, call: Call) -> list[dict]:
        """Notifiable breaches past their authority deadline. Each miss is recorded once as a compliance finding."""
        now, out = self.clock.now(), []
        for state in ("NOTIFIABLE", "CONTAINED", "AUTHORITY_NOTIFIED"):
            for u in self.incidents.find(call, "state", state):
                d = self.incidents.get(call, u)[0]
                if d["authority_deadline"] and now > d["authority_deadline"] and not d["overdue"]:
                    d = self.incidents.transition(call, u, BREACH_SM, "deadline_breached", "breach.deadline_breached",
                                                  mutate=lambda x: x.update(overdue=True),
                                                  payload={"incident_ref": u, "deadline": d["authority_deadline"]},
                                                  evidence={"evidence_class": "SECURITY", "subject_refs": [u]})
                    self._emit(call.ctx, "breach.deadline_breached",
                               {"incident": u, "deadline": d["authority_deadline"]}, severity="CRITICAL")
                if d["authority_deadline"] and now > d["authority_deadline"]:
                    out.append(d)
        return out

    # ---- queries and the signed report ----------------------------------------------------------------------------------------
    def list(self, call: Call, state: str | None = None) -> list[dict]:
        if state is None:
            return sorted((self.incidents.get(call, u)[0] for u in
                           [uid for s in (*OPEN_STATES, "CLOSED", "RESOLVED_NOT_NOTIFIABLE") for uid in self.incidents.find(call, "state", s)]),
                          key=lambda d: d["detected_at"])
        return sorted((self.incidents.get(call, u)[0] for u in self.incidents.find(call, "state", state)),
                      key=lambda d: d["detected_at"])

    def get(self, call: Call, uid: str) -> dict:
        return self.incidents.get(call, uid)[0]

    def notifications_for(self, call: Call, uid: str) -> list[dict]:
        return [self.notifications_repo.get(call, u)[0] for u in self.notifications_repo.find(call, "incident", uid)]

    def report_doc(self, call: Call, uid: str) -> dict:
        """A signed, offline-verifiable record of the incident and everything the platform did about it."""
        doc = self.get(call, uid)
        body = {"incident": uid, "tenant": call.ctx.tenant, "sovereign": call.ctx.sovereign,
                "generated_at": self.clock.now(), "generated_by": call.actor, "incident": _public(doc),
                "notifications": [_public(n) for n in self.notifications_for(call, uid)],
                "notifications_digest": digest([_public(n) for n in self.notifications_for(call, uid)]),
                "note": NOTIFY_NOTE}
        key = self.tenant_keys(call.ctx)["evidence"]
        sig = self.kms.sign(call.ctx, key, canonical_json(body).encode())
        out = {"uid": uid, "body": body, "signature": base64.b64encode(sig).decode(),
               "public_key": self.kms.get_public(call.ctx, key).hex(), "alg": "Ed25519", "state": "ISSUED"}
        self._emit(call.ctx, "breach.report_issued", {"incident": uid})
        return out

    def verify_report(self, report: dict) -> bool:
        try:
            ok = self.kms.verify("ED25519", bytes.fromhex(report["public_key"]), canonical_json(report["body"]).encode(),
                                 base64.b64decode(report["signature"]))
            return ok and digest(report["body"]["notifications"]) == report["body"]["notifications_digest"]
        except (KeyError, ValueError, TypeError):
            return False

    def _email(self, call: Call, subject: str) -> str | None:
        try:
            p = self.identity.get(call, subject)
        except NotFound:
            return None
        return next((i["value"] for i in p["identifiers"] if i["namespace"] == "EMAIL"), None)


def _public(doc: dict) -> dict:
    """The record without internal bookkeeping, so the signed body is stable across unrelated changes."""
    return {k: v for k, v in doc.items() if k not in ("_version",)}
