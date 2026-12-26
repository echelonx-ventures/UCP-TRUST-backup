"""Consent and lawful basis (architecture §05.15, §06.6.1, §06.6.7, §07.13, LAW 7).

- Templates are versioned notices, per-purpose (bundled consent is not allowed) and immutable once published;
  every locale the template's jurisdictions require must be present.
- A consent record keeps each purpose's choice separately, who gave it (the subject, or a guardian with a
  recorded relationship), the notice version and locale shown, and a receipt signed with the tenant's consent
  key so the subject can prove what they agreed to.
- Withdrawal is per purpose; it publishes `consent.withdrawn` naming the processors, which is how withdrawal
  propagates (LAW 7), and records the propagation deadline.
- `permits(subject, purpose)` answers the compliance gate: a lawful-basis record for the purpose, or a live
  consent that grants it.
"""
from __future__ import annotations

import base64

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine
from ..core.util import DAY, HOUR, canonical_json, digest, new_uid

CONSENT_SM = StateMachine("Consent", {
    ("GRANTED", "withdraw_some"): "PARTIALLY_WITHDRAWN", ("PARTIALLY_WITHDRAWN", "withdraw_some"): "PARTIALLY_WITHDRAWN",
    ("GRANTED", "withdraw_all"): "WITHDRAWN", ("PARTIALLY_WITHDRAWN", "withdraw_all"): "WITHDRAWN",
    ("GRANTED", "supersede"): "SUPERSEDED", ("PARTIALLY_WITHDRAWN", "supersede"): "SUPERSEDED",
    ("GRANTED", "expire"): "EXPIRED", ("PARTIALLY_WITHDRAWN", "expire"): "EXPIRED",
})
LIVE = ("GRANTED", "PARTIALLY_WITHDRAWN")
BASES = ("CONSENT", "CONTRACT", "LEGAL_OBLIGATION", "VITAL_INTEREST", "PUBLIC_TASK", "LEGITIMATE_INTEREST", "LEGITIMATE_USE")
PROPAGATION_SLA = 24 * HOUR


class ConsentService:
    def __init__(self, store, kms, identity, jurisdiction, clock, tenant_keys):
        self.kms = kms
        self.identity = identity
        self.jurisdiction = jurisdiction
        self.clock = clock
        self.tenant_keys = tenant_keys
        self.templates = Repository(store, "consent_template", clock)
        self.records = Repository(store, "consent_record", clock)
        self.bases = Repository(store, "lawful_basis", clock)
        self.withdrawal_observers: list = []     # fn(call, subject, purposes): the decision cache invalidates (LAW 7 gate)

    # ---- templates ---------------------------------------------------------------------------------
    def publish_template(self, call: Call, key: str, version: str, purposes: list[dict], data_categories: list[str],
                         texts: dict, jurisdictions: list[str], controller: str, processors: list[str] | None = None,
                         expires_days: int | None = None) -> dict:
        """purposes: [{code, description}], texts: {locale: notice text}."""
        if not purposes or len({p["code"] for p in purposes}) != len(purposes):
            raise InvalidRequest("a template needs at least one purpose, each listed once (no bundling)")
        if not data_categories:
            raise InvalidRequest("data_categories are required")
        for j in jurisdictions or []:
            self.jurisdiction.profile(j)
        if not jurisdictions:
            raise InvalidRequest("at least one jurisdiction is required")
        missing = self.jurisdiction.required_locales(jurisdictions) - set(texts)
        if missing:
            raise InvalidRequest(f"notice text missing for required locale(s): {sorted(missing)}")
        self.identity.get(call, controller)
        uid = f"{key}@{version}"
        doc = {"uid": uid, "key": key, "version": version, "purposes": purposes, "data_categories": sorted(set(data_categories)),
               "texts": texts, "jurisdictions": sorted(jurisdictions), "controller": controller, "processors": processors or [],
               "granularity": "PER_PURPOSE", "expires_days": expires_days, "state": "ACTIVE", "published_at": self.clock.now()}
        self.templates.create(call, uid, doc, "consent.template.published", {"template": key, "version": version,
                                                                            "purposes": [p["code"] for p in purposes]})
        return doc

    def template(self, call: Call, key: str, version: str | None = None) -> dict:
        if version:
            return self.templates.get(call, f"{key}@{version}")[0]
        docs = [self.templates.get(call, u)[0] for u in self.templates.find(call, "key", key)]
        if not docs:
            raise NotFound(f"no consent template {key}")
        return max(docs, key=lambda d: d["published_at"])

    # ---- consent records ---------------------------------------------------------------------------------
    def _key(self, call: Call) -> str:
        keys = self.tenant_keys(call.ctx)
        return keys.get("consent") or keys["evidence"]

    def grant(self, call: Call, subject: str, template_key: str, choices: dict, locale: str, channel: str = "WEB",
              given_by: str | None = None, guardian_relationship: str | None = None, ui_digest: str | None = None,
              version: str | None = None) -> dict:
        t = self.template(call, template_key, version)
        codes = [p["code"] for p in t["purposes"]]
        unknown = set(choices) - set(codes)
        if unknown:
            raise InvalidRequest(f"unknown purposes: {sorted(unknown)}")
        if locale not in t["texts"]:
            raise InvalidRequest(f"the notice was not published in {locale}")
        given_by = given_by or subject
        if given_by != subject and not guardian_relationship:
            raise GuardFailed("consent given by someone else needs a recorded guardian or fiduciary relationship")
        now = self.clock.now()
        for old in self.for_subject(call, subject):
            if old["template_key"] == template_key and old["state"] in LIVE:
                self.records.transition(call, old["uid"], CONSENT_SM, "supersede", "consent.superseded",
                                        payload={"consent_ref": old["uid"], "by_version": t["version"]})
        uid = new_uid("consent", call.ctx.sovereign, call.ctx.tenant, now)
        purposes = [{"purpose": c, "granted": bool(choices.get(c, False))} for c in codes]
        doc = {"uid": uid, "data_subject": subject, "given_by": given_by, "guardian_relationship": guardian_relationship,
               "controller": t["controller"], "processors": t["processors"], "purposes": purposes, "data_categories": t["data_categories"],
               "template": t["uid"], "template_key": template_key, "locale_shown": locale, "jurisdictions": t["jurisdictions"],
               "capture": {"channel": channel, "method": "EXPLICIT_CHOICE", "ui_digest": ui_digest or digest(t["texts"][locale]), "at": now},
               "expires_at": now + t["expires_days"] * DAY if t["expires_days"] else None, "state": "GRANTED", "withdrawals": []}
        doc["receipt"] = self._receipt(call, doc, t, locale)
        self.records.create(call, uid, doc, "consent.granted",
                            {"consent_ref": uid, "subject_ref": subject, "template": t["uid"],
                             "granted": [p["purpose"] for p in purposes if p["granted"]],
                             "declined": [p["purpose"] for p in purposes if not p["granted"]]},
                            evidence={"evidence_class": "CONSENT", "subject_refs": [subject, uid]})
        return doc

    def _receipt(self, call: Call, doc: dict, t: dict, locale: str) -> dict:
        body = {"consent_ref": doc["uid"], "issued_to": doc["data_subject"], "controller": doc["controller"],
                "template": t["uid"], "locale": locale, "purposes": doc["purposes"], "issued_at": doc["capture"]["at"],
                "summary": "; ".join(f"{p['purpose']}: {'yes' if p['granted'] else 'no'}" for p in doc["purposes"])}
        body["consent_digest"] = digest({k: doc[k] for k in ("uid", "data_subject", "given_by", "purposes", "template", "capture")})
        key = self._key(call)
        sig = self.kms.sign(call.ctx, key, canonical_json(body).encode())
        return {**body, "signature": base64.b64encode(sig).decode(), "public_key": self.kms.get_public(call.ctx, key).hex(), "alg": "Ed25519"}

    def verify_receipt(self, call: Call, receipt: dict) -> bool:
        body = {k: v for k, v in receipt.items() if k not in ("signature", "public_key", "alg")}
        try:
            expected = self.kms.get_public(call.ctx, self._key(call)).hex()
            return receipt.get("public_key") == expected and self.kms.verify(
                call.ctx, "ED25519", bytes.fromhex(expected), canonical_json(body).encode(), base64.b64decode(receipt.get("signature", "")))
        except (ValueError, TypeError):
            return False

    def withdraw(self, call: Call, consent_uid: str, purposes: list[str] | None = None) -> dict:
        doc, _ = self.records.get(call, consent_uid)
        if call.actor not in (doc["data_subject"], doc["given_by"]) and not call.actor.startswith("urn:ucp:system:"):
            raise GuardFailed("only the data subject or the person who consented can withdraw it")
        granted = [p["purpose"] for p in doc["purposes"] if p["granted"]]
        target = set(purposes or granted)
        if not target <= set(granted):
            raise InvalidRequest(f"not currently granted: {sorted(target - set(granted))}")
        remaining = set(granted) - target
        now = self.clock.now()

        def apply(d):
            for p in d["purposes"]:
                if p["purpose"] in target:
                    p["granted"] = False
            d["withdrawals"].append({"purposes": sorted(target), "at": now, "by": call.actor, "propagate_by": now + PROPAGATION_SLA})
        out = self.records.transition(call, consent_uid, CONSENT_SM, "withdraw_some" if remaining else "withdraw_all", "consent.withdrawn",
                                      mutate=apply, payload={"consent_ref": consent_uid, "subject_ref": doc["data_subject"],
                                                             "purposes": sorted(target), "processors": doc["processors"],
                                                             "propagate_by": now + PROPAGATION_SLA},
                                      evidence={"evidence_class": "CONSENT", "subject_refs": [doc["data_subject"], consent_uid]})
        for fn in self.withdrawal_observers:
            fn(call, doc["data_subject"], sorted(target))
        return out

    def for_subject(self, call: Call, subject: str) -> list[dict]:
        out = [self.records.get(call, u)[0] for u in self.records.find(call, "data_subject", subject)]
        return sorted(out, key=lambda d: d["capture"]["at"])

    def _expire_if_due(self, call: Call, doc: dict) -> dict:
        if doc["state"] in LIVE and doc["expires_at"] and self.clock.now() >= doc["expires_at"]:
            return self.records.transition(call, doc["uid"], CONSENT_SM, "expire", "consent.expired", payload={"consent_ref": doc["uid"]})
        return doc

    # ---- lawful basis ---------------------------------------------------------------------------------------
    def record_lawful_basis(self, call: Call, purpose: str, basis: str, jurisdictions: list[str], approved_by: str,
                            assessment_ref: str | None = None, valid_days: int | None = None) -> dict:
        if basis not in BASES or basis == "CONSENT":
            raise InvalidRequest(f"basis must be one of {[b for b in BASES if b != 'CONSENT']} (consent is recorded per subject)")
        if basis in ("LEGITIMATE_INTEREST", "LEGITIMATE_USE") and not assessment_ref:
            raise InvalidRequest("legitimate interest and legitimate use need a balancing assessment reference")
        for j in jurisdictions:
            self.jurisdiction.profile(j)
        if self.identity.get(call, approved_by)["state"] != "ACTIVE":
            raise GuardFailed("approver must be an active principal")
        now = self.clock.now()
        uid = new_uid("lawful_basis", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "purpose": purpose, "basis": basis, "jurisdictions": sorted(jurisdictions), "approved_by": approved_by,
               "assessment_ref": assessment_ref, "valid_until": now + valid_days * DAY if valid_days else None, "state": "ACTIVE"}
        self.bases.create(call, uid, doc, "lawful_basis.recorded", {"purpose": purpose, "basis": basis, "approved_by": approved_by})
        return doc

    def permits(self, call: Call, subject: str, purpose: str) -> tuple[bool, str]:
        """LAW 7 check: is there a lawful basis to process this subject's data for this purpose?"""
        now = self.clock.now()
        for u in self.bases.find(call, "purpose", purpose):
            b = self.bases.get(call, u)[0]
            if b["state"] == "ACTIVE" and (b["valid_until"] is None or now < b["valid_until"]):
                return True, f"lawful basis {b['basis']} ({u})"
        for doc in self.for_subject(call, subject):
            doc = self._expire_if_due(call, doc)
            if doc["state"] in LIVE and any(p["purpose"] == purpose and p["granted"] for p in doc["purposes"]):
                return True, f"consent {doc['uid']}"
        return False, f"no consent or other lawful basis for purpose {purpose} (LAW 7)"
