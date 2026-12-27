"""Identity proofing and screening (architecture §05.2, §06.2.5, §07.7).

ProofingCase: COLLECTING → VALIDATING → VERIFYING → DETERMINED | MANUAL_REVIEW → DETERMINED | FAILED; DETERMINED
→ EXPIRED when the assurance's validity ends.
- Starting needs a lawful basis for the "identity_verification" purpose (biometric processing, LAW 7).
- Evidence goes to the IdentityVerificationProvider; only its checks and a digest are kept. Raw document and
  biometric payloads are never stored.
- IAL2 needs a valid passport and a liveness/face match. Confidence ≥ 0.90 determines it automatically;
  0.75–0.90 goes to manual review by someone other than the subject or the operator who assisted. Below 0.75 with a
  valid document, the case also goes to review with alternative paths rather than being rejected (biometric scores
  differ by group, tests/test_fairness.py); only scores below ATTACK_FLOOR fail as presentation attacks.
- Determination sets the principal's identity_assurance and verified name/birth date attributes, with an
  expiry from the jurisdiction profile.

ScreeningCase: SCREENING → CLEAR | POTENTIAL_HIT → CLEARED | CONFIRMED_HIT. A hit is disposed by someone other
than the operator who started the screening (SoD); a confirmed hit suspends the principal.
"""
from __future__ import annotations

from datetime import date

from ..core.errors import GuardFailed, IllegalTransition, InvalidRequest
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import DAY, digest, new_uid

CASE_SM = StateMachine("ProofingCase", {
    ("COLLECTING", "submit"): "COLLECTING", ("COLLECTING", "validate"): "VALIDATING", ("VALIDATING", "fail"): "FAILED",
    ("VALIDATING", "verify"): "VERIFYING", ("VERIFYING", "determine"): "DETERMINED", ("VERIFYING", "review"): "MANUAL_REVIEW",
    ("VERIFYING", "fail"): "FAILED", ("MANUAL_REVIEW", "determine"): "DETERMINED", ("MANUAL_REVIEW", "fail"): "FAILED",
    ("DETERMINED", "expire"): "EXPIRED"})
SCREEN_SM = StateMachine("ScreeningCase", {("SCREENING", "clear"): "CLEAR", ("SCREENING", "hit"): "POTENTIAL_HIT",
                                           ("POTENTIAL_HIT", "dispose"): "POTENTIAL_HIT", ("POTENTIAL_HIT", "clear"): "CLEARED",
                                           ("POTENTIAL_HIT", "confirm"): "CONFIRMED_HIT"})
REQUIRED = {"IAL2": ("DOCUMENT", "LIVENESS")}
PID_VCT = "urn:ucp:vct:pid"                       # a person-identification credential from an accredited issuer
AUTO, GREY = 0.90, 0.75
ATTACK_FLOOR = 0.30        # below this a biometric score is treated as a presentation attack


class ProofingService:
    def __init__(self, store, identity, consent, jurisdiction, verifier, screening_lists, clock):
        self.identity, self.consent, self.jurisdiction = identity, consent, jurisdiction
        self.verifier, self.lists, self.clock = verifier, screening_lists, clock
        self.hosted = None                        # set by the container: checks on a service's own page (proofing/external.py)
        self.credentials = None                   # set by the container: credential-based proofing
        self.cases = Repository(store, "proofing_case", clock)
        self.screenings = Repository(store, "screening_case", clock)

    def _today(self) -> str:
        return date.fromtimestamp(self.clock.now() / 1e9).isoformat()

    # ---- proofing ------------------------------------------------------------------------------------
    def start(self, call: Call, subject: str, target_ial: str = "IAL2", assisted_by: str | None = None) -> dict:
        if target_ial not in REQUIRED:
            raise InvalidRequest(f"supported target levels: {sorted(REQUIRED)}")
        ok, why = self.consent.permits(call, subject, "identity_verification")
        if not ok:
            raise GuardFailed(f"cannot start proofing: {why}")
        p = self.identity.get(call, subject)
        if p["state"] != "ACTIVE":
            raise GuardFailed("the subject is not active")
        jur = self.identity.attr(p, "jurisdiction") or self.jurisdiction.default_for(call.ctx.sovereign)
        uid = new_uid("proofing", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "principal": subject, "target_ial": target_ial, "jurisdiction": jur, "lawful_basis": why,
               "assisted_by": assisted_by, "evidence": [], "confidence": None, "reviewer": None, "ial_achieved": None,
               "valid_until": None, "state": "COLLECTING"}
        self.cases.create(call, uid, doc, "proofing.started", {"proofing_ref": uid, "subject_ref": subject, "target_ial": target_ial},
                          evidence={"evidence_class": "PROOFING", "subject_refs": [subject, uid]})
        return doc

    # ---- on the page of an identity service ---------------------------------------------------------------------
    def start_hosted(self, call: Call, return_url: str) -> dict:
        """For the signed-in person: opens a case and returns the address of the service's page."""
        if self.hosted is None or not self.hosted.ready:
            raise GuardFailed("identity checks are not set up on this server")
        case = self.start(call, call.actor)
        got = self.hosted.start(case["uid"], return_url)
        self.cases.transition(call, case["uid"], CASE_SM, "submit", "proofing.hosted.started", mutate=lambda d: d.update(hosted={k: got[k] for k in ("provider", "session")}),
                              payload={"proofing_ref": case["uid"]})
        self.hosted.remember(got["provider"], got["session"], call, case["uid"])
        return {"case": case["uid"], "url": got["url"]}

    def refresh_hosted(self, call: Call, uid: str) -> dict:
        """Takes over the outcome from the service, asked directly. Safe to repeat; what a webhook says is only a hint to look."""
        doc, _ = self.cases.get(call, uid)
        if not doc.get("hosted") or doc["state"] != "COLLECTING":
            return {"state": doc["state"], "url": None}
        r = self.hosted.result(doc["hosted"]["provider"], doc["hosted"]["session"], uid)
        if r["outcome"] == "PENDING":
            return {"state": doc["state"], "url": r["url"]}
        a, ok = r["attributes"], r["outcome"] == "VERIFIED"
        item = {"type": "HOSTED", "digest": digest(a), "checks": [{"name": "document_and_person", "result": "PASS" if ok else "FAIL"}], "confidence": 0.95 if ok else 0.0,
                "at": self.clock.now(), "attributes": {**a, "document_number_digest": None}, "service": r["service"]}
        self.cases.transition(call, uid, CASE_SM, "submit", "proofing.evidence.submitted", mutate=lambda d: d.update(evidence=[item]), payload={"proofing_ref": uid, "type": "HOSTED"})
        self.cases.transition(call, uid, CASE_SM, "validate", "proofing.evidence.validating", payload={"proofing_ref": uid})
        if not ok or not (a["given_names"] or a["surname"]):
            done = self.cases.transition(call, uid, CASE_SM, "fail", "proofing.evidence.failed", mutate=lambda d: d.update(failure=["HOSTED_CHECK"]), payload={"proofing_ref": uid})
        else:
            self.cases.transition(call, uid, CASE_SM, "verify", "proofing.evidence.validated", payload={"proofing_ref": uid})
            done = self._determine(call, uid, item["confidence"], reviewer=None)
        return {"state": done["state"], "url": None}

    def submit(self, call: Call, uid: str, evidence_type: str, payload: dict) -> dict:
        doc, _ = self.cases.get(call, uid)
        if call.actor not in (doc["principal"], doc["assisted_by"]):
            raise GuardFailed("only the subject or the assisting operator can submit evidence")
        if doc["state"] != "COLLECTING":
            raise IllegalTransition(f"proofing case is {doc['state']}")
        if evidence_type == "CREDENTIAL":
            return self._from_credential(call, uid, doc, payload)
        if self.verifier is None:                 # scores typed in by the person themselves prove nothing
            raise GuardFailed("identity checks are not set up on this server")
        if evidence_type not in REQUIRED[doc["target_ial"]]:
            raise InvalidRequest(f"evidence type must be one of {REQUIRED[doc['target_ial']]} or CREDENTIAL")
        if evidence_type == "DOCUMENT":
            res = self.verifier.verify_document(call.ctx, payload, self._today())
        else:
            doc_attrs = next((e.get("attributes") for e in doc["evidence"] if e["type"] == "DOCUMENT"), None)
            if doc_attrs is None:
                raise GuardFailed("submit the document before the liveness capture")
            res = self.verifier.verify_liveness(call.ctx, payload, doc_attrs)
        item = {"type": evidence_type, "digest": digest(payload), "checks": res["checks"], "confidence": res["confidence"],
                "at": self.clock.now()}
        if evidence_type == "DOCUMENT" and res.get("attributes"):                # keep what proofing establishes, not the image
            a = res["attributes"]
            item["attributes"] = {"surname": a["surname"], "given_names": a["given_names"], "birth_date": a["birth_date"],
                                  "nationality": a["nationality"], "document_number_digest": digest(a["document_number"])}
        evidence = [e for e in doc["evidence"] if e["type"] != evidence_type] + [item]
        doc = self.cases.transition(call, uid, CASE_SM, "submit", "proofing.evidence.submitted", mutate=lambda d: d.update(evidence=evidence),
                                    payload={"proofing_ref": uid, "type": evidence_type, "checks": res["checks"]})
        document_failed = evidence_type == "DOCUMENT" and any(c["result"] != "PASS" for c in res["checks"])
        if document_failed or {e["type"] for e in evidence} >= set(REQUIRED[doc["target_ial"]]):
            return self._evaluate(call, uid)          # a failed document ends the case before any biometric capture
        return doc

    def _from_credential(self, call: Call, uid: str, doc: dict, payload: dict) -> dict:
        """A high-assurance PID credential, presented by the subject themselves, establishes IAL2 without a document scan."""
        if self.credentials is None:
            raise GuardFailed("credential-based proofing is not configured")
        r = self.credentials.verified_for(call, payload.get("request_id", ""), doc["principal"], PID_VCT, min_assurance="HIGH")
        c = r["claims"]
        item = {"type": "CREDENTIAL", "digest": digest(payload), "checks": [{"name": "credential_verified", "result": "PASS"},
                                                                          {"name": "issuer_assurance_high", "result": "PASS"}],
                "confidence": 0.99, "at": self.clock.now(),
                "attributes": {"surname": c["family_name"], "given_names": c["given_name"], "birth_date": c["birth_date"],
                               "nationality": c.get("nationality", ""), "document_number_digest": digest(r["subject"])}}
        self.cases.transition(call, uid, CASE_SM, "submit", "proofing.evidence.submitted", mutate=lambda d: d.update(evidence=[item]),
                              payload={"proofing_ref": uid, "type": "CREDENTIAL", "issuer": r["issuer"]})
        self.cases.transition(call, uid, CASE_SM, "validate", "proofing.evidence.validating", payload={"proofing_ref": uid})
        self.cases.transition(call, uid, CASE_SM, "verify", "proofing.evidence.validated", payload={"proofing_ref": uid})
        return self._determine(call, uid, 0.99, reviewer=None)

    def _evaluate(self, call: Call, uid: str) -> dict:
        self.cases.transition(call, uid, CASE_SM, "validate", "proofing.evidence.validating", payload={"proofing_ref": uid})
        doc, _ = self.cases.get(call, uid)
        failed = [f"{e['type']}:{c['name']}" for e in doc["evidence"] for c in e["checks"] if c["result"] != "PASS"]
        if any(f.startswith("DOCUMENT:") for f in failed):
            return self.cases.transition(call, uid, CASE_SM, "fail", "proofing.evidence.failed",
                                         mutate=lambda d: d.update(failure=failed), payload={"proofing_ref": uid, "failed_checks": failed})
        self.cases.transition(call, uid, CASE_SM, "verify", "proofing.evidence.validated", payload={"proofing_ref": uid})
        confidence = round(min(e["confidence"] for e in doc["evidence"]), 4)
        if confidence >= AUTO and not failed:
            return self._determine(call, uid, confidence, reviewer=None)
        if confidence >= GREY:
            return self.cases.transition(call, uid, CASE_SM, "review", "proofing.review.required",
                                         mutate=lambda d: d.update(confidence=confidence), payload={"proofing_ref": uid, "confidence": confidence})
        if confidence >= ATTACK_FLOOR:
            # The document passed and only the biometric score is short. Vendor scores run lower for some groups
            # (tests/test_fairness.py), so the platform does not reject on that alone: a person reviews it and can offer an
            # alternative path (assisted or in-person proofing, a high-assurance credential). Clear attacks still fail below.
            return self.cases.transition(call, uid, CASE_SM, "review", "proofing.review.required",
                                         mutate=lambda d: d.update(confidence=confidence, review_reason="BIOMETRIC_BELOW_THRESHOLD",
                                                                   alternatives=["ASSISTED", "IN_PERSON", "CREDENTIAL"]),
                                         payload={"proofing_ref": uid, "confidence": confidence, "reason": "BIOMETRIC_BELOW_THRESHOLD"})
        return self.cases.transition(call, uid, CASE_SM, "fail", "proofing.assurance.failed",
                                     mutate=lambda d: d.update(confidence=confidence, failure=failed or ["LOW_CONFIDENCE"]),
                                     payload={"proofing_ref": uid, "confidence": confidence})

    def _determine(self, call: Call, uid: str, confidence: float, reviewer: str | None) -> dict:
        doc, _ = self.cases.get(call, uid)
        valid_until = self.clock.now() + self.jurisdiction.profile(doc["jurisdiction"])["proofing_validity_days"] * DAY
        attrs = next(e["attributes"] for e in doc["evidence"] if e["type"] in ("DOCUMENT", "CREDENTIAL", "HOSTED"))
        known = {k: attrs[k] for k in ("birth_date", "nationality") if attrs[k]}
        self.identity.set_attributes(system_call(call.ctx, "proofing"), doc["principal"],
                                     {"identity_assurance": doc["target_ial"], "identity_assurance_until": valid_until,
                                      "legal_name": f"{attrs['given_names']} {attrs['surname']}".strip(), **known}, "PROOFING_" + doc["target_ial"])
        return self.cases.transition(call, uid, CASE_SM, "determine", "proofing.assurance.determined",
                                     mutate=lambda d: d.update(confidence=confidence, reviewer=reviewer, ial_achieved=d["target_ial"],
                                                               valid_until=valid_until),
                                     payload={"proofing_ref": uid, "ial": doc["target_ial"], "reviewer_ref": reviewer},
                                     evidence={"evidence_class": "PROOFING", "subject_refs": [doc["principal"], uid]})

    def review(self, call: Call, uid: str, decision: str) -> dict:
        doc, _ = self.cases.get(call, uid)
        if doc["state"] != "MANUAL_REVIEW":
            raise IllegalTransition(f"proofing case is {doc['state']}")
        if call.actor in (doc["principal"], doc["assisted_by"]):
            raise GuardFailed("the reviewer must be someone other than the subject and the assisting operator (SoD)")
        if decision == "APPROVE":
            return self._determine(call, uid, doc["confidence"], reviewer=call.actor)
        if decision == "REJECT":
            return self.cases.transition(call, uid, CASE_SM, "fail", "proofing.assurance.failed",
                                         mutate=lambda d: d.update(reviewer=call.actor, failure=["REVIEWER_REJECTED"]),
                                         payload={"proofing_ref": uid, "reviewer_ref": call.actor})
        raise InvalidRequest("decision must be APPROVE or REJECT")

    def pending_reviews(self, call: Call) -> list[dict]:
        return [self.cases.get(call, u)[0] for u in self.cases.find(call, "state", "MANUAL_REVIEW")]

    def get(self, call: Call, uid: str) -> dict:
        return self.cases.get(call, uid)[0]

    # ---- screening -------------------------------------------------------------------------------------
    def screen(self, call: Call, subject: str) -> dict:
        p = self.identity.get(call, subject)
        name = self.identity.attr(p, "legal_name") or p["display_name"]
        hits = self.lists.search(call.ctx, name, self.identity.attr(p, "birth_date"))
        uid = new_uid("screening", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "subject": subject, "lists": self.lists.lists(), "operator": call.actor, "state": "SCREENING",
               "hits": [dict(h, disposition="OPEN", disposed_by=None) for h in hits]}
        self.screenings.create(call, uid, doc, "screening.started", {"screening_ref": uid, "subject_ref": subject},
                               evidence={"evidence_class": "SCREENING", "subject_refs": [subject, uid]})
        if hits:
            return self.screenings.transition(call, uid, SCREEN_SM, "hit", "screening.hit.detected",
                                              payload={"screening_ref": uid, "hits": [h["hit_ref"] for h in hits]})
        return self.screenings.transition(call, uid, SCREEN_SM, "clear", "screening.cleared", payload={"screening_ref": uid})

    def dispose(self, call: Call, uid: str, hit_ref: str, disposition: str, rationale: str) -> dict:
        doc, _ = self.screenings.get(call, uid)
        if call.actor in (doc["operator"], doc["subject"]):
            raise GuardFailed("a hit must be disposed by someone other than the operator who started the screening (SoD)")
        if disposition not in ("CLEARED", "CONFIRMED") or not rationale:
            raise InvalidRequest("disposition must be CLEARED or CONFIRMED, with a rationale")
        if not any(h["hit_ref"] == hit_ref and h["disposition"] == "OPEN" for h in doc["hits"]):
            raise InvalidRequest("no open hit with that reference")

        def apply(d):
            for h in d["hits"]:
                if h["hit_ref"] == hit_ref:
                    h.update(disposition=disposition, disposed_by=call.actor, rationale_digest=digest(rationale))
        doc = self.screenings.transition(call, uid, SCREEN_SM, "dispose", f"screening.hit.{disposition.lower()}", mutate=apply,
                                         payload={"screening_ref": uid, "hit_ref": hit_ref, "disposition": disposition})
        if disposition == "CONFIRMED":
            sc = system_call(call.ctx, "screening")
            if self.identity.get(sc, doc["subject"])["state"] == "ACTIVE":
                self.identity.suspend(sc, doc["subject"], "SCREENING_CONFIRMED_HIT")
            return self.screenings.transition(call, uid, SCREEN_SM, "confirm", "screening.hit.confirmed", payload={"screening_ref": uid})
        if all(h["disposition"] != "OPEN" for h in doc["hits"]):
            return self.screenings.transition(call, uid, SCREEN_SM, "clear", "screening.cleared", payload={"screening_ref": uid})
        return doc
