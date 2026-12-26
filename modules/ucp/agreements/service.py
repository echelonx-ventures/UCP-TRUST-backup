"""Contracts, plans and quotas (architecture §24.4.2 Contract Service and Entitlement Service: product/plan entitlement
engine and quota meters; §05.9).

- Plans are the product catalogue: the features a plan unlocks and its quota meters ({limit, period: DAY | MONTH | TOTAL}).
- A contract binds a counterparty organization to a plan for a period. Its terms are fixed by a SHA-256 digest when it is
  registered; each counterparty signatory signs that digest with Ed25519 and the signature is verified against the key
  registered for them. When every signatory has signed, someone other than the person who registered it approves it,
  and the platform countersigns with the tenant's authority key. Only then does it derive anything.
- Entitlements are derived, never granted by hand: an organization has a feature while it has an active contract in
  effect whose plan includes it. Terminating or expiring the contract removes them with no further step.
- Quota meters count usage per organization, meter and period. `consume` is atomic (optimistic concurrency), refuses
  usage beyond the limit with QUOTA_EXCEEDED, and is idempotent by key, so a retried call is not charged twice.
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import re

from ..core.errors import AlreadyExists, ConflictVersion, DomainError, GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine
from ..core.util import canonical_json, new_uid
from ucp_kernel.crypto import ed25519

CONTRACT_SM = StateMachine("Contract", {
    ("AWAITING_SIGNATURES", "sign"): "AWAITING_SIGNATURES", ("AWAITING_SIGNATURES", "signed"): "AWAITING_APPROVAL",
    ("AWAITING_APPROVAL", "approve"): "ACTIVE", ("AWAITING_SIGNATURES", "withdraw"): "WITHDRAWN",
    ("AWAITING_APPROVAL", "withdraw"): "WITHDRAWN", ("ACTIVE", "terminate"): "TERMINATED",
})
CODE_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,62}$")
PERIODS = ("DAY", "MONTH", "TOTAL")
IDEMPOTENCY_MEMORY = 1000


class QuotaExceeded(DomainError):
    code, status = "QUOTA_EXCEEDED", 429


def _period_start(now_ns: int, period: str) -> str:
    d = dt.datetime.fromtimestamp(now_ns / 1e9, tz=dt.timezone.utc)
    return {"DAY": d.strftime("%Y-%m-%d"), "MONTH": d.strftime("%Y-%m"), "TOTAL": "all"}[period]


class AgreementService:
    def __init__(self, store, identity, kms, clock, tenant_keys):
        self.identity, self.kms, self.clock, self.tenant_keys = identity, kms, clock, tenant_keys
        self.plans = Repository(store, "plan", clock)
        self.contracts = Repository(store, "contract", clock)
        self.usage = Repository(store, "quota_usage", clock)

    # ---- plans ------------------------------------------------------------------------------------------------
    def define_plan(self, call: Call, code: str, name: str, features: list[str], quotas: dict | None = None) -> dict:
        if not CODE_RE.match(code or ""):
            raise InvalidRequest("plan code must be lower-case letters, digits, '.', '-' or '_'")
        if not isinstance(features, list) or not all(isinstance(f, str) and CODE_RE.match(f) for f in features):
            raise InvalidRequest("features must be a list of feature codes")
        quotas = quotas or {}
        for meter, q in quotas.items():
            if not CODE_RE.match(meter) or not isinstance(q, dict) or q.get("period") not in PERIODS \
                    or not isinstance(q.get("limit"), int) or q["limit"] < 0:
                raise InvalidRequest(f"quota {meter} must be {{limit: integer ≥ 0, period: {'|'.join(PERIODS)}}}")
        doc = {"code": code, "name": name, "features": sorted(set(features)), "quotas": quotas, "state": "ACTIVE"}
        self.plans.create(call, code, doc, "contract.plan.defined", {"plan": code})
        return doc

    def plan(self, call: Call, code: str) -> dict:
        return self.plans.get(call, code)[0]

    # ---- contracts --------------------------------------------------------------------------------------------
    @staticmethod
    def terms_digest(terms: str) -> str:
        return hashlib.sha256(terms.encode()).hexdigest()

    def register(self, call: Call, counterparty: str, plan: str, terms: str, effective_from: int, effective_until: int | None,
                 signatories: list[dict]) -> dict:
        org = self.identity.get(call, counterparty)
        if not org["principal_type"].startswith("PRN.ORG"):
            raise InvalidRequest("the counterparty must be an organization principal (PRN.ORG.*)")
        self.plan(call, plan)
        if not terms or len(terms) > 200_000:
            raise InvalidRequest("terms are required (at most 200,000 characters)")
        if not isinstance(effective_from, int) or (effective_until is not None and (not isinstance(effective_until, int)
                                                                                    or effective_until <= effective_from)):
            raise InvalidRequest("effective_from and effective_until are nanosecond timestamps, until after from")
        if not isinstance(signatories, list) or not signatories:
            raise InvalidRequest("at least one counterparty signatory is required")
        sigs = []
        for s in signatories:
            try:
                pk = bytes.fromhex(s["public_key"])
            except (KeyError, TypeError, ValueError):
                raise InvalidRequest("each signatory needs {name, public_key: 64 hex characters (Ed25519)}") from None
            if len(pk) != 32 or not s.get("name"):
                raise InvalidRequest("each signatory needs {name, public_key: 64 hex characters (Ed25519)}")
            sigs.append({"name": s["name"], "public_key": pk.hex(), "signature": None, "signed_at": None})
        now = self.clock.now()
        uid = new_uid("contract", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "counterparty": counterparty, "plan": plan, "terms": terms, "terms_digest": self.terms_digest(terms),
               "effective_from": effective_from, "effective_until": effective_until, "signatories": sigs, "registered_by": call.actor,
               "approved_by": None, "countersignature": None, "state": "AWAITING_SIGNATURES"}
        self.contracts.create(call, uid, doc, "contract.registered", {"contract_ref": uid, "counterparty_ref": counterparty, "plan": plan,
                                                                    "terms_digest": doc["terms_digest"]},
                              evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid, counterparty]})
        return doc

    def sign(self, call: Call, uid: str, signatory: str, signature_hex: str) -> dict:
        doc = self.contracts.get(call, uid)[0]
        s = next((x for x in doc["signatories"] if x["name"] == signatory), None)
        if s is None:
            raise NotFound(f"{signatory} is not a signatory of this contract")
        if s["signature"]:
            raise GuardFailed(f"{signatory} has already signed")
        try:
            ok = ed25519.verify(bytes.fromhex(s["public_key"]), bytes.fromhex(doc["terms_digest"]), bytes.fromhex(signature_hex))
        except (ValueError, TypeError):
            ok = False
        if not ok:
            raise GuardFailed("the signature does not verify against the signatory's key and the contract's terms")
        last = sum(1 for x in doc["signatories"] if x["signature"]) + 1 == len(doc["signatories"])

        def apply(d):
            for x in d["signatories"]:
                if x["name"] == signatory:
                    x.update(signature=signature_hex.lower(), signed_at=self.clock.now())
        return self.contracts.transition(call, uid, CONTRACT_SM, "signed" if last else "sign", "contract.signed", mutate=apply,
                                         payload={"contract_ref": uid, "signatory": signatory, "complete": last},
                                         evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid, doc["counterparty"]]})

    def approve(self, call: Call, uid: str) -> dict:
        doc = self.contracts.get(call, uid)[0]
        if call.actor == doc["registered_by"]:
            raise GuardFailed("a contract is approved by someone other than the person who registered it (LAW 10)")
        if doc["state"] != "AWAITING_APPROVAL":
            raise GuardFailed(f"contract is {doc['state']}")
        body = {"contract": uid, "terms_digest": doc["terms_digest"], "counterparty": doc["counterparty"], "plan": doc["plan"],
                "signatures": [x["signature"] for x in doc["signatories"]], "approved_by": call.actor, "at": self.clock.now()}
        key = self.tenant_keys(call.ctx)["authority"]
        counter = {"body": body, "signature": base64.b64encode(self.kms.sign(call.ctx, key, canonical_json(body).encode())).decode(),
                   "public_key": self.kms.get_public(call.ctx, key).hex()}
        return self.contracts.transition(call, uid, CONTRACT_SM, "approve", "contract.activated",
                                         mutate=lambda d: d.update(approved_by=call.actor, countersignature=counter),
                                         payload={"contract_ref": uid, "plan": doc["plan"], "counterparty_ref": doc["counterparty"]},
                                         evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid, doc["counterparty"]]})

    def terminate(self, call: Call, uid: str, reason: str) -> dict:
        if not reason:
            raise InvalidRequest("a reason is required")
        return self.contracts.transition(call, uid, CONTRACT_SM, "terminate", "contract.terminated",
                                         mutate=lambda d: d.update(terminated_at=self.clock.now(), terminated_by=call.actor, reason=reason),
                                         payload={"contract_ref": uid, "reason": reason},
                                         evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid]})

    def get(self, call: Call, uid: str) -> dict:
        return self.contracts.get(call, uid)[0]

    def verify(self, call: Call, uid: str) -> dict:
        """Re-checks the terms digest, every counterparty signature and the platform countersignature."""
        doc = self.get(call, uid)
        problems = []
        if self.terms_digest(doc["terms"]) != doc["terms_digest"]:
            problems.append("terms changed after registration")
        for s in doc["signatories"]:
            if s["signature"] and not ed25519.verify(bytes.fromhex(s["public_key"]), bytes.fromhex(doc["terms_digest"]), bytes.fromhex(s["signature"])):
                problems.append(f"signature of {s['name']} does not verify")
        cs = doc["countersignature"]
        if cs and not self.kms.verify(call.ctx, "ED25519", bytes.fromhex(cs["public_key"]), canonical_json(cs["body"]).encode(),
                                      base64.b64decode(cs["signature"])):
            problems.append("platform countersignature does not verify")
        return {"ok": not problems, "problems": problems, "state": doc["state"]}

    # ---- derived entitlements ------------------------------------------------------------------------------------
    def in_effect(self, call: Call, counterparty: str) -> list[dict]:
        now = self.clock.now()
        return [d for d in (self.contracts.get(call, u)[0] for u in self.contracts.find(call, "counterparty", counterparty))
                if d["state"] == "ACTIVE" and d["effective_from"] <= now and (d["effective_until"] is None or now < d["effective_until"])]

    def entitlements_of(self, call: Call, counterparty: str) -> dict:
        features, quotas, sources = set(), {}, []
        for c in self.in_effect(call, counterparty):
            p = self.plan(call, c["plan"])
            features |= set(p["features"])
            for meter, q in p["quotas"].items():
                cur = quotas.get(meter)
                if cur is None or (q["period"] == cur["period"] and q["limit"] > cur["limit"]):
                    quotas[meter] = dict(q)
            sources.append({"contract": c["uid"], "plan": c["plan"]})
        return {"counterparty": counterparty, "features": sorted(features), "quotas": quotas, "sources": sources}

    def entitled(self, call: Call, counterparty: str, feature: str) -> bool:
        return feature in self.entitlements_of(call, counterparty)["features"]

    def consume(self, call: Call, counterparty: str, meter: str, amount: int = 1, idempotency_key: str | None = None) -> dict:
        if not isinstance(amount, int) or amount < 1:
            raise InvalidRequest("amount must be a positive integer")
        ent = self.entitlements_of(call, counterparty)
        q = ent["quotas"].get(meter)
        if q is None:
            raise GuardFailed(f"no contract in effect gives {meter}")
        period = _period_start(self.clock.now(), q["period"])
        key = f"{counterparty}|{meter}|{period}"
        for _ in range(10):
            try:
                doc, v = self.usage.get(call, key)
            except NotFound:
                doc, v = {"uid": key, "counterparty": counterparty, "meter": meter, "period": period, "used": 0, "keys": [], "state": "OPEN"}, 0
            if idempotency_key and idempotency_key in doc["keys"]:
                return {"meter": meter, "period": period, "used": doc["used"], "limit": q["limit"], "replayed": True}
            if doc["used"] + amount > q["limit"]:
                raise QuotaExceeded(f"{meter}: {doc['used']} of {q['limit']} used this period", meter=meter, period=period,
                                    used=doc["used"], limit=q["limit"])
            doc["used"] += amount
            if idempotency_key:
                doc["keys"] = (doc["keys"] + [idempotency_key])[-IDEMPOTENCY_MEMORY:]
            try:
                if v == 0:
                    self.usage.create(call, key, doc, "contract.quota.consumed", {"meter": meter, "used": doc["used"]})
                else:
                    self.usage.update(call, key, v, doc, "contract.quota.consumed", {"meter": meter, "used": doc["used"]})
                return {"meter": meter, "period": period, "used": doc["used"], "limit": q["limit"], "replayed": False}
            except (ConflictVersion, AlreadyExists):
                continue                               # another writer got there first: reload and re-check the limit
        raise ConflictVersion("quota meter under too much contention")
