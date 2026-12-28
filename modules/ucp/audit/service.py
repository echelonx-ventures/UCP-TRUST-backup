"""Audit (architecture §24.4.3 Audit Service, §06.9.5, §20.10): auditor views, evidence packages and continuous audit rules.

Engagements
- An external auditor is a principal in the tenant with no administrative authority. An engagement gives them read-only
  access to evidence of named classes over a named period, for a bounded number of days. It is proposed by one
  administrator and approved by another (LAW 10); the auditor sees nothing until then, and nothing after it ends.
- Every read through an engagement is itself recorded as AUDIT_ACCESS evidence.

Packages
- A package is a self-verifying export: the records in scope (details included unless shredded), the hash chain links
  needed to check them, the latest seal covering them, and a manifest signed with the tenant's evidence key.
  `verify_package` needs only the package itself: it recomputes every record hash, checks each link, the seal signature
  and the manifest signature.

Continuous audit rules
- A rule counts evidence records that match (class, action prefix, outcome) per actor within a sliding window and raises
  a finding when the count reaches a threshold, or flags any single match (threshold 1) for sensitive actions such as
  break-glass use. Findings are stored once per (rule, actor, window start) and closed by someone other than the actor.
"""
from __future__ import annotations

import base64
import hashlib
import json

from ucp_contracts import GENESIS

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine
from ..core.util import DAY, canonical_json, digest, new_uid

ENGAGEMENT_SM = StateMachine("AuditEngagement", {
    ("PROPOSED", "approve"): "ACTIVE", ("PROPOSED", "cancel"): "CANCELLED", ("ACTIVE", "end"): "ENDED", ("ACTIVE", "expire"): "ENDED",
})
FINDING_SM = StateMachine("AuditFinding", {("OPEN", "close"): "CLOSED"})
MINUTE = 60_000_000_000
MAX_ENGAGEMENT_DAYS = 90


def _at(rec: dict) -> int:
    return rec.get("occurred_at") or rec.get("recorded_at") or 0


class AuditService:
    def __init__(self, store, evidence, ledger, identity, kms, clock, tenant_keys):
        self.evidence, self.ledger, self.identity = evidence, ledger, identity
        self.kms, self.clock, self.tenant_keys = kms, clock, tenant_keys
        self.store = store
        self.engagements = Repository(store, "audit_engagement", clock)
        self.rules = Repository(store, "audit_rule", clock)
        self.findings = Repository(store, "audit_finding", clock)

    # ---- engagements ----------------------------------------------------------------------------------------
    def propose(self, call: Call, auditor: str, firm: str, classes: list[str], period_from: int, period_to: int, days: int = 30) -> dict:
        a = self.identity.get(call, auditor)
        if a["state"] != "ACTIVE":
            raise GuardFailed("the auditor must be an active principal")
        if auditor == call.actor:
            raise GuardFailed("an auditor cannot propose their own engagement")
        if not classes or not all(isinstance(c, str) for c in classes):
            raise InvalidRequest("classes must list evidence classes (for example GOVERNANCE, ACCESS, BREAK_GLASS, DECISION)")
        if not isinstance(period_from, int) or not isinstance(period_to, int) or period_from >= period_to:
            raise InvalidRequest("period_from must be before period_to (nanoseconds)")
        if not 1 <= int(days) <= MAX_ENGAGEMENT_DAYS:
            raise InvalidRequest(f"days must be 1–{MAX_ENGAGEMENT_DAYS}")
        now = self.clock.now()
        uid = new_uid("audit_engagement", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "auditor": auditor, "firm": firm, "classes": sorted(set(classes)), "period_from": period_from,
               "period_to": period_to, "days": int(days), "proposed_by": call.actor, "approved_by": None, "state": "PROPOSED",
               "ends_at": None, "reads": 0}
        self.engagements.create(call, uid, doc, "audit.engagement.proposed", {"engagement_ref": uid, "auditor_ref": auditor, "firm": firm},
                                evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid, auditor]})
        return doc

    def approve(self, call: Call, uid: str) -> dict:
        doc = self.engagements.get(call, uid)[0]
        if call.actor in (doc["proposed_by"], doc["auditor"]):
            raise GuardFailed("an engagement is approved by someone other than its proposer and the auditor (LAW 10)")
        ends = self.clock.now() + doc["days"] * DAY
        return self.engagements.transition(call, uid, ENGAGEMENT_SM, "approve", "audit.engagement.approved",
                                           mutate=lambda d: d.update(approved_by=call.actor, ends_at=ends),
                                           payload={"engagement_ref": uid, "ends_at": ends},
                                           evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid, doc["auditor"]]})

    def end(self, call: Call, uid: str) -> dict:
        return self.engagements.transition(call, uid, ENGAGEMENT_SM, "end", "audit.engagement.ended",
                                           mutate=lambda d: d.update(ended_by=call.actor, ended_at=self.clock.now()),
                                           payload={"engagement_ref": uid})

    def get(self, call: Call, uid: str) -> dict:
        return self.engagements.get(call, uid)[0]

    def _active_for(self, call: Call, uid: str) -> dict:
        doc = self.engagements.get(call, uid)[0]
        if doc["auditor"] != call.actor:
            raise NotFound("no such engagement")                # do not confirm other people's engagements exist
        if doc["state"] == "ACTIVE" and self.clock.now() >= doc["ends_at"]:
            doc = self.engagements.transition(call, uid, ENGAGEMENT_SM, "expire", "audit.engagement.expired", payload={"engagement_ref": uid})
        if doc["state"] != "ACTIVE":
            raise GuardFailed(f"the engagement is {doc['state']}")
        return doc

    def _in_scope(self, eng: dict, rec: dict) -> bool:
        return rec.get("evidence_class") in eng["classes"] and eng["period_from"] <= _at(rec) < eng["period_to"]

    def _record_read(self, call: Call, eng: dict, what: str, count: int) -> None:
        self.evidence.append(call.ctx, {"evidence_class": "AUDIT_ACCESS", "action": f"audit.{what}", "actor_ref": call.actor,
                                        "subject_refs": [eng["uid"]], "outcome": "PERMIT", "occurred_at": self.clock.now(),
                                        "correlation_id": call.correlation_id, "details": {"engagement": eng["uid"], "records": count}})

    def records(self, call: Call, uid: str, action_prefix: str | None = None) -> list[dict]:
        """The auditor's view: in-scope records only, with details unless they were shredded."""
        eng = self._active_for(call, uid)
        start = self.evidence.first_since(call.ctx, eng["period_from"])               # nothing is recorded before it happens
        out = [self.evidence.with_details(call.ctx, r) for r in self.evidence.records(call.ctx, with_details=False, start=start)
               if self._in_scope(eng, r) and (not action_prefix or r.get("action", "").startswith(action_prefix))]
        self._record_read(call, eng, "records_read", len(out))
        return out

    # ---- packages ----------------------------------------------------------------------------------------------
    def package(self, call: Call, uid: str) -> dict:
        eng = self._active_for(call, uid)
        items, pos = [], self.evidence.first_since(call.ctx, eng["period_from"])
        while batch := self.ledger.read(call.ctx, "evidence", pos, 1000):
            pos = batch[-1].position + 1
            for r in batch:
                rec = json.loads(r.data)
                if not self._in_scope(eng, rec):
                    continue
                payload = self.ledger.get_payload(call.ctx, rec.get("payload_ref", ""))
                items.append({"position": r.position, "data": base64.b64encode(r.data).decode(), "prev_hash": r.prev_hash.hex(),
                              "record_hash": r.record_hash.hex(), "details": json.loads(payload) if payload is not None else None})
        seals = [self.store.load(call.ctx, "evidence_seal", s)[0] for s in self.store.query(call.ctx, "evidence_seal", "segment", "evidence")]
        last = max(items, key=lambda i: i["position"])["position"] if items else -1
        covering = sorted((s for s in seals if s["up_to"] >= last), key=lambda s: s["up_to"])
        seal = covering[0] if covering else None
        seal_head = None
        if seal is not None:
            rec = self.ledger.read(call.ctx, "evidence", seal["up_to"], 1)
            seal_head = rec[0].record_hash.hex() if rec else None
        manifest = {"engagement": eng["uid"], "auditor": eng["auditor"], "firm": eng["firm"], "classes": eng["classes"],
                    "period": [eng["period_from"], eng["period_to"]], "tenant": call.ctx.tenant, "generated_at": self.clock.now(),
                    "records": len(items), "items_digest": digest([[i["position"], i["record_hash"]] for i in items]),
                    "seal": seal and {k: seal[k] for k in ("segment", "up_to", "head_hash", "sealed_at", "key_ref", "signature", "public_key")},
                    "seal_head_hash": seal_head}
        key = self.tenant_keys(call.ctx)["evidence"]
        sig = self.kms.sign(call.ctx, key, canonical_json(manifest).encode())
        self._record_read(call, eng, "package_exported", len(items))
        return {"manifest": manifest, "items": items, "signature": base64.b64encode(sig).decode(),
                "public_key": self.kms.get_public(call.ctx, key).hex(), "alg": "Ed25519"}

    @staticmethod
    def verify_package(pkg: dict) -> dict:
        """Verifies a package offline: record hashes, chain links between consecutive positions, detail digests, the seal
        and the manifest signature. Needs nothing from the platform."""
        from ucp_kernel.crypto import ed25519
        problems = []
        try:
            m = pkg["manifest"]
            if not ed25519.verify(bytes.fromhex(pkg["public_key"]), canonical_json(m).encode(), base64.b64decode(pkg["signature"])):
                problems.append("manifest signature invalid")
            prev_item = None
            for it in pkg["items"]:
                data = base64.b64decode(it["data"])
                if hashlib.sha256(bytes.fromhex(it["prev_hash"]) + data).hexdigest() != it["record_hash"]:
                    problems.append(f"record {it['position']}: hash does not match its content")
                if prev_item and prev_item["position"] + 1 == it["position"] and prev_item["record_hash"] != it["prev_hash"]:
                    problems.append(f"record {it['position']}: does not link to {prev_item['position']}")
                if it["position"] == 0 and it["prev_hash"] != GENESIS.hex():
                    problems.append("record 0 does not start from genesis")
                rec = json.loads(data)
                if it["details"] is not None and digest(it["details"]) != rec.get("payload_digest"):
                    problems.append(f"record {it['position']}: details do not match the recorded digest")
                prev_item = it
            if m["items_digest"] != digest([[i["position"], i["record_hash"]] for i in pkg["items"]]):
                problems.append("item list differs from the manifest")
            s = m.get("seal")
            if s:
                body = {k: s[k] for k in ("segment", "up_to", "head_hash", "sealed_at", "key_ref")}
                if not ed25519.verify(bytes.fromhex(s["public_key"]), canonical_json(body).encode(), bytes.fromhex(s["signature"])):
                    problems.append("seal signature invalid")
                if m.get("seal_head_hash") != s["head_hash"]:
                    problems.append("seal head does not match the ledger")
        except (KeyError, ValueError, TypeError) as ex:
            problems.append(f"malformed package: {type(ex).__name__}")
        return {"ok": not problems, "problems": problems, "records": len(pkg.get("items", []))}

    # ---- continuous audit rules ------------------------------------------------------------------------------------
    def define_rule(self, call: Call, name: str, evidence_class: str | None, action_prefix: str | None, outcome: str | None,
                    threshold: int, window_minutes: int, severity: str = "MEDIUM") -> dict:
        if not name or len(name) > 64:
            raise InvalidRequest("name is required")
        if not (evidence_class or action_prefix or outcome):
            raise InvalidRequest("a rule needs at least one of evidence_class, action_prefix, outcome")
        if not 1 <= int(threshold) <= 10_000 or not 1 <= int(window_minutes) <= 7 * 24 * 60:
            raise InvalidRequest("threshold must be 1–10000 and window_minutes 1–10080")
        if severity not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            raise InvalidRequest("severity must be LOW, MEDIUM, HIGH or CRITICAL")
        doc = {"name": name, "evidence_class": evidence_class, "action_prefix": action_prefix, "outcome": outcome,
               "threshold": int(threshold), "window_minutes": int(window_minutes), "severity": severity, "state": "ACTIVE", "scanned_to": -1}
        self.rules.create(call, name, doc, "audit.rule.defined", {"rule": name}, evidence={"evidence_class": "GOVERNANCE"})
        return doc

    def _matches(self, rule: dict, rec: dict) -> bool:
        return ((not rule["evidence_class"] or rec.get("evidence_class") == rule["evidence_class"])
                and (not rule["action_prefix"] or rec.get("action", "").startswith(rule["action_prefix"]))
                and (not rule["outcome"] or rec.get("outcome") == rule["outcome"]))

    def _scan_from(self, call: Call, names: list[str]) -> int:
        """What is new, and before it one window (plus an hour, for records that arrive late) of what was already scanned."""
        starts = []
        for rule in (self.rules.get(call, n)[0] for n in names):
            last = self.ledger.read(call.ctx, "evidence", rule["scanned_to"], 1) if rule["scanned_to"] >= 0 else []
            starts.append(self.evidence.first_since(call.ctx, json.loads(last[0].data)["recorded_at"] - (rule["window_minutes"] + 60) * MINUTE) if last else 0)
        return min(starts)

    def evaluate(self, call: Call) -> list[dict]:
        """Scans evidence recorded since each rule's last scan and raises findings. Idempotent."""
        names = self.rules.find(call, "state", "ACTIVE")
        records = self.evidence.records(call.ctx, with_details=False, start=self._scan_from(call, names)) if names else []
        new = []
        for name in names:
            rule, v = self.rules.get(call, name)
            hits: dict = {}
            window = rule["window_minutes"] * MINUTE
            for r in records:
                if self._matches(rule, r):
                    hits.setdefault(r.get("actor_ref") or "?", []).append(r)
            for actor, rs in sorted(hits.items()):
                rs.sort(key=lambda r: r["position"])
                i = 0
                for j, r in enumerate(rs):
                    while _at(r) - _at(rs[i]) > window:
                        i += 1
                    if j - i + 1 >= rule["threshold"] and r["position"] > rule["scanned_to"]:
                        start = rs[i]
                        fid = f"{name}:{digest([actor, start['position']])[:24]}"
                        try:
                            self.findings.get(call, fid)
                            continue
                        except NotFound:
                            pass
                        doc = {"uid": fid, "rule": name, "severity": rule["severity"], "actor": actor, "count": j - i + 1,
                               "first_position": start["position"], "last_position": r["position"], "raised_at": self.clock.now(),
                               "state": "OPEN"}
                        self.findings.create(call, fid, doc, "audit.finding.raised",
                                             {"finding_ref": fid, "rule": name, "actor_ref": actor, "severity": rule["severity"]},
                                             evidence={"evidence_class": "COMPLIANCE", "subject_refs": [fid, actor]})
                        new.append(doc)
            if records and records[-1]["position"] > rule["scanned_to"]:
                rule["scanned_to"] = records[-1]["position"]
                self.rules.update(call, name, v, rule, "audit.rule.scanned", {"rule": name, "to": rule["scanned_to"]})
        return new

    def open_findings(self, call: Call) -> list[dict]:
        return [self.findings.get(call, u)[0] for u in self.findings.find(call, "state", "OPEN")]

    def close_finding(self, call: Call, uid: str, resolution: str) -> dict:
        doc = self.findings.get(call, uid)[0]
        if call.actor == doc["actor"]:
            raise GuardFailed("a finding about you is closed by someone else")
        if not resolution:
            raise InvalidRequest("a resolution is required")
        return self.findings.transition(call, uid, FINDING_SM, "close", "audit.finding.closed",
                                        mutate=lambda d: d.update(resolution=resolution, closed_by=call.actor, closed_at=self.clock.now()),
                                        payload={"finding_ref": uid})
