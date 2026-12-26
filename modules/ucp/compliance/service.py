"""Compliance (architecture §24.4.2 Compliance Service, §20): regulation library, applicability engine, control tests,
posture calculator and report builder.

- The regulation library maps each automated control to the requirements it gives evidence for (GDPR, CCPA/CPRA, DPDP,
  HIPAA, PCI DSS, ISO/IEC 27001, SOC 2, NIST SP 800-53).
- The applicability engine works out which regimes apply to a tenant from its compliance profile: where it operates,
  its industries, and the certifications it pursues.
- Control tests run against live tenant state (never self-declared): every result is stored and recorded as COMPLIANCE
  evidence, so a regression shows up as a failing control with the failing items named.
- Posture is per regime: applicable controls passing, failing and their score (GREEN when every control passes, AMBER
  at 80 % or more, RED below).
- Reports are signed with the tenant's evidence key and verifiable offline. They are technical evidence for assessors,
  not a certification or a legal opinion; counsel and auditors decide.
"""
from __future__ import annotations

import base64

from ..core.errors import InvalidRequest, NotFound
from ..core.store import Call, Repository
from ..core.util import DAY, HOUR, canonical_json, digest, new_uid

REGIMES = ("GDPR", "CCPA", "DPDP", "HIPAA", "PCI-DSS", "ISO27001", "SOC2", "NIST-800-53")
JURISDICTION_REGIMES = {"EU": "GDPR", "EEA": "GDPR", "UK": "GDPR", "US-CA": "CCPA", "IN": "DPDP"}
INDUSTRY_REGIMES = {"HEALTHCARE": "HIPAA", "PAYMENTS": "PCI-DSS", "RETAIL": "PCI-DSS", "GOVERNMENT": "NIST-800-53"}
CERTIFICATIONS = ("ISO27001", "SOC2", "NIST-800-53", "PCI-DSS")

# control id -> (title, {regime: requirement reference})
CONTROLS = {
    "AC-01": ("Administrators sign in with phishing-resistant authenticators",
              {"SOC2": "CC6.1", "ISO27001": "A.8.5", "NIST-800-53": "IA-2(1)", "PCI-DSS": "8.4.2", "HIPAA": "164.312(d)"}),
    "AC-02": ("No standing assignments of critical roles",
              {"SOC2": "CC6.3", "ISO27001": "A.8.2", "NIST-800-53": "AC-6(5)", "PCI-DSS": "7.2.2", "HIPAA": "164.308(a)(4)"}),
    "AC-03": ("Segregation-of-duties rules hold for every principal",
              {"SOC2": "CC6.3", "ISO27001": "A.5.3", "NIST-800-53": "AC-5", "PCI-DSS": "7.2.1"}),
    "AC-04": ("Suspended and departed principals hold no access",
              {"SOC2": "CC6.2", "ISO27001": "A.5.18", "NIST-800-53": "AC-2(3)", "PCI-DSS": "8.2.6", "HIPAA": "164.308(a)(3)(ii)(C)",
               "GDPR": "Art. 32(1)(b)", "DPDP": "s. 8(5)"}),
    "AC-05": ("Access certifications are decided within 30 days",
              {"SOC2": "CC6.2", "ISO27001": "A.5.18", "NIST-800-53": "AC-2(j)", "PCI-DSS": "7.2.4"}),
    "AU-01": ("The evidence ledger verifies end to end",
              {"SOC2": "CC7.2", "ISO27001": "A.8.15", "NIST-800-53": "AU-9", "PCI-DSS": "10.3.2", "HIPAA": "164.312(b)",
               "GDPR": "Art. 5(2)", "CCPA": "§1798.185(a)(15)", "DPDP": "s. 8(4)"}),
    "AU-02": ("Evidence is sealed at least every 24 hours",
              {"SOC2": "CC7.2", "ISO27001": "A.8.15", "NIST-800-53": "AU-10", "PCI-DSS": "10.3.4"}),
    "PA-01": ("Break-glass use is reviewed within 72 hours",
              {"SOC2": "CC6.1", "ISO27001": "A.8.2", "NIST-800-53": "AC-2(2)", "PCI-DSS": "8.2.2", "HIPAA": "164.312(a)(2)(ii)"}),
    "CM-01": ("Active policies were approved by someone other than their author",
              {"SOC2": "CC8.1", "ISO27001": "A.8.32", "NIST-800-53": "CM-3", "PCI-DSS": "6.5.1"}),
    "BC-01": ("Continuity plans are exercised on schedule",
              {"SOC2": "A1.3", "ISO27001": "A.5.30", "NIST-800-53": "CP-4", "HIPAA": "164.308(a)(7)(ii)(D)"}),
    "PR-01": ("Data subject requests are answered by their deadline",
              {"GDPR": "Art. 12(3)", "CCPA": "§1798.130(a)(2)", "DPDP": "s. 13", "HIPAA": "164.524(b)(2)"}),
}
REPORT_NOTE = ("Automated technical control evidence generated from live platform state. It is not a certification, an "
               "attestation or a legal opinion; qualified assessors and counsel decide compliance.")


class ComplianceService:
    def __init__(self, store, kms, clock, tenant_keys, *, identity, authn, authority, entitlements, governance, evidence, policy,
                 privileged, continuity, privacy):
        self.kms, self.clock, self.tenant_keys = kms, clock, tenant_keys
        self.identity, self.authn, self.authority, self.entitlements = identity, authn, authority, entitlements
        self.governance, self.evidence, self.policy = governance, evidence, policy
        self.privileged, self.continuity, self.privacy = privileged, continuity, privacy
        self.store = store
        self.profiles = Repository(store, "compliance_profile", clock)
        self.runs = Repository(store, "control_run", clock)
        self.reports = Repository(store, "compliance_report", clock)
        self.integrity_hook: list = []       # fn(ctx, ok, detail): the SIEM exporter is told when the chain fails

    # ---- applicability ---------------------------------------------------------------------------------------
    def set_profile(self, call: Call, jurisdictions: list[str], industries: list[str] | None = None,
                    certifications: list[str] | None = None) -> dict:
        jurisdictions = sorted({j.upper() for j in jurisdictions or []})
        industries = sorted({i.upper() for i in industries or []})
        certifications = sorted({c.upper() for c in certifications or []})
        bad = [c for c in certifications if c not in CERTIFICATIONS]
        if bad:
            raise InvalidRequest(f"unknown certification(s) {bad}; use {list(CERTIFICATIONS)}")
        doc = {"uid": "profile", "jurisdictions": jurisdictions, "industries": industries, "certifications": certifications,
               "state": "ACTIVE", "set_by": call.actor, "set_at": self.clock.now()}
        try:
            _, v = self.profiles.get(call, "profile")
            self.profiles.update(call, "profile", v, doc, "compliance.profile.changed", {"regimes": self.applicable(doc)})
        except NotFound:
            self.profiles.create(call, "profile", doc, "compliance.profile.set", {"regimes": self.applicable(doc)})
        return {**doc, "regimes": self.applicable(doc)}

    def profile(self, call: Call) -> dict:
        try:
            doc = self.profiles.get(call, "profile")[0]
        except NotFound:
            doc = {"jurisdictions": [], "industries": [], "certifications": ["SOC2", "ISO27001"], "state": "DEFAULT"}
        return {**doc, "regimes": self.applicable(doc)}

    @staticmethod
    def applicable(profile: dict) -> list[str]:
        out = set(profile.get("certifications", []))
        for j in profile.get("jurisdictions", []):
            r = JURISDICTION_REGIMES.get(j) or JURISDICTION_REGIMES.get(j.split("-")[0])
            if r:
                out.add(r)
        for i in profile.get("industries", []):
            if i in INDUSTRY_REGIMES:
                out.add(INDUSTRY_REGIMES[i])
        return [r for r in REGIMES if r in out]

    @staticmethod
    def library() -> list[dict]:
        return [{"control": cid, "title": t, "requirements": reqs} for cid, (t, reqs) in CONTROLS.items()]

    # ---- control tests -------------------------------------------------------------------------------------------
    def _active_grants(self, call: Call) -> list[dict]:
        now = self.clock.now()
        return [g for g in (self.authority.grants.get(call, u)[0] for u in self.authority.grants.find(call, "state", "ACTIVE"))
                if g["valid_until"] is None or g["valid_until"] > now]

    def _test(self, call: Call, cid: str, grants: list[dict]) -> tuple[str, list]:
        """(PASS | FAIL, failing items) for one control."""
        now = self.clock.now()
        if cid == "AC-01":
            admins = {g["grantee"] for g in grants if g["grant_type"] == "ADMIN_AUTHORITY"}
            bad = []
            for p in sorted(admins):
                doc = self.identity.get(call, p)
                if not doc["principal_type"].startswith("PRN.HUM") or doc["state"] != "ACTIVE":
                    continue
                if not any(a["tier"] == "PHISHING_RESISTANT" for a in self.authn.list_authenticators(call, p)):
                    bad.append({"principal": p, "issue": "no phishing-resistant authenticator"})
            return ("FAIL" if bad else "PASS"), bad
        if cid == "AC-02":
            critical = {r["name"] for r in self.entitlements.all_roles(call) if r["risk_rating"] == "CRITICAL"}
            bad = [{"principal": g["grantee"], "role": g["payload"]["role"], "grant": g["uid"]} for g in grants
                   if g["grant_type"] == "ROLE_ASSIGNMENT" and g["payload"]["role"] in critical and g["valid_until"] is None]
            return ("FAIL" if bad else "PASS"), bad
        if cid == "AC-03":
            held: dict = {}
            for g in grants:
                if g["grant_type"] == "ROLE_ASSIGNMENT" and not g["payload"].get("sod_exception"):
                    held.setdefault(g["grantee"], set()).add(g["payload"]["role"])
            bad = []
            for rule in self.entitlements.all_sod(call):
                for p, roles in sorted(held.items()):
                    both = sorted(roles & set(rule["roles"]))
                    if len(both) >= 2:
                        bad.append({"principal": p, "rule": rule["name"], "roles": both})
            return ("FAIL" if bad else "PASS"), bad
        if cid == "AC-04":
            bad = []
            for g in grants:
                st = self.identity.get(call, g["grantee"])["state"]
                if st in ("SUSPENDED", "DEACTIVATED", "DECEASED", "ERASED"):
                    bad.append({"principal": g["grantee"], "state": st, "grant": g["uid"]})
            return ("FAIL" if bad else "PASS"), bad
        if cid == "AC-05":
            items = [self.governance.items.get(call, u)[0] for u in self.governance.items.find(call, "state", "OPEN")]
            bad = [{"item": i["uid"], "principal": i["principal"], "role": i["role"]} for i in items
                   if now - i.get("opened_at", now) > 30 * DAY]
            return ("FAIL" if bad else "PASS"), bad
        if cid == "AU-01":
            v = self.evidence.verify(call.ctx)
            if not v["ok"]:
                for fn in self.integrity_hook:
                    fn(call.ctx, False, v)
            return ("PASS" if v["ok"] else "FAIL"), ([] if v["ok"] else [v])
        if cid == "AU-02":
            pos, _ = self.evidence.ledger.head(call.ctx, "evidence")
            seals = [self.store.load(call.ctx, "evidence_seal", r)[0] for r in self.store.query(call.ctx, "evidence_seal", "segment", "evidence")]
            last = max(seals, key=lambda s: s["sealed_at"]) if seals else None
            stale = pos >= 0 and (last is None or (last["up_to"] < pos and now - last["sealed_at"] > 24 * HOUR))
            return ("FAIL" if stale else "PASS"), ([{"head": pos, "last_seal": last and last["sealed_at"]}] if stale else [])
        if cid == "PA-01":
            bad = [{"activation": d["uid"], "requester": d["requester"], "review_due": d["review_due"]}
                   for d in self.privileged.overdue_reviews(call)]
            return ("FAIL" if bad else "PASS"), bad
        if cid == "CM-01":
            bad = []
            for p in self.policy.list(call):
                a = p.get("active")
                if a and (not a["approvals"] or any(x["approver"] == a["author"] for x in a["approvals"])):
                    bad.append({"policy": p["name"], "version": a["version"]})
            return ("FAIL" if bad else "PASS"), bad
        if cid == "BC-01":
            bad = [{"plan": d["uid"], "name": d["name"]} for d in self.continuity.overdue_tests(call)]
            return ("FAIL" if bad else "PASS"), bad
        if cid == "PR-01":
            bad = [{"dsr": d["uid"], "deadline": d["deadline"]} for d in self.privacy.overdue(call)]
            return ("FAIL" if bad else "PASS"), bad
        raise NotFound(f"no control {cid}")

    def run_tests(self, call: Call, controls: list[str] | None = None) -> dict:
        """Runs control tests now and stores the run. A control whose test itself errors is ERROR, never PASS."""
        wanted = controls or list(CONTROLS)
        unknown = [c for c in wanted if c not in CONTROLS]
        if unknown:
            raise InvalidRequest(f"unknown controls {unknown}")
        grants = self._active_grants(call)
        now = self.clock.now()
        results = []
        for cid in wanted:
            try:
                status, items = self._test(call, cid, grants)
            except Exception as ex:  # noqa: BLE001 — a broken test is a finding, not a pass
                status, items = "ERROR", [{"error": f"{type(ex).__name__}: {ex}"}]
            results.append({"control": cid, "title": CONTROLS[cid][0], "status": status, "failing": items[:50], "failing_count": len(items)})
        uid = new_uid("control_run", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "run_at": now, "by": call.actor, "results": results, "state": "LATEST" if controls is None else "PARTIAL"}
        if controls is None:
            for old in self.runs.find(call, "state", "LATEST"):
                d, v = self.runs.get(call, old)
                self.runs.update(call, old, v, {**d, "state": "SUPERSEDED"}, "compliance.run.superseded", {"run_ref": old})
        self.runs.create(call, uid, doc, "compliance.controls.tested",
                         {"run_ref": uid, "failed": [r["control"] for r in results if r["status"] != "PASS"]},
                         evidence={"evidence_class": "COMPLIANCE", "subject_refs": [uid]})
        return doc

    def latest_run(self, call: Call) -> dict | None:
        runs = [self.runs.get(call, u)[0] for u in self.runs.find(call, "state", "LATEST")]
        return max(runs, key=lambda r: r["run_at"]) if runs else None

    def run_if_due(self, call: Call, every_ns: int = DAY) -> int:
        last = self.latest_run(call)
        if last and self.clock.now() - last["run_at"] < every_ns:
            return 0
        return len(self.run_tests(call)["results"])

    # ---- posture and reports -------------------------------------------------------------------------------------
    def posture(self, call: Call, run: dict | None = None) -> dict:
        run = run or self.latest_run(call) or self.run_tests(call)
        prof = self.profile(call)
        status = {r["control"]: r["status"] for r in run["results"]}
        regimes = {}
        for reg in prof["regimes"]:
            ctrls = [cid for cid, (_, reqs) in CONTROLS.items() if reg in reqs]
            passing = [c for c in ctrls if status.get(c) == "PASS"]
            failing = [{"control": c, "requirement": CONTROLS[c][1][reg], "status": status.get(c, "NOT_TESTED")}
                       for c in ctrls if status.get(c) != "PASS"]
            score = round(100 * len(passing) / len(ctrls), 1) if ctrls else 100.0
            regimes[reg] = {"controls": len(ctrls), "passing": len(passing), "score": score, "failing": failing,
                            "status": "GREEN" if not failing else "AMBER" if score >= 80 else "RED"}
        return {"run_ref": run["uid"], "run_at": run["run_at"], "profile": {k: prof[k] for k in ("jurisdictions", "industries", "certifications")},
                "regimes": regimes}

    def report(self, call: Call) -> dict:
        run = self.run_tests(call)
        body = {"tenant": call.ctx.tenant, "sovereign": call.ctx.sovereign, "generated_at": self.clock.now(), "generated_by": call.actor,
                "posture": self.posture(call, run), "results_digest": digest(run["results"]), "note": REPORT_NOTE}
        key = self.tenant_keys(call.ctx)["evidence"]
        sig = self.kms.sign(call.ctx, key, canonical_json(body).encode())
        uid = new_uid("compliance_report", call.ctx.sovereign, call.ctx.tenant, body["generated_at"])
        doc = {"uid": uid, "body": body, "results": run["results"], "signature": base64.b64encode(sig).decode(),
               "public_key": self.kms.get_public(call.ctx, key).hex(), "alg": "Ed25519", "state": "ISSUED"}
        self.reports.create(call, uid, doc, "compliance.report.issued", {"report_ref": uid},
                            evidence={"evidence_class": "COMPLIANCE", "subject_refs": [uid]})
        return doc

    def verify_report(self, call: Call, report: dict) -> bool:
        try:
            ok_sig = self.kms.verify(call.ctx, "ED25519", bytes.fromhex(report["public_key"]), canonical_json(report["body"]).encode(),
                                     base64.b64decode(report["signature"]))
            return ok_sig and digest(report["results"]) == report["body"]["results_digest"]
        except (KeyError, ValueError, TypeError):
            return False
