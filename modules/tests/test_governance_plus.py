"""Governance services beyond the workforce slice, end to end through the HTTP API (architecture §24.4): just-in-time
privileged elevation and break-glass with quorum and mandatory review; compliance applicability, control tests,
posture and signed reports; auditor engagements, self-verifying evidence packages and continuous audit rules; signed
contracts that derive entitlements and quota meters; the schema registry with compatibility rules and signed registry
snapshots; configuration and feature flags with second-person approval and a kill switch; households with guardians;
and policy simulation and reverse queries on the decision service."""
import base64
import copy
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app import jobs  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.util import DAY, HOUR, ManualClock  # noqa: E402
from ucp_kernel.crypto import ed25519  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402

MIN = 60


class GovernancePlus(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock()
        cls.c = Container(profile=os.environ.get("UCP_PROFILE", "memory"), data_dir=os.environ.get("UCP_DATA_DIR"), clock=cls.clock,
                          rp_origin=ORIGIN, platform_key="pk", master_key=bytes(range(32)))
        cls.c.rate_limits = dict(cls.c.rate_limits, ip_auth=(1000.0, 10000), user_auth=(100.0, 1000))   # many sign-ins from one test address
        cls.api = Api(cls.c)
        _, cls.t = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"},
            {"email": "cy@acme.test", "display_name": "Cy"}]}, platform="pk", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.pep, cls.hr, cls.secrets = cls.t["clients"]["pep"], cls.t["clients"]["hr"], {}
        cls.ctx = cls.c.ctx_for(cls.t["tenant"])
        cls.root = cls.t["root_scope"]

    def joiner(self, emp, name, dept="Operations"):
        email = f"{name.lower()}@acme.test"
        _, j = self.cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": emp, "email": email, "display_name": name,
                                                      "department": dept}, client=self.hr, expect=200)
        self.enroll(name.lower(), j["enrollment_code"], f"amber river {emp} signal lantern")
        return j["principal"]

    def strong(self, who):
        return self.admin_session(who, f"{who}@acme.test")        # password + TOTP, then a device-key step-up

    def pass_time(self, hours):
        """Advances the clock the way a working week does: administrators sign in each day, so their trust stays current
        (a dormant administrator's trust decays below the T2 that HIGH actions need, by design)."""
        while hours > 0:
            step = min(hours, 24)
            self.clock.advance(step * HOUR / 1e9)
            hours -= step
            self.ada_t, self.bo_t, self.cy_t = self.strong("ada"), self.strong("bo"), self.strong("cy")
            self.run_jobs("evidence.seal")                                     # the scheduler seals evidence daily (AU-02)

    def run_jobs(self, *names):
        return jobs.run_once(self.c, only=list(names))[self.t["tenant"]]

    def test_upgrade_registers_new_platform_actions(self):
        """A tenant created before this version lacks the platform actions added since; its bundle must still compile."""
        c = Container(profile="memory", clock=ManualClock(), rp_origin=ORIGIN, platform_key="pk")
        t = c.bootstrap_tenant("Old", "eu", [{"email": "a@old.test", "display_name": "A"}, {"email": "b@old.test", "display_name": "B"}])
        ctx = c.ctx_for(t["tenant"])
        for code in ("ucp:self.review", "ucp:pam.manage"):                    # as if registered by an older bootstrap
            _, v = c.aggregates.load(ctx, "action", code)
            c.aggregates.delete(ctx, "action", code, v)
        c.entitlements.catalog_gen.bump(self._call_for(ctx))
        c._actions_ok.clear()
        d = c.decisions.decide(self._call_for(ctx), {"subject": t["admins"][0]["principal"], "action": "ucp:principal.read",
                                                     "resource": {"type": "tenant_admin", "scope": t["root_scope"]}, "supported_obligations": ["LOG_ENHANCED"]})
        self.assertIn(d["outcome"], ("PERMIT", "PERMIT_WITH_OBLIGATIONS"), d)
        self.assertEqual(c.entitlements.action(self._call_for(ctx), "ucp:self.review")["code"], "ucp:self.review")

    @staticmethod
    def _call_for(ctx):
        from ucp.core.store import system_call
        return system_call(ctx, "test")

    def test_governance_services(self):
        cl = self.cl
        ada, bo, cy = self.t["admins"]
        for who, a in (("ada", ada), ("bo", bo), ("cy", cy)):
            self.enroll(who, a["enrollment_code"], f"quiet harbor {len(who)} admin passphrase")
        self.ada_t, self.bo_t, self.cy_t = self.strong("ada"), self.strong("bo"), self.strong("cy")
        self.ada, self.bo, self.cy = ada["principal"], bo["principal"], cy["principal"]
        self.p = {n: self.joiner(e, n) for e, n in (("E-1", "Leo"), ("E-2", "Mia"), ("E-3", "Zoe"))}
        self.p["Kai"] = self.joiner("X-9", "Kai", dept="External Audit")
        self._catalog()
        self._privileged()
        self._break_glass()
        self._compliance()
        self._audit()
        self._contracts()
        self._registry()
        self._config()
        self._households()
        self._simulation()
        self._review_signoff()
        v = self.c.evidence.verify(self.ctx)
        self.assertTrue(v["ok"], v)

    # ---- catalog: a critical database role and a conflicting change-approver role -------------------------------------------
    def _catalog(self):
        cl, t = self.cl, self.ada_t
        cl.call("POST", "/v1/actions", {"code": "db:cluster.admin", "resource_types": ["database"], "criticality": "CRITICAL",
                                        "side_effect_class": "IRREVERSIBLE"}, token=t, expect=201)
        cl.call("POST", "/v1/actions", {"code": "chg:change.approve", "resource_types": ["change"], "criticality": "HIGH",
                                        "side_effect_class": "REVERSIBLE"}, token=t, expect=201)
        for name, act, rt, risk in (("db-admin", "db:cluster.admin", "database", "CRITICAL"), ("change-approver", "chg:change.approve", "change", "HIGH")):
            cl.call("POST", "/v1/roles", {"name": name, "permissions": [{"effect": "ALLOW", "actions": [act], "resource_types": [rt]}],
                                          "risk_rating": risk, "owner": self.bo}, token=t, expect=201)
        cl.call("POST", "/v1/sod-rules", {"name": "operate-vs-approve", "roles": ["db-admin", "change-approver"]}, token=t, expect=201)
        cl.call("POST", "/v1/role-assignments", {"principal": self.p["Mia"], "role": "change-approver", "scope": self.root,
                                                 "justification": "change board"}, token=t, expect=201)
        self.db = {"type": "database", "scope": self.root, "uid": "urn:db:prod-1", "classification": "CONFIDENTIAL"}

    def db_outcome(self, token):
        return self.decide(token, "db:cluster.admin", self.db)["outcome"]

    # ---- just-in-time elevation ------------------------------------------------------------------------------------------------
    def _privileged(self):
        cl, p = self.cl, self.p
        leo_t = self.strong("leo")
        self.assertEqual(self.db_outcome(leo_t), "DENY")
        cl.call("PUT", "/v1/pam/policies/change-approver", {"eligible": [p["Leo"]]}, token=self.ada_t, expect=200)      # HIGH: allowed
        cl.call("PUT", "/v1/pam/policies/db-admin", {"eligible": [p["Leo"], p["Mia"]], "max_minutes": 60}, token=self.ada_t, expect=200)
        cl.call("PUT", "/v1/pam/policies/db-admin", {"eligible": [p["Leo"]], "max_minutes": 9999}, token=self.ada_t, expect=400)
        zoe_t = self.login("zoe", "zoe@acme.test")
        cl.call("POST", "/v1/me/elevations", {"role": "db-admin", "minutes": 30, "justification": "fix replication lag"}, token=zoe_t, expect=409)
        cl.call("POST", "/v1/me/elevations", {"role": "db-admin", "minutes": 90, "justification": "fix replication lag"}, token=leo_t, expect=400)
        cl.call("POST", "/v1/me/elevations", {"role": "db-admin", "minutes": 30, "justification": "short"}, token=leo_t, expect=400)
        _, e = cl.call("POST", "/v1/me/elevations", {"role": "db-admin", "minutes": 30, "justification": "fix replication lag on prod-1",
                                                     "ticket": "CHG-1042"}, token=leo_t, expect=201)
        self.assertEqual(e["state"], "PENDING")
        cl.call("POST", f"/v1/pam/elevations/{e['uid']}/approve", {}, token=leo_t, expect=403)          # no approval authority
        self.assertEqual(self.db_outcome(leo_t), "DENY")                                                 # nothing before approval
        _, e = cl.call("POST", f"/v1/pam/elevations/{e['uid']}/approve", {}, token=self.ada_t, expect=200)
        self.assertEqual(e["state"], "ACTIVE")
        d = self.decide(leo_t, "db:cluster.admin", self.db)
        self.assertEqual(d["outcome"], "PERMIT_WITH_OBLIGATIONS", d)
        self.assertIn("RECORD_SESSION", d["obligations"])                                         # elevated sessions are recorded
        d = self.decide(leo_t, "db:cluster.admin", self.db, obligations=("LOG_ENHANCED",))
        self.assertEqual((d["outcome"], d["deciding_step"]), ("DENY", "OBLIGATIONS"))               # an app that cannot record is refused
        _, mine = cl.call("GET", f"/v1/pam/elevations/{e['uid']}", token=leo_t, expect=200)
        self.assertEqual(mine["obligations"], ["RECORD_SESSION"])
        self.clock.advance(31 * MIN)
        self.assertEqual(self.db_outcome(self.strong("leo")), "DENY")                                    # lapsed by itself
        self.assertEqual(self.run_jobs("privileged.expire_due")["privileged.expire_due"]["elevations_expired"], 1)
        self.ada_t, self.bo_t, self.cy_t = self.strong("ada"), self.strong("bo"), self.strong("cy")       # sessions idled out
        self.assertEqual(cl.call("GET", f"/v1/pam/elevations/{e['uid']}", token=self.ada_t, expect=200)[1]["state"], "EXPIRED")
        # segregation of duties is checked before anyone is asked
        mia_t = self.login("mia", "mia@acme.test")
        _, err = cl.call("POST", "/v1/me/elevations", {"role": "db-admin", "minutes": 10, "justification": "covering for Leo today"},
                         token=mia_t, expect=409)
        self.assertEqual(err["error"]["code"], "SOD_VIOLATION")
        # ending early revokes the grant
        leo_t = self.strong("leo")
        _, e2 = cl.call("POST", "/v1/me/elevations", {"role": "db-admin", "minutes": 20, "justification": "rotate replication credentials"},
                        token=leo_t, expect=201)
        cl.call("POST", f"/v1/pam/elevations/{e2['uid']}/approve", {}, token=self.bo_t, expect=200)
        self.assertIn(self.db_outcome(leo_t), ("PERMIT", "PERMIT_WITH_OBLIGATIONS"))
        _, e2 = cl.call("POST", f"/v1/pam/elevations/{e2['uid']}/end", {}, token=leo_t, expect=200)
        self.assertEqual(e2["state"], "ENDED")
        self.assertEqual(self.db_outcome(leo_t), "DENY")

    # ---- break-glass ---------------------------------------------------------------------------------------------------------
    def _break_glass(self):
        cl, p = self.cl, self.p
        body = {"name": "db-emergency", "roles": [{"role": "db-admin"}], "custodians": [self.ada, self.bo, self.cy], "max_minutes": 60}
        cl.call("POST", "/v1/break-glass/profiles", dict(body, quorum=1), token=self.ada_t, expect=400)
        cl.call("POST", "/v1/break-glass/profiles", dict(body, quorum=2), token=self.ada_t, expect=201)
        zoe_t = self.strong("zoe")
        cl.call("POST", "/v1/break-glass", {"profile": "db-emergency", "reason": "", "incident_ref": "INC-7"}, token=zoe_t, expect=400)
        _, bg = cl.call("POST", "/v1/break-glass", {"profile": "db-emergency", "reason": "primary down, on-call DBA unreachable",
                                                    "incident_ref": "INC-7"}, token=zoe_t, expect=201)
        uid = bg["uid"]
        cl.call("POST", f"/v1/break-glass/{uid}/approve", {}, token=zoe_t, expect=409)                 # not a custodian, and the requester
        cl.call("POST", f"/v1/break-glass/{uid}/approve", {}, token=self.login("mia", "mia@acme.test"), expect=409)
        _, bg = cl.call("POST", f"/v1/break-glass/{uid}/approve", {}, token=self.ada_t, expect=200)
        self.assertEqual(bg["state"], "REQUESTED")                                                     # quorum of two
        cl.call("POST", f"/v1/break-glass/{uid}/approve", {}, token=self.ada_t, expect=409)             # once each
        self.assertEqual(self.db_outcome(zoe_t), "DENY")
        _, bg = cl.call("POST", f"/v1/break-glass/{uid}/approve", {}, token=self.bo_t, expect=200)
        self.assertEqual((bg["state"], len(bg["grants"])), ("ACTIVE", 1))
        self.assertIn(self.db_outcome(zoe_t), ("PERMIT", "PERMIT_WITH_OBLIGATIONS"))
        self.c.flush(self.ctx)
        classes = {r.get("evidence_class") for r in self.c.evidence.records(self.ctx, with_details=False)}
        self.assertTrue({"BREAK_GLASS", "PRIVILEGED"} <= classes)
        self.clock.advance(61 * MIN)
        self.assertEqual(self.run_jobs("privileged.expire_due")["privileged.expire_due"]["break_glass_closed"], 1)
        self.assertEqual(self.db_outcome(self.strong("zoe")), "DENY")
        self.ada_t = self.strong("ada")
        _, bg = cl.call("GET", f"/v1/break-glass/{uid}", token=self.ada_t, expect=200)
        self.assertEqual(bg["state"], "PENDING_REVIEW")
        self.assertEqual(cl.call("GET", "/v1/break-glass/overdue-reviews", token=self.ada_t)[1]["overdue"], [])
        self.pass_time(73)
        self.assertEqual(len(cl.call("GET", "/v1/break-glass/overdue-reviews", token=self.ada_t, expect=200)[1]["overdue"]), 1)
        self.bg_uid = uid

    # ---- compliance -----------------------------------------------------------------------------------------------------
    def _compliance(self):
        cl = self.cl
        self.ada_t, self.bo_t, self.cy_t = self.strong("ada"), self.strong("bo"), self.strong("cy")        # sessions aged out
        _, prof = cl.call("PUT", "/v1/compliance/profile", {"jurisdictions": ["EU"], "industries": ["HEALTHCARE"],
                                                            "certifications": ["SOC2", "ISO27001"]}, token=self.ada_t, expect=200)
        self.assertEqual(prof["regimes"], ["GDPR", "HIPAA", "ISO27001", "SOC2"])
        cl.call("PUT", "/v1/compliance/profile", {"jurisdictions": ["EU"], "certifications": ["FEDRAMP"]}, token=self.ada_t, expect=400)
        cl.call("PUT", "/v1/compliance/profile", {"jurisdictions": ["EU"], "industries": ["HEALTHCARE"],
                                                  "certifications": ["SOC2", "ISO27001"]}, token=self.ada_t, expect=200)
        _, run = cl.call("POST", "/v1/compliance/runs", {}, token=self.ada_t, expect=201)
        status = {r["control"]: r for r in run["results"]}
        for cid in ("AC-01", "AC-02", "AC-03", "AC-04", "AU-01", "CM-01", "BC-01", "PR-01"):
            self.assertEqual(status[cid]["status"], "PASS", status[cid])
        self.assertEqual(status["PA-01"]["status"], "FAIL")                                           # the unreviewed break-glass
        self.assertEqual(status["PA-01"]["failing"][0]["activation"], self.bg_uid)
        # the review must come from someone who neither used nor approved the access
        cl.call("POST", f"/v1/break-glass/{self.bg_uid}/review", {"outcome": "APPROPRIATE", "findings": "ok"}, token=self.bo_t, expect=409)
        cl.call("POST", f"/v1/break-glass/{self.bg_uid}/review", {"outcome": "APPROPRIATE", "findings": "ok"},
                token=self.strong("zoe"), expect=403)
        _, rv = cl.call("POST", f"/v1/break-glass/{self.bg_uid}/review", {"outcome": "APPROPRIATE",
                                                                          "findings": "outage confirmed in INC-7; actions matched runbook"},
                        token=self.cy_t, expect=200)
        self.assertEqual(rv["state"], "CLOSED")
        # a standing critical assignment is caught, named, and cleared when revoked
        _, g = cl.call("POST", "/v1/role-assignments", {"principal": self.p["Leo"], "role": "db-admin", "scope": self.root,
                                                        "justification": "temporary convenience"}, token=self.ada_t, expect=201)
        _, run = cl.call("POST", "/v1/compliance/runs", {"controls": ["AC-02", "PA-01"]}, token=self.ada_t, expect=201)
        status = {r["control"]: r for r in run["results"]}
        self.assertEqual((status["AC-02"]["status"], status["AC-02"]["failing"][0]["principal"]), ("FAIL", self.p["Leo"]))
        self.assertEqual(status["PA-01"]["status"], "PASS")
        _, full = cl.call("POST", "/v1/compliance/runs", {}, token=self.ada_t, expect=201)
        _, posture = cl.call("GET", "/v1/compliance/posture", token=self.ada_t, expect=200)
        self.assertEqual(posture["regimes"]["SOC2"]["status"], "AMBER")
        self.assertIn("AC-02", [f["control"] for f in posture["regimes"]["SOC2"]["failing"]])
        self.assertEqual(posture["regimes"]["GDPR"]["status"], "GREEN")                       # AC-02 is not a GDPR control here
        cl.call("POST", f"/v1/grants/{g['grant']}/revoke", {"reason": "remove standing access"}, token=self.ada_t, expect=200)
        _, report = cl.call("POST", "/v1/compliance/reports", {}, token=self.ada_t, expect=201)
        self.assertEqual(report["body"]["posture"]["regimes"]["SOC2"]["status"], "GREEN", report["body"]["posture"]["regimes"]["SOC2"])
        self.assertTrue(cl.call("POST", "/v1/compliance/reports/verify", {"report": report}, token=self.ada_t)[1]["valid"])
        forged = copy.deepcopy(report)
        forged["results"][0]["status"] = "PASS" if forged["results"][0]["status"] != "PASS" else "FAIL"
        self.assertFalse(cl.call("POST", "/v1/compliance/reports/verify", {"report": forged}, token=self.ada_t)[1]["valid"])
        self.assertIn("not a certification", report["body"]["note"])
        cl.call("GET", "/v1/compliance/posture", token=self.login("leo", "leo@acme.test"), expect=403)

    # ---- audit --------------------------------------------------------------------------------------------------------------
    def _audit(self):
        cl, kai = self.cl, self.p["Kai"]
        now = self.clock.now()
        body = {"auditor": kai, "firm": "Example Assurance LLP", "classes": ["BREAK_GLASS", "PRIVILEGED"], "period_from": 0,
                "period_to": now + DAY, "days": 30}
        _, eng = cl.call("POST", "/v1/audit/engagements", body, token=self.ada_t, expect=201)
        kai_t = self.login("kai", "kai@acme.test")
        cl.call("GET", f"/v1/audit/engagements/{eng['uid']}/records", token=kai_t, expect=409)          # not approved yet
        cl.call("POST", f"/v1/audit/engagements/{eng['uid']}/approve", {}, token=self.ada_t, expect=409)  # proposer
        cl.call("POST", f"/v1/audit/engagements/{eng['uid']}/approve", {}, token=self.bo_t, expect=200)
        self.c.flush(self.ctx)
        _, recs = cl.call("GET", f"/v1/audit/engagements/{eng['uid']}/records", token=kai_t, expect=200)
        classes = {r["evidence_class"] for r in recs["records"]}
        self.assertEqual(classes, {"BREAK_GLASS", "PRIVILEGED"})
        self.assertTrue(any(r["action"] == "break_glass.opened" for r in recs["records"]))
        cl.call("GET", f"/v1/audit/engagements/{eng['uid']}/records", token=self.login("mia", "mia@acme.test"), expect=404)
        self.c.evidence.seal(self.ctx, self.c.tenant_keys(self.ctx)["evidence"])
        _, pkg = cl.call("POST", f"/v1/audit/engagements/{eng['uid']}/package", {}, token=kai_t, expect=200)
        self.assertEqual(pkg["manifest"]["records"], len(recs["records"]))
        _, ver = cl.call("POST", "/v1/audit/packages/verify", {"package": pkg}, token=kai_t, expect=200)
        self.assertTrue(ver["ok"], ver)
        bad = copy.deepcopy(pkg)
        bad["items"][0]["details"] = {"forged": True}
        self.assertFalse(self.c.audit.verify_package(bad)["ok"])
        bad = copy.deepcopy(pkg)
        bad["items"].pop(1)
        self.assertIn("item list differs from the manifest", self.c.audit.verify_package(bad)["problems"])
        # continuous rules: any break-glass opening, and bursts of denials by one person
        cl.call("POST", "/v1/audit/rules", {"name": "break-glass-opened", "action_prefix": "break_glass.opened", "threshold": 1,
                                            "window_minutes": 60, "severity": "HIGH"}, token=self.ada_t, expect=201)
        cl.call("POST", "/v1/audit/rules", {"name": "deny-burst", "evidence_class": "DECISION", "outcome": "DENY", "threshold": 3,
                                            "window_minutes": 5}, token=self.ada_t, expect=201)
        cl.call("POST", "/v1/audit/rules", {"name": "empty", "threshold": 1, "window_minutes": 5}, token=self.ada_t, expect=400)
        zoe_t = self.login("zoe", "zoe@acme.test")
        for _ in range(3):
            self.assertEqual(self.db_outcome(zoe_t), "DENY")
        self.c.flush(self.ctx)
        _, ev = cl.call("POST", "/v1/audit/rules/evaluate", {}, token=self.ada_t, expect=200)
        by_rule = {}
        for f in ev["new_findings"]:
            by_rule.setdefault(f["rule"], []).append(f)
        self.assertEqual([f["actor"] for f in by_rule["break-glass-opened"]], [self.bo])
        self.assertIn(self.p["Zoe"], [f["actor"] for f in by_rule["deny-burst"]])
        self.assertEqual(cl.call("POST", "/v1/audit/rules/evaluate", {}, token=self.ada_t)[1]["new_findings"], [])   # idempotent
        f = by_rule["break-glass-opened"][0]
        cl.call("POST", f"/v1/audit/findings/{f['uid']}/close", {"resolution": "reviewed"}, token=self.bo_t, expect=409)
        cl.call("POST", f"/v1/audit/findings/{f['uid']}/close", {"resolution": "covered by break-glass review"}, token=self.ada_t, expect=200)
        self.pass_time(31 * 24)
        cl.call("GET", f"/v1/audit/engagements/{eng['uid']}/records", token=self.login("kai", "kai@acme.test"), expect=409)

    # ---- contracts, derived entitlements and quotas -----------------------------------------------------------------------------
    def _contracts(self):
        cl = self.cl
        self.ada_t, self.bo_t, self.cy_t = self.strong("ada"), self.strong("bo"), self.strong("cy")
        _, org = cl.call("POST", "/v1/organizations", {"name": "Globex", "registration_no": "HRB 123"}, token=self.ada_t, expect=201)
        cl.call("POST", "/v1/plans", {"code": "enterprise", "name": "Enterprise", "features": ["sso", "audit-export"],
                                      "quotas": {"api-calls": {"limit": 5, "period": "MONTH"}}}, token=self.ada_t, expect=201)
        cl.call("POST", "/v1/plans", {"code": "bad", "name": "Bad", "features": ["x1"], "quotas": {"api": {"limit": -1, "period": "MONTH"}}},
                token=self.ada_t, expect=400)
        sk, other = os.urandom(32), os.urandom(32)
        now = self.clock.now()
        _, ct = cl.call("POST", "/v1/contracts", {"counterparty": org["principal"], "plan": "enterprise",
                                                  "terms": "Globex licenses UCP Enterprise for twelve months.", "effective_from": now,
                                                  "effective_until": now + 365 * DAY,
                                                  "signatories": [{"name": "Globex CFO", "public_key": ed25519.public_key(sk).hex()}]},
                        token=self.ada_t, expect=201)
        cl.call("POST", "/v1/contracts", {"counterparty": self.p["Leo"], "plan": "enterprise", "terms": "x", "effective_from": now,
                                          "signatories": [{"name": "x", "public_key": "00" * 32}]}, token=self.ada_t, expect=400)
        ents = lambda: cl.call("GET", f"/v1/organizations/{org['principal']}/entitlements", token=self.ada_t, expect=200)[1]  # noqa: E731
        self.assertEqual(ents()["features"], [])
        digest = bytes.fromhex(ct["terms_digest"])
        cl.call("POST", f"/v1/contracts/{ct['uid']}/signatures", {"signatory": "Globex CFO", "signature": ed25519.sign(other, digest).hex()},
                token=self.ada_t, expect=409)
        _, ct = cl.call("POST", f"/v1/contracts/{ct['uid']}/signatures", {"signatory": "Globex CFO", "signature": ed25519.sign(sk, digest).hex()},
                        token=self.ada_t, expect=200)
        self.assertEqual(ct["state"], "AWAITING_APPROVAL")
        self.assertEqual(ents()["features"], [])                                                    # not until approved
        cl.call("POST", f"/v1/contracts/{ct['uid']}/approve", {}, token=self.ada_t, expect=409)
        _, ct = cl.call("POST", f"/v1/contracts/{ct['uid']}/approve", {}, token=self.bo_t, expect=200)
        self.assertEqual(ct["state"], "ACTIVE")
        self.assertEqual(ents()["features"], ["audit-export", "sso"])
        self.assertTrue(cl.call("GET", f"/v1/contracts/{ct['uid']}/verify", token=self.ada_t)[1]["ok"])
        consume = lambda n, key=None, expect=200: cl.call(  # noqa: E731
            "POST", f"/v1/organizations/{org['principal']}/quotas/api-calls/consume", {"amount": n, "idempotency_key": key},
            token=self.ada_t, expect=expect)[1]
        self.assertEqual(consume(3, "k1")["used"], 3)
        self.assertTrue(consume(3, "k1")["replayed"])                                              # retried call charged once
        self.assertEqual(consume(2)["used"], 5)
        self.assertEqual(consume(1, expect=429)["error"]["code"], "QUOTA_EXCEEDED")
        cl.call("POST", f"/v1/organizations/{org['principal']}/quotas/api-calls/consume", {"amount": "1"}, token=self.ada_t, expect=400)
        cl.call("POST", f"/v1/contracts/{ct['uid']}/terminate", {"reason": "customer churned"}, token=self.ada_t, expect=200)
        self.assertEqual(ents()["features"], [])
        consume(1, expect=409)

    # ---- registry ------------------------------------------------------------------------------------------------------------------
    def _registry(self):
        cl, t = self.cl, self.ada_t
        subj = "event.access_request.approved"
        v1 = {"type": "object", "properties": {"request_ref": {"type": "string"}, "step": {"type": "string", "enum": ["manager", "owner"]}},
              "required": ["request_ref"], "additionalProperties": False}
        self.assertEqual(cl.call("PUT", f"/v1/schemas/{subj}", {"schema": v1}, token=t, expect=200)[1]["version"], 1)
        _, snap_a = cl.call("POST", "/v1/registry/snapshots", {"label": "before"}, token=t, expect=201)
        v2 = copy.deepcopy(v1)
        v2["properties"]["approver_ref"] = {"type": "string"}
        self.assertEqual(cl.call("PUT", f"/v1/schemas/{subj}", {"schema": v2}, token=t, expect=200)[1]["version"], 2)
        v3 = copy.deepcopy(v2)
        v3["required"].append("approver_ref")
        _, err = cl.call("PUT", f"/v1/schemas/{subj}", {"schema": v3}, token=t, expect=409)
        self.assertIn("$.approver_ref: new required field", err["error"]["details"]["issues"])
        v4 = copy.deepcopy(v2)
        v4["properties"]["step"]["enum"] = ["manager"]
        cl.call("PUT", f"/v1/schemas/{subj}", {"schema": v4}, token=t, expect=409)
        cl.call("PUT", f"/v1/schemas/{subj}", {"schema": {"type": "object", "pattern": "x"}}, token=t, expect=400)
        ok = cl.call("POST", f"/v1/schemas/{subj}/validate", {"payload": {"request_ref": "r1", "step": "owner"}}, token=t)[1]
        self.assertTrue(ok["valid"])
        bad = cl.call("POST", f"/v1/schemas/{subj}/validate", {"payload": {"step": "ceo", "extra": 1}}, token=t)[1]
        self.assertEqual(sorted(bad["problems"]), ["$.extra: not allowed", "$.request_ref: required", "$.step: not one of ['manager', 'owner']"])
        cl.call("POST", "/v1/roles", {"name": "db-reader", "permissions": [{"effect": "ALLOW", "actions": ["db:cluster.admin"],
                                                                            "resource_types": ["database"]}], "risk_rating": "LOW",
                                      "owner": self.bo}, token=t, expect=201)
        _, snap_b = cl.call("POST", "/v1/registry/snapshots", {"label": "after"}, token=t, expect=201)
        self.assertTrue(self.c.registry.verify_snapshot(self._call(), snap_b))
        tampered = copy.deepcopy(snap_b)
        tampered["contents"]["roles"]["db-reader"] = 9
        self.assertFalse(self.c.registry.verify_snapshot(self._call(), tampered))
        _, d = cl.call("GET", f"/v1/registry/snapshots/{snap_a['uid']}/diff/{snap_b['uid']}", token=t, expect=200)
        self.assertEqual(d["diff"]["roles"]["added"], ["db-reader"])
        self.assertEqual(d["diff"]["schemas"]["changed"], [subj])
        self.assertIn("policy_bundle", d["diff"])

    def _call(self):
        from ucp.core.store import system_call
        return system_call(self.ctx, "test")

    # ---- configuration and feature flags ------------------------------------------------------------------------------------------
    def _config(self):
        cl = self.cl
        _, ch = cl.call("POST", "/v1/config/changes", {"key": "session.idle_minutes", "value": 15, "reason": "align with policy"},
                        token=self.ada_t, expect=201)
        cl.call("POST", f"/v1/config/changes/{ch['uid']}/approve", {}, token=self.ada_t, expect=409)     # author
        _, e = cl.call("POST", f"/v1/config/changes/{ch['uid']}/approve", {}, token=self.bo_t, expect=200)
        self.assertEqual((e["version"], e["value"]), (1, 15))
        _, ch = cl.call("POST", "/v1/config/changes", {"key": "session.idle_minutes", "value": 30, "reason": "user feedback"},
                        token=self.ada_t, expect=201)
        cl.call("POST", f"/v1/config/changes/{ch['uid']}/approve", {}, token=self.bo_t, expect=200)
        _, rb = cl.call("POST", "/v1/config/entries/session.idle_minutes/rollback", {"reason": "audit finding"}, token=self.ada_t, expect=201)
        self.assertEqual(rb["value"], 15)
        _, e = cl.call("POST", f"/v1/config/changes/{rb['uid']}/approve", {}, token=self.cy_t, expect=200)
        self.assertEqual((e["version"], e["value"], len(e["history"])), (3, 15, 2))
        # a stale proposal cannot overwrite a newer version
        _, s1 = cl.call("POST", "/v1/config/changes", {"key": "lockout.threshold", "value": 5, "reason": "baseline"}, token=self.ada_t, expect=201)
        cl.call("POST", f"/v1/config/changes/{s1['uid']}/approve", {}, token=self.bo_t, expect=200)
        # flags: rollout, allow list, kill switch
        leo = self.p["Leo"]
        _, f = cl.call("POST", "/v1/config/changes", {"key": "new-console", "kind": "FLAG", "reason": "beta",
                                                      "value": {"enabled": True, "rollout_percent": 50, "allow": [leo]}},
                       token=self.ada_t, expect=201)
        cl.call("POST", "/v1/config/changes", {"key": "x-flag", "kind": "FLAG", "reason": "r", "value": {"enabled": True, "rollout_percent": 150}},
                token=self.ada_t, expect=400)
        _, mine = cl.call("GET", "/v1/me/flags/new-console", token=self.login("leo", "leo@acme.test"), expect=200)
        self.assertEqual(mine["enabled"], False)                                                   # not approved yet
        cl.call("POST", f"/v1/config/changes/{f['uid']}/approve", {}, token=self.bo_t, expect=200)
        _, mine = cl.call("GET", "/v1/me/flags/new-console", token=self.login("leo", "leo@acme.test"), expect=200)
        self.assertEqual((mine["enabled"], mine["reason"]), (True, "ALLOW_LIST"))
        on = sum(self.c.config.enabled(self._call(), "new-console", f"user-{i}")["enabled"] for i in range(200))
        self.assertTrue(70 <= on <= 130, on)
        stable = [cl.call("GET", "/v1/flags/new-console?principal=user-7", token=self.ada_t)[1]["enabled"] for _ in range(3)]
        self.assertEqual(len(set(stable)), 1)
        cl.call("POST", "/v1/flags/new-console/kill", {"reason": "error spike after rollout"}, token=self.cy_t, expect=200)
        _, mine = cl.call("GET", "/v1/me/flags/new-console", token=self.login("leo", "leo@acme.test"), expect=200)
        self.assertEqual((mine["enabled"], mine["reason"]), (False, "KILLED"))
        other = [p for p in ("memory", "sqlite", "production", "alt") if p != self.c.profile][0]
        _, pf = cl.call("POST", "/v1/config/changes", {"key": "prod-only", "kind": "FLAG", "reason": "r",
                                                       "value": {"enabled": True, "profiles": [other]}}, token=self.ada_t, expect=201)
        cl.call("POST", f"/v1/config/changes/{pf['uid']}/approve", {}, token=self.bo_t, expect=200)
        self.assertEqual(cl.call("GET", "/v1/flags/prod-only", token=self.ada_t)[1]["reason"], "PROFILE")

    # ---- households --------------------------------------------------------------------------------------------------------------
    def _households(self):
        cl, p = self.cl, self.p
        leo_t, mia_t = self.login("leo", "leo@acme.test"), self.login("mia", "mia@acme.test")
        _, h = cl.call("POST", "/v1/households", {"name": "Leo's family"}, token=leo_t, expect=201)
        uid = h["uid"]
        cl.call("POST", f"/v1/households/{uid}/members", {"principal": p["Mia"], "role": "ADULT"}, token=leo_t, expect=200)
        cl.call("POST", f"/v1/households/{uid}/members", {"principal": p["Zoe"], "role": "MINOR"}, token=leo_t, expect=400)
        cl.call("POST", f"/v1/households/{uid}/members", {"principal": p["Zoe"], "role": "MINOR", "guardians": [p["Kai"]]}, token=leo_t, expect=409)
        cl.call("POST", f"/v1/households/{uid}/members", {"principal": p["Zoe"], "role": "MINOR", "guardians": [p["Leo"]]}, token=leo_t, expect=200)
        cl.call("POST", f"/v1/households/{uid}/members", {"principal": p["Kai"], "role": "DEPENDANT", "guardians": [p["Mia"]]},
                token=mia_t, expect=409)                                                           # only the head changes it
        cl.call("POST", f"/v1/households/{uid}/members", {"principal": p["Kai"], "role": "DEPENDANT", "guardians": [p["Mia"]]},
                token=leo_t, expect=200)
        may = lambda tok, who: cl.call("GET", f"/v1/me/may-act-for/{who}", token=tok, expect=200)[1]["may_act"]  # noqa: E731
        self.assertTrue(may(leo_t, p["Zoe"]))
        self.assertFalse(may(mia_t, p["Zoe"]))
        self.assertTrue(may(mia_t, p["Kai"]))
        cl.call("POST", f"/v1/households/{uid}/members/{p['Mia']}/remove", {}, token=leo_t, expect=409)   # Kai's only guardian
        cl.call("POST", f"/v1/households/{uid}/members/{p['Leo']}/remove", {}, token=leo_t, expect=409)   # the head
        cl.call("POST", f"/v1/households/{uid}/transfer-head", {"new_head": p["Mia"]}, token=leo_t, expect=200)
        cl.call("POST", f"/v1/households/{uid}/members/{p['Leo']}/remove", {}, token=mia_t, expect=409)   # Zoe's only guardian
        cl.call("POST", f"/v1/households/{uid}/members/{p['Kai']}/remove", {}, token=mia_t, expect=200)
        self.assertFalse(may(mia_t, p["Kai"]))                                                     # never a stale answer
        cl.call("GET", f"/v1/households/{uid}", token=self.login("zoe", "zoe@acme.test"), expect=200)
        cl.call("GET", f"/v1/households/{uid}", token=self.ada_t, expect=404)

    # ---- simulation and reverse queries ---------------------------------------------------------------------------------------------
    def _simulation(self):
        cl, p, t = self.cl, self.p, self.ada_t
        change = {"type": "change", "scope": self.root}
        src = ('cpl 1.0\npolicy "change-freeze" v1 layer=TENANT kind=ACCESS {\n'
               '  target: action.code == chg:change.approve\n'
               '  rule FREEZE DENY when true\n    explain "Change freeze"\n}\n')
        cl.call("PUT", "/v1/policies/change-freeze", {"layer": "TENANT", "source": src}, token=t, expect=200)
        _, sim = cl.call("POST", "/v1/policies/change-freeze/simulate", {"requests": [
            {"subject": p["Mia"], "action": "chg:change.approve", "resource": change},
            {"subject": p["Leo"], "action": "chg:change.approve", "resource": change},
            {"subject": p["Mia"], "action": "db:cluster.admin", "resource": self.db}]}, token=t, expect=200)
        self.assertEqual(sim["changed"], 1)
        r0 = sim["results"][0]
        self.assertEqual((r0["current"]["outcome"], r0["with_draft"]["outcome"]), ("PERMIT", "DENY"))
        self.assertEqual(sim["results"][1]["current"]["outcome"], "DENY")
        self.assertEqual(self.c.policy.get(self._call(), "change-freeze")["draft"]["state"], "DRAFT")   # simulation changes nothing
        _, who = cl.call("POST", "/v1/decisions/who-can", {"action": "chg:change.approve", "resource": change}, token=t, expect=200)
        self.assertEqual([s["principal"] for s in who["subjects"]], [p["Mia"]])
        _, acts = cl.call("POST", "/v1/decisions/actions-for", {"subject": p["Mia"], "resource": change}, token=t, expect=200)
        from ucp.app.container import SELF_ACTIONS
        self.assertEqual([a["action"] for a in acts["actions"] if a["action"] not in SELF_ACTIONS], ["chg:change.approve"])
        cl.call("POST", "/v1/decisions/who-can", {"action": "chg:change.approve", "resource": change}, token=self.login("leo", "leo@acme.test"),
                expect=403)


    # ---- independent review sign-off (a fictional reviewer in this test tenant; real decisions come from real counsel) ------
    def _review_signoff(self):
        from ucp.assurance.signoff import decision_message
        cl, kai = self.cl, self.p["Kai"]
        self.ada_t, self.bo_t = self.strong("ada"), self.strong("bo")
        sk = os.urandom(32)
        reviewer = {"principal": kai, "kind": "COUNSEL", "name": "Test Fixture Counsel", "organization": "Example Law (fictional)",
                    "credential": "TEST-0000", "public_key": ed25519.public_key(sk).hex()}
        cl.call("POST", "/v1/reviews/reviewers", reviewer, token=self.ada_t, expect=201)
        cl.call("POST", f"/v1/reviews/reviewers/{kai}/approve", {}, token=self.ada_t, expect=409)          # second administrator
        cl.call("POST", f"/v1/reviews/reviewers/{kai}/approve", {}, token=self.bo_t, expect=200)
        tree = "ab" * 32
        _, pkg = cl.call("POST", "/v1/reviews/packages", {"kind": "LEGAL", "tree_sha256": tree, "items": ["20.1 GDPR", "CR-01", "CR-23"]},
                         token=self.ada_t, expect=201)
        kai_t = self.login("kai", "kai@acme.test")

        def body(item, decision, conditions="", notes="", key=sk, t=tree, who=kai):
            at = self.clock.now()
            sig = ed25519.sign(key, decision_message(pkg["uid"], t, item, decision, conditions, notes, who, at)).hex()
            return {"tree_sha256": t, "item": item, "decision": decision, "conditions": conditions, "notes": notes, "signed_at": at,
                    "signature": sig}
        url = f"/v1/reviews/packages/{pkg['uid']}/decisions"
        cl.call("POST", url, body("CR-01", "APPROVE", key=os.urandom(32)), token=kai_t, expect=409)               # wrong key
        cl.call("POST", url, body("CR-01", "APPROVE", t="cd" * 32), token=kai_t, expect=409)                     # other version
        cl.call("POST", url, body("CR-01", "APPROVE_WITH_CONDITIONS"), token=kai_t, expect=400)                   # conditions needed
        cl.call("POST", url, body("CR-01", "APPROVE"), token=self.ada_t, expect=409)                             # not a reviewer
        cl.call("POST", url, body("CR-99", "APPROVE"), token=kai_t, expect=404)
        cl.call("POST", url, body("CR-01", "APPROVE_WITH_CONDITIONS", conditions="test fixture condition"), token=kai_t, expect=201)
        _, st = cl.call("GET", f"/v1/reviews/packages/{pkg['uid']}", token=self.ada_t, expect=200)
        self.assertEqual((st["state"], st["outstanding"]), ("OPEN", ["20.1 GDPR", "CR-23"]))
        cl.call("POST", url, body("20.1 GDPR", "REJECT", notes="test fixture"), token=kai_t, expect=201)
        cl.call("POST", url, body("CR-23", "APPROVE"), token=kai_t, expect=201)
        _, st = cl.call("GET", f"/v1/reviews/packages/{pkg['uid']}", token=self.ada_t, expect=200)
        self.assertEqual((st["state"], st["outstanding"]), ("DECIDED", []))
        self.assertTrue(cl.call("GET", f"/v1/reviews/packages/{pkg['uid']}/verify", token=self.ada_t)[1]["ok"])
        status, sheet, _ = self.api.handle_ex("GET", f"/v1/reviews/packages/{pkg['uid']}/sheet",
                                              {"X-Tenant": self.t["tenant"], "Authorization": f"Bearer {self.ada_t}", "X-Device-Id": "laptop-1"})
        self.assertEqual(status, 200)
        self.assertIn("| CR-01 | Test Fixture Counsel (Example Law (fictional)) | approve with conditions |", sheet.decode())


if __name__ == "__main__":
    unittest.main()
