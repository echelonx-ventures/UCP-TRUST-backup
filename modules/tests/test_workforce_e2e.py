"""End-to-end test of the workforce-access slice through the API (in-process, same handlers as HTTP)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402


class WorkforceE2E(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock()
        cls.c = Container(profile=os.environ.get("UCP_PROFILE", "memory"), data_dir=os.environ.get("UCP_DATA_DIR"),
                          clock=cls.clock, rp_origin=ORIGIN, platform_key="test-platform-key",
                          master_key=bytes(range(32)))
        cls.api = Api(cls.c)
        p = Client(cls.api)
        _, cls.t = p.call("POST", "/v1/platform/tenants", {"name": "Acme Corp", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada Admin"}, {"email": "bo@acme.test", "display_name": "Bo Admin"}]},
            platform="test-platform-key", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.root = cls.t["root_scope"]
        cls.hr, cls.pep = cls.t["clients"]["hr"], cls.t["clients"]["pep"]
        cls.secrets = {}

    # ---- the scenario (one ordered test so state builds up like a real tenant) ----
    def test_workforce_lifecycle(self):
        cl, root = self.cl, self.root
        ada, bo = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        self.enroll("bo", bo["enrollment_code"], "another long passphrase")
        # enrollment codes are single-use per method
        cl.call("POST", "/v1/auth/enroll/password", {"enrollment_code": ada["enrollment_code"], "password": "yet another long one"}, expect=401)
        # weak passwords are refused
        s, out = cl.call("POST", "/v1/auth/enroll/password", {"enrollment_code": bo["enrollment_code"], "password": "short"})
        self.assertIn(s, (400, 401))

        # password-only admin session is challenged for admin work (AAL1 < AAL2)
        ada_pw = self.login("ada", "ada@acme.test", otp=False)
        s, out = cl.call("POST", "/v1/scopes", {"parent": root, "node_type": "OU", "name": "Engineering"}, token=ada_pw)
        self.assertEqual(s, 401, out)
        self.assertEqual(out["error"]["code"], "STEP_UP_REQUIRED")
        # an OTP (AAL2) session is still challenged for admin work: it must be phishing-resistant
        ada_t = self.login("ada", "ada@acme.test")
        s, out = cl.call("POST", "/v1/scopes", {"parent": root, "node_type": "OU", "name": "Engineering"}, token=ada_t)
        self.assertEqual((s, out["error"]["details"]["challenge"]["methods"]), (401, ["DEVICE_KEY"]), out)
        ada_t = self.admin_session("ada", "ada@acme.test")
        bo_t = self.admin_session("bo", "bo@acme.test")

        # --- tenant configuration ---
        _, eng = cl.call("POST", "/v1/scopes", {"parent": root, "node_type": "OU", "name": "Engineering"}, token=ada_t, expect=201)
        _, prod = cl.call("POST", "/v1/scopes", {"parent": eng["scope"], "node_type": "ENVIRONMENT", "name": "prod"}, token=ada_t, expect=201)
        eng, prod = eng["scope"], prod["scope"]
        for a in [("repo:code.read", ["repo"], "LOW", "READ_ONLY"), ("deploy:service.deploy", ["service"], "HIGH", "IRREVERSIBLE"),
                  ("pay:payment.create", ["payment"], "MEDIUM", "FINANCIAL"), ("pay:payment.approve", ["payment"], "HIGH", "FINANCIAL")]:
            cl.call("POST", "/v1/actions", {"code": a[0], "resource_types": a[1], "criticality": a[2], "side_effect_class": a[3]},
                    token=ada_t, expect=201)
        role = lambda name, acts, rt, risk, **kw: cl.call("POST", "/v1/roles", dict({"name": name, "permissions": [
            {"effect": "ALLOW", "actions": acts, "resource_types": rt}], "risk_rating": risk, "owner": bo["principal"]}, **kw),
            token=ada_t, expect=201)
        role("developer", ["repo:code.read"], ["repo"], "LOW", requestable=False)
        role("deployer", ["deploy:service.deploy"], ["service"], "HIGH", obligations=["RECORD_SESSION"], max_assignment_days=30)
        role("payment-creator", ["pay:payment.create"], ["payment"], "MEDIUM")
        role("payment-approver", ["pay:payment.approve"], ["payment"], "HIGH")
        cl.call("POST", "/v1/sod-rules", {"name": "payments-four-eyes", "roles": ["payment-creator", "payment-approver"]}, token=ada_t, expect=201)
        cl.call("PUT", "/v1/birthright/Engineering", {"roles": [{"role": "developer", "scope": eng}]}, token=ada_t, expect=200)

        # --- joiners from HR (machine client) ---
        _, mia = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "E-100", "email": "mia@acme.test",
                                                   "display_name": "Mia Manager", "department": "Engineering", "title": "Eng Manager"},
                         client=self.hr, expect=200)
        _, leo = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "E-200", "email": "leo@acme.test",
                                                   "display_name": "Leo Developer", "department": "Engineering", "title": "Engineer",
                                                   "manager_employee_no": "E-100"}, client=self.hr, expect=200)
        self.assertEqual(len(leo["birthright_grants"]), 1)
        # a session user cannot post HR events
        cl.call("POST", "/v1/hr/events", {"type": "LEAVER", "employee_no": "E-200"}, token=ada_t, expect=401)
        self.enroll("mia", mia["enrollment_code"], "orchid lantern seventeen")
        self.enroll("leo", leo["enrollment_code"], "granite meadow ninety")
        leo_t = self.login("leo", "leo@acme.test")
        mia_t = self.login("mia", "mia@acme.test")

        repo = {"type": "repo", "scope": eng, "classification": "INTERNAL", "uid": "urn:ucp:resource:eu:x:repo1"}
        svc = {"type": "service", "scope": prod, "classification": "CONFIDENTIAL", "environment": "prod", "uid": "urn:ucp:resource:eu:x:svc1"}
        d = self.decide(leo_t, "repo:code.read", repo)
        self.assertEqual(d["outcome"], "PERMIT", d)
        d = self.decide(leo_t, "deploy:service.deploy", svc)
        self.assertEqual(d["outcome"], "DENY", d)
        self.assertIn("no policy or role permits this action", d["explanation"]["reasons"])

        # --- access request: manager + role owner approvals, SoD on approvers ---
        _, rq = cl.call("POST", "/v1/access-requests", {"role": "deployer", "scope": prod, "duration_days": 7,
                                                        "justification": "on-call rotation for checkout service"}, token=leo_t, expect=201)
        self.assertEqual([s["step"] for s in rq["steps"]], ["manager", "owner"])
        cl.call("POST", f"/v1/access-requests/{rq['uid']}/decision", {"decision": "APPROVE"}, token=leo_t, expect=409)
        cl.call("POST", f"/v1/access-requests/{rq['uid']}/decision", {"decision": "APPROVE"}, token=bo_t, expect=409)   # Bo is not Leo's manager
        _, pend = cl.call("GET", "/v1/approvals", token=mia_t, expect=200)
        self.assertEqual([p["uid"] for p in pend["pending"]], [rq["uid"]])
        cl.call("POST", f"/v1/access-requests/{rq['uid']}/decision", {"decision": "APPROVE", "comment": "ok"}, token=mia_t, expect=200)
        _, done = cl.call("POST", f"/v1/access-requests/{rq['uid']}/decision", {"decision": "APPROVE"}, token=bo_t, expect=200)
        self.assertEqual(done["state"], "FULFILLED", done)
        _, chain = cl.call("GET", f"/v1/grants/{done['grant']}/chain", token=ada_t, expect=200)
        self.assertTrue(chain["valid"])
        self.assertEqual(len(chain["links"]), 2)            # root -> IGA admin grant -> Leo's role grant

        # --- step-up: risk on a HIGH, irreversible prod action demands a phishing-resistant sign-in ---
        d = self.decide(leo_t, "deploy:service.deploy", svc)
        self.assertEqual(d["outcome"], "CHALLENGE", d)
        self.assertEqual(d["challenge"]["methods"], ["DEVICE_KEY"])
        bad = self.device_sign("leo", "leo@acme.test", origin="https://evil.example")
        cl.call("POST", "/v1/auth/step-up/device", bad, token=leo_t, expect=401)       # wrong origin: phishing blocked
        cl.call("POST", "/v1/auth/step-up/device", self.device_sign("leo", "leo@acme.test"), token=leo_t, expect=200)
        d = self.decide(leo_t, "deploy:service.deploy", svc)
        self.assertEqual(d["outcome"], "PERMIT_WITH_OBLIGATIONS", d)
        self.assertEqual(d["obligations"], ["RECORD_SESSION"])
        d = self.decide(leo_t, "deploy:service.deploy", svc, obligations=())
        self.assertEqual((d["outcome"], d["deciding_step"]), ("DENY", "OBLIGATIONS"))

        # --- tenant policy with separation of duties on activation ---
        src = ('cpl 1.0\npolicy "prod-change-tickets" v1 layer=TENANT kind=ACCESS {\n'
               '  target: action.code == deploy:service.deploy and resource.environment == "prod"\n'
               '  rule NO_TICKET DENY when default(context.ticket, "") == ""\n'
               '    explain "Production deploys need a change ticket"\n}\n')
        cl.call("PUT", "/v1/policies/prod-change-tickets", {"layer": "TENANT", "source": src}, token=ada_t, expect=200)
        _, v = cl.call("POST", "/v1/policies/prod-change-tickets/validate", token=ada_t, expect=200)
        self.assertEqual(v["draft"]["state"], "VALIDATED", v["draft"]["issues"])
        cl.call("POST", "/v1/policies/prod-change-tickets/submit", token=ada_t, expect=200)
        cl.call("POST", "/v1/policies/prod-change-tickets/approve", token=ada_t, expect=409)     # author cannot approve
        cl.call("POST", "/v1/policies/prod-change-tickets/approve", token=bo_t, expect=200)
        cl.call("POST", "/v1/policies/prod-change-tickets/activate", token=bo_t, expect=200)
        d = self.decide(leo_t, "deploy:service.deploy", svc)
        self.assertEqual(d["outcome"], "DENY", d)
        self.assertIn("Production deploys need a change ticket", d["explanation"]["reasons"])
        d = self.decide(leo_t, "deploy:service.deploy", svc, context={"ip": "10.1.2.3", "device_id": "laptop-1", "ticket": "CHG-1234"})
        self.assertEqual(d["outcome"], "PERMIT_WITH_OBLIGATIONS", d)
        # broken policy source is caught at validation
        cl.call("PUT", "/v1/policies/broken", {"layer": "TENANT", "source": 'cpl 1.0\npolicy "b" v1 { rule R PERMIT when subject.shoe > 3 }'},
                token=ada_t, expect=200)
        _, v = cl.call("POST", "/v1/policies/broken/validate", token=ada_t, expect=200)
        self.assertEqual(v["draft"]["state"], "DRAFT")
        self.assertTrue(any("SR-1" in i for i in v["draft"]["issues"]))

        # --- authority ceiling on prod blocks deploys even with the role ---
        cl.call("PUT", f"/v1/scopes/{prod}/ceiling", {"allowed_actions": ["repo:*", "ucp:*"]}, token=ada_t, expect=200)
        d = self.decide(leo_t, "deploy:service.deploy", svc, context={"ticket": "CHG-1", "device_id": "laptop-1", "ip": "10.1.2.3"})
        self.assertEqual(d["outcome"], "DENY", d)
        cl.call("PUT", f"/v1/scopes/{prod}/ceiling", {"allowed_actions": ["repo:*", "ucp:*", "deploy:*"]}, token=ada_t, expect=200)

        # --- SoD: holding payment-creator blocks payment-approver ---
        _, g = cl.call("POST", "/v1/role-assignments", {"principal": leo["principal"], "role": "payment-creator", "scope": eng,
                                                        "justification": "finance pilot"}, token=ada_t, expect=201)
        _, rq2 = cl.call("POST", "/v1/access-requests", {"role": "payment-approver", "scope": eng, "justification": "cover for approver"},
                         token=leo_t, expect=201)
        self.assertEqual((rq2["state"], rq2["rejection"]), ("REJECTED", "SOD_VIOLATION"))
        s, out = cl.call("POST", "/v1/role-assignments", {"principal": leo["principal"], "role": "payment-approver", "scope": eng,
                                                          "justification": "direct"}, token=ada_t)
        self.assertEqual((s, out["error"]["code"]), (409, "SOD_VIOLATION"))

        # --- delegated administration and cascade revocation ---
        _, carl = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "E-300", "email": "carl@acme.test",
                                                    "display_name": "Carl Ops", "department": "Operations"}, client=self.hr, expect=200)
        self.enroll("carl", carl["enrollment_code"], "copper violin harbor")
        _, cg = cl.call("POST", "/v1/grants", {"principal": carl["principal"], "actions": ["ucp:role_assignment.create"], "scope": eng,
                                               "justification": "engineering access admin"}, token=ada_t, expect=201)
        # attenuation: Carl's grant is not re-delegable and cannot reach the tenant root
        carl_t = self.admin_session("carl", "carl@acme.test")
        s, _ = cl.call("POST", "/v1/role-assignments", {"principal": mia["principal"], "role": "developer", "scope": root,
                                                        "justification": "outside scope"}, token=carl_t)
        self.assertEqual(s, 403)
        _, cg2 = cl.call("POST", "/v1/role-assignments", {"principal": mia["principal"], "role": "payment-creator", "scope": eng,
                                                          "justification": "delegated assignment"}, token=carl_t, expect=201)
        _, rv = cl.call("POST", f"/v1/grants/{cg['grant']}/revoke", {"reason": "role change"}, token=ada_t, expect=200)
        self.assertEqual(rv["revoked"], 2)                   # Carl's admin grant and the assignment he issued
        _, roles = cl.call("GET", f"/v1/principals/{mia['principal']}/roles", token=ada_t, expect=200)
        self.assertNotIn("payment-creator", [r["role"] for r in roles["roles"]])

        # --- mover: birthright recalculated, other access sent for manager review ---
        _, mv = cl.call("POST", "/v1/hr/events", {"type": "MOVER", "employee_no": "E-200", "department": "Finance"}, client=self.hr, expect=200)
        self.assertEqual(len(mv["review_items"]), 2)          # deployer + payment-creator
        d = self.decide(leo_t, "repo:code.read", repo)
        self.assertEqual(d["outcome"], "DENY", d)             # developer birthright removed
        _, items = cl.call("GET", "/v1/certifications", token=mia_t, expect=200)
        dep_item = next(i for i in items["items"] if i["role"] == "deployer")
        cl.call("POST", f"/v1/certifications/{dep_item['uid']}/decision", {"decision": "REVOKE"}, token=mia_t, expect=200)
        d = self.decide(leo_t, "deploy:service.deploy", svc, context={"ticket": "CHG-9", "device_id": "laptop-1", "ip": "10.1.2.3"})
        self.assertEqual(d["outcome"], "DENY", d)

        # --- leaver: everything revoked at once ---
        _, lv = cl.call("POST", "/v1/hr/events", {"type": "LEAVER", "employee_no": "E-200"}, client=self.hr, expect=200)
        self.assertGreaterEqual(lv["sessions_revoked"], 1)
        self.assertGreaterEqual(lv["grants_revoked"], 1)
        self.assertEqual(lv["authenticators_revoked"], 3)
        cl.call("GET", "/v1/me", token=leo_t, expect=401)
        d = self.decide(leo_t, "repo:code.read", repo)
        self.assertEqual(d["outcome"], "DENY")
        cl.call("POST", "/v1/auth/login", {"username": "leo@acme.test", "password": self.secrets["leo"]["password"]}, expect=401)

        # --- lockout after repeated failures, then recovery after the lockout window ---
        for _ in range(5):
            cl.call("POST", "/v1/auth/login", {"username": "mia@acme.test", "password": "wrong password!!"}, expect=401)
        s, out = cl.call("POST", "/v1/auth/login", {"username": "mia@acme.test", "password": self.secrets["mia"]["password"]})
        self.assertEqual((s, out["error"]["message"]), (401, "account temporarily locked"))
        self.clock.advance(16 * 60)
        cl.call("POST", "/v1/auth/login", {"username": "mia@acme.test", "password": self.secrets["mia"]["password"]}, expect=200)
        # unknown users and wrong passwords look the same
        s1, o1 = cl.call("POST", "/v1/auth/login", {"username": "nobody@acme.test", "password": "whatever whatever"})
        s2, o2 = cl.call("POST", "/v1/auth/login", {"username": "bo@acme.test", "password": "whatever whatever"})
        self.assertEqual((s1, o1["error"]["message"]), (s2, o2["error"]["message"]))

        # --- device-key login is phishing-resistant and origin-bound ---
        cl.call("POST", "/v1/auth/device/login", self.device_sign("bo", "bo@acme.test", origin="https://acme-login.evil"), expect=401)
        _, ds = cl.call("POST", "/v1/auth/device/login", self.device_sign("bo", "bo@acme.test"), expect=200)
        self.assertTrue(ds["phishing_resistant"])

        # --- idle timeout: the 16-minute lockout wait also expired Ada's idle session ---
        s, out = cl.call("GET", "/v1/me", token=ada_t)
        self.assertEqual((s, out["error"]["message"]), (401, "session expired"))
        ada_t = self.admin_session("ada", "ada@acme.test")

        # --- evidence: complete, verifiable, and tamper-evident ---
        _, ver = cl.call("GET", "/v1/evidence/verify", token=ada_t, expect=200)
        self.assertTrue(ver["ok"], ver)
        _, seal = cl.call("POST", "/v1/evidence/seal", token=ada_t, expect=200)
        self.assertIn("signature", seal)
        _, evs = cl.call("GET", f"/v1/evidence?subject={leo['principal']}", token=ada_t, expect=200)
        actions = {r["action"] for r in evs["records"]}
        for a in ("identity.principal.created", "identity.principal.deactivated", "authority.grant.revoked"):
            self.assertIn(a, actions)
        decisions = [r for r in self.c.evidence.query(self.c.ctx_for(self.t["tenant"])) if r["evidence_class"] == "DECISION"]
        self.assertTrue(all(r["details"]["versions"].get("policy_bundle") for r in decisions if r["outcome"] != "DENY"))
        _, ev = cl.call("GET", "/v1/events/authority", token=ada_t, expect=200)
        self.assertTrue(any(e["event_type"] == "authority.grant.revoked" for e in ev["events"]))
        ctx = self.c.ctx_for(self.t["tenant"])
        self.c.ledger._tamper(ctx, "evidence", 5, b'{"forged": true}')
        _, ver = cl.call("GET", "/v1/evidence/verify", token=ada_t, expect=200)
        self.assertFalse(ver["ok"])
        self.assertEqual(ver["first_bad_position"], 5)


if __name__ == "__main__":
    unittest.main(verbosity=2)
