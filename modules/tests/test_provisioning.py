"""SCIM provisioning end to end, over real HTTP against a reference SCIM 2.0 service provider: target approval and
data minimization, push on grant and revocation, groups, movers, leavers with delayed deletion, outages with back-off
and degradation, adoption after an interrupted push, reconciliation of orphans, drift and missing accounts, wrong
credentials, and data-subject erasure reaching the application."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import DAY, ManualClock  # noqa: E402
from ucp_contracts import Conflict, Invalid, NotFound, Unavailable  # noqa: E402
from ucp_memory.scim_server import ENTERPRISE, ReferenceScimServer  # noqa: E402
from ucp_scim import ScimConnector  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402


class Provisioning(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock()
        cls.c = Container(profile=os.environ.get("UCP_PROFILE", "memory"), data_dir=os.environ.get("UCP_DATA_DIR"), clock=cls.clock,
                          rp_origin=ORIGIN, platform_key="pk", master_key=bytes(range(32)))
        cls.c.dev_loopback_targets = True
        cls.api = Api(cls.c)
        _, cls.t = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.pep, cls.hr, cls.secrets = cls.t["clients"]["pep"], cls.t["clients"]["hr"], {}
        cls.ctx = cls.c.ctx_for(cls.t["tenant"])
        cls.app = ReferenceScimServer("app-token-7f3a").start()

    @classmethod
    def tearDownClass(cls):
        cls.app.stop()

    def sc(self):
        return system_call(self.ctx, "t")

    def remote(self, principal):
        hits = [u for u in self.app.users.values() if u.get("externalId") == principal]
        self.assertLessEqual(len(hits), 1, "duplicate accounts")
        return hits[0] if hits else None

    def group(self, name):
        return next((g for g in self.app.groups.values() if g["displayName"] == name), None)

    def fresh(self):
        return self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test")

    def test_provisioning(self):
        cl, c, root = self.cl, self.c, self.t["root_scope"]
        ada, bo = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        self.enroll("bo", bo["enrollment_code"], "another long passphrase")
        ada_t, bo_t = self.fresh()
        people = {}
        for emp, name, dept in (("E-1", "Leo", "Engineering"), ("E-2", "Mia", "Sales"), ("E-3", "Zoe", "Engineering"), ("E-4", "Kai", "Ops")):
            _, j = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": emp, "email": f"{name.lower()}@acme.test", "display_name": name,
                                                     "department": dept, "title": "Engineer"}, client=self.hr, expect=200)
            people[name] = j["principal"]
        leo, mia, zoe, kai = (people[n] for n in ("Leo", "Mia", "Zoe", "Kai"))
        cl.call("POST", "/v1/actions", {"code": "gh:repo.push", "resource_types": ["repo"], "criticality": "MEDIUM", "side_effect_class": "REVERSIBLE"},
                token=ada_t, expect=201)
        for role in ("github-user", "github-admin"):
            cl.call("POST", "/v1/roles", {"name": role, "permissions": [{"effect": "ALLOW", "actions": ["gh:repo.push"], "resource_types": ["repo"]}],
                                          "risk_rating": "MEDIUM", "owner": bo["principal"]}, token=ada_t, expect=201)
        assign = lambda who, role: cl.call("POST", "/v1/role-assignments", {"principal": who, "role": role, "scope": root,  # noqa: E731
                                                                            "justification": "app access"}, token=ada_t, expect=201)[1]["grant"]
        revoke = lambda g: cl.call("POST", f"/v1/grants/{g}/revoke", {"reason": "no longer needed"}, token=ada_t, expect=200)  # noqa: E731

        # ---- target registration: https only, minimal attributes, second-person approval ----
        body = {"name": "GitHub", "base_url": self.app.base_url, "token": "app-token-7f3a", "role": "github-user",
                "attributes": ["display_name", "email", "department"], "groups": {"github-admin": "gh-admins"}, "delete_after_days": 7}
        cl.call("POST", "/v1/provisioning-targets", {**body, "base_url": "http://scim.example.com/v2"}, token=ada_t, expect=400)
        cl.call("POST", "/v1/provisioning-targets", {**body, "attributes": ["display_name", "birth_date"]}, token=ada_t, expect=400)
        _, tg = cl.call("POST", "/v1/provisioning-targets", body, token=ada_t, expect=201)
        self.assertNotIn("token_sealed", tg)
        self.assertNotIn("app-token-7f3a", str(c.provisioning.targets.get(self.sc(), tg["uid"])[0]))
        assign(leo, "github-user")
        self.assertIsNone(self.remote(leo))                                                          # draft targets receive nothing
        cl.call("POST", f"/v1/provisioning-targets/{tg['uid']}/approve", {}, token=ada_t, expect=409)
        _, tg = cl.call("POST", f"/v1/provisioning-targets/{tg['uid']}/approve", {}, token=bo_t, expect=200)
        tid = tg["uid"]
        r = self.remote(leo)                                                                         # pushed on approval
        self.assertEqual((r["userName"], r["displayName"], r["active"], r[ENTERPRISE]), ("leo@acme.test", "Leo", True, {"department": "Engineering"}))
        self.assertNotIn("title", r)                                                                 # not in the attribute list
        self.assertNotIn("employeeNumber", r[ENTERPRISE])
        self.assertIn(tg["privacy_asset"], [a["uid"] for a in c.privacy._external_assets(self.sc())])

        # ---- grants and revocations push at once; groups follow roles ----
        gm = assign(mia, "github-user")
        self.assertTrue(self.remote(mia)["active"])
        ga = assign(leo, "github-admin")
        self.assertEqual([m["value"] for m in self.group("gh-admins")["members"]], [self.remote(leo)["id"]])
        revoke(ga)
        self.assertEqual(self.group("gh-admins")["members"], [])
        gl = [g for g in c.authority.grants_of(self.sc(), leo, "ROLE_ASSIGNMENT") if g["payload"]["role"] == "github-user"][0]["uid"]
        leo_id = self.remote(leo)["id"]
        revoke(gl)
        self.assertFalse(self.remote(leo)["active"])                                                  # disabled, not deleted
        gl = assign(leo, "github-user")
        self.assertEqual((self.remote(leo)["id"], self.remote(leo)["active"]), (leo_id, True))        # same account re-enabled

        # ---- movers: changed attributes are pushed ----
        cl.call("POST", "/v1/hr/events", {"type": "MOVER", "employee_no": "E-1", "department": "Platform"}, client=self.hr, expect=200)
        self.assertEqual(self.remote(leo)[ENTERPRISE]["department"], "Platform")

        # ---- leavers: disabled at once, deleted after the retention period ----
        cl.call("POST", "/v1/hr/events", {"type": "LEAVER", "employee_no": "E-2"}, client=self.hr, expect=200)
        mia_id = self.remote(mia)["id"]
        self.assertFalse(self.remote(mia)["active"])
        self.clock.advance(6 * 86400)
        ada_t, bo_t = self.fresh()
        cl.call("POST", f"/v1/provisioning-targets/{tid}/sync", {}, token=ada_t, expect=200)
        self.assertIsNotNone(self.remote(mia))
        self.clock.advance(2 * 86400)
        ada_t, bo_t = self.fresh()
        _, rep = cl.call("POST", f"/v1/provisioning-targets/{tid}/sync", {}, token=ada_t, expect=200)
        self.assertEqual(rep.get("DELETED"), 1)
        self.assertNotIn(mia_id, self.app.users)

        # ---- outages: the grant still succeeds, the push is retried; repeated failures degrade the target ----
        self.app.fail_next(1, 503)
        assign(zoe, "github-user")
        self.assertIsNone(self.remote(zoe))
        self.assertEqual([o["kind"] for o in c.provisioning.operations(self.sc(), tid, "RETRY")], ["CREATE"])
        cl.call("POST", f"/v1/provisioning-targets/{tid}/sync", {}, token=ada_t, expect=200)
        self.assertTrue(self.remote(zoe)["active"])
        self.app.fail_next(1, 429)                                                                   # rate limited on an update
        cl.call("POST", "/v1/hr/events", {"type": "MOVER", "employee_no": "E-3", "department": "Security"}, client=self.hr, expect=200)
        self.assertEqual(self.remote(zoe)[ENTERPRISE]["department"], "Engineering")
        self.assertEqual(c.provisioning.converge(self.sc(), c.provisioning.targets.get(self.sc(), tid)[0], zoe), "BACKOFF")
        self.clock.advance(61)
        self.assertEqual(c.provisioning.converge(self.sc(), c.provisioning.targets.get(self.sc(), tid)[0], zoe), "UPDATED")
        self.assertEqual(self.remote(zoe)[ENTERPRISE]["department"], "Security")
        self.app.fail_next(30, 500)
        for _ in range(3):                                                                          # 2 failing pushes per sync
            for who in (leo, zoe):
                link, ver = c.provisioning.accounts.get(self.sc(), f"{tid}|{who}")
                c.provisioning.accounts.update(self.sc(), f"{tid}|{who}", ver, {**link, "digest": "stale"}, "test.force_push", {})
            cl.call("POST", f"/v1/provisioning-targets/{tid}/sync", {}, token=ada_t, expect=200)
            self.clock.advance(3 * 3600)
            ada_t, bo_t = self.fresh()
        self.assertEqual(cl.call("GET", f"/v1/provisioning-targets/{tid}", token=ada_t)[1]["state"], "DEGRADED")
        self.app._faults.clear()
        cl.call("POST", f"/v1/provisioning-targets/{tid}/resume", {}, token=ada_t, expect=200)
        cl.call("POST", f"/v1/provisioning-targets/{tid}/sync", {}, token=ada_t, expect=200)
        self.assertEqual(cl.call("GET", f"/v1/provisioning-targets/{tid}", token=ada_t)[1]["failures"], 0)

        # ---- an interrupted earlier push left an account behind: it is adopted, not duplicated ----
        conn = ScimConnector(self.app.base_url, "app-token-7f3a", allow_insecure_loopback=True)
        conn.create_account(self.ctx, {"external_id": kai, "user_name": "kai@acme.test", "active": True})
        assign(kai, "github-user")
        self.assertEqual((self.remote(kai)["displayName"], self.remote(kai)[ENTERPRISE]["department"]), ("Kai", "Ops"))

        # ---- suspension keeps the grant but disables the account until reactivation ----
        c.identity.suspend(self.sc(), kai, "INVESTIGATION")
        self.assertFalse(self.remote(kai)["active"])
        c.identity.reactivate(self.sc(), kai, "CLEARED")
        self.assertTrue(self.remote(kai)["active"])

        # ---- reconciliation: orphans, drift, missing ----
        ghost = conn.create_account(self.ctx, {"external_id": "urn:someone:else", "user_name": "ghost@acme.test", "active": True})
        conn.update_account(self.ctx, self.remote(leo)["id"], {"display_name": "Leo (admin)", "title": "Owner"})
        del self.app.users[self.remote(zoe)["id"]]
        _, rec = cl.call("POST", f"/v1/provisioning-targets/{tid}/reconcile", {}, token=ada_t, expect=200)
        self.assertEqual([o["remote_id"] for o in rec["orphans"]], [ghost["id"]])
        self.assertEqual([(d["principal"], d["fields"]) for d in rec["drift"]], [(leo, ["display_name", "title"])])
        self.assertEqual(rec["missing"], [zoe])
        self.assertTrue(self.app.users[ghost["id"]]["active"])                                      # report only
        _, rec = cl.call("POST", f"/v1/provisioning-targets/{tid}/reconcile", {"fix": True}, token=ada_t, expect=200)
        self.assertFalse(self.app.users[ghost["id"]]["active"])
        self.assertEqual(self.remote(leo)["displayName"], "Leo")
        self.assertNotIn("title", self.remote(leo))
        self.assertTrue(self.remote(zoe)["active"])
        _, rec = cl.call("POST", f"/v1/provisioning-targets/{tid}/reconcile", {}, token=ada_t, expect=200)
        self.assertEqual((rec["orphans"], rec["drift"], rec["missing"]), ([], [], []))

        # ---- a target with the wrong credential fails without retrying ----
        _, bad = cl.call("POST", "/v1/provisioning-targets", {**body, "name": "Wiki", "token": "wrong"}, token=ada_t, expect=201)
        _, bad = cl.call("POST", f"/v1/provisioning-targets/{bad['uid']}/approve", {}, token=bo_t, expect=200)
        self.assertEqual(bad["last_sync"]["result"], {"FAILED": 3})
        self.assertEqual({o["state"] for o in c.provisioning.operations(self.sc(), bad["uid"])}, {"FAILED"})
        cl.call("POST", f"/v1/provisioning-targets/{bad['uid']}/retire", {}, token=ada_t, expect=200)

        # ---- erasure reaches the application ----
        self.enroll("zoe", c.authn.issue_enrollment(self.sc(), zoe), "quiet copper lantern", device=False)
        zoe_t = self.login("zoe", "zoe@acme.test")
        zoe_id = self.remote(zoe)["id"]
        _, er = cl.call("POST", "/v1/me/privacy-requests", {"right": "ERASURE"}, token=zoe_t, expect=201)
        self.assertNotIn(zoe_id, self.app.users)
        asset = next(s for s in c.privacy.get(self.sc(), er["uid"])["systems"] if s["asset"] == tg["privacy_asset"])
        self.assertEqual(asset["status"], "DONE")
        with self.assertRaises(Exception):
            c.provisioning.accounts.get(self.sc(), f"{tid}|{zoe}")

        # ---- the connector's contract errors ----
        with self.assertRaises(NotFound):
            conn.get_account(self.ctx, "nope")
        with self.assertRaises(Conflict):
            conn.create_account(self.ctx, {"external_id": "x", "user_name": "LEO@acme.test", "active": True})
        with self.assertRaises(Conflict):
            conn.update_account(self.ctx, self.remote(leo)["id"], {"title": "x"}, etag='W/"1"')
        with self.assertRaises(Invalid):
            ScimConnector("http://10.0.0.5/scim/v2", "t")
        with self.assertRaises(Unavailable):
            ScimConnector("http://127.0.0.1:1/scim/v2", "t", timeout=1, allow_insecure_loopback=True).list_accounts(self.ctx)
        self.assertTrue(c.evidence.verify(self.ctx)["ok"])


if __name__ == "__main__":
    unittest.main()
