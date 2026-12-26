"""Restart test: the sqlite profile keeps every piece of state on disk, so a new process opened on the same
data directory continues an access request that was half-approved before the restart."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
import ucp.core.store  # noqa: E402
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402
from ucp_contracts import Ctx, Permission  # noqa: E402

PLATFORM = "restart-platform-key"
PROFILE = "production" if os.environ.get("UCP_PROFILE") == "production" else "sqlite"


class RestartDurable(Harness, unittest.TestCase):
    def open(self, master_key=None):
        """Starts a fresh process-equivalent: new container and API over the same data directory."""
        self.c = Container(profile=PROFILE, data_dir=self.dir, clock=self.clock, rp_origin=ORIGIN, platform_key=PLATFORM,
                           master_key=master_key or self.mk)
        self.cl = Client(Api(self.c), getattr(self, "tenant", None))

    def test_half_approved_request_survives_restart(self):
        self.dir, self.clock, self.mk, self.secrets = tempfile.mkdtemp(prefix="ucp-restart-"), ManualClock(), os.urandom(32), {}
        self.open()
        _, t = Client(self.cl.api).call("POST", "/v1/platform/tenants", {"name": "Durable Ltd", "sovereign": "eu", "admins": [
            {"email": "ada@durable.test", "display_name": "Ada"}, {"email": "bo@durable.test", "display_name": "Bo"}]},
            platform=PLATFORM, expect=201)
        self.tenant, self.pep, hr, root = t["tenant"], t["clients"]["pep"], t["clients"]["hr"], t["root_scope"]
        self.cl.tenant = self.tenant
        ada, bo = t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        self.enroll("bo", bo["enrollment_code"], "another long passphrase")
        ada_t = self.admin_session("ada", "ada@durable.test")
        bo_t = self.admin_session("bo", "bo@durable.test")
        cl = self.cl
        cl.call("POST", "/v1/actions", {"code": "deploy:service.deploy", "resource_types": ["service"], "criticality": "HIGH",
                                        "side_effect_class": "IRREVERSIBLE"}, token=ada_t, expect=201)
        cl.call("POST", "/v1/roles", {"name": "deployer", "permissions": [{"effect": "ALLOW", "actions": ["deploy:service.deploy"],
                                      "resource_types": ["service"]}], "risk_rating": "HIGH", "owner": bo["principal"]}, token=ada_t, expect=201)
        _, mia = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "E-1", "email": "mia@durable.test",
                                                   "display_name": "Mia", "department": "Engineering"}, client=hr, expect=200)
        _, leo = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "E-2", "email": "leo@durable.test", "display_name": "Leo",
                                                   "department": "Engineering", "manager_employee_no": "E-1"}, client=hr, expect=200)
        self.enroll("mia", mia["enrollment_code"], "orchid lantern seventeen")
        self.enroll("leo", leo["enrollment_code"], "granite meadow ninety")
        leo_t, mia_t = self.login("leo", "leo@durable.test"), self.login("mia", "mia@durable.test")
        _, rq = cl.call("POST", "/v1/access-requests", {"role": "deployer", "scope": root, "justification": "release duty this sprint"},
                        token=leo_t, expect=201)
        cl.call("POST", f"/v1/access-requests/{rq['uid']}/decision", {"decision": "APPROVE"}, token=mia_t, expect=200)

        # ---- restart: everything below runs in a new container on the same files ----
        self.open()
        cl = self.cl
        cl.call("GET", "/v1/me", token=leo_t, expect=200)                                  # sessions survive
        _, pend = cl.call("GET", "/v1/approvals", token=bo_t, expect=200)
        self.assertEqual([p["uid"] for p in pend["pending"]], [rq["uid"]])
        cl.call("POST", f"/v1/access-requests/{rq['uid']}/decision", {"decision": "APPROVE"}, token=mia_t, expect=409)  # step done
        _, done = cl.call("POST", f"/v1/access-requests/{rq['uid']}/decision", {"decision": "APPROVE"}, token=bo_t, expect=200)
        self.assertEqual(done["state"], "FULFILLED", done)                                  # the workflow resumed
        _, chain = cl.call("GET", f"/v1/grants/{done['grant']}/chain", token=ada_t, expect=200)
        self.assertTrue(chain["valid"])                                                     # signing keys survived
        d = self.decide(leo_t, "deploy:service.deploy", {"type": "service", "scope": root, "classification": "CONFIDENTIAL"})
        self.assertNotEqual(d["outcome"], "DENY", d)
        self.login("mia", "mia@durable.test")                                               # sealed TOTP secret still opens
        call = ucp.core.store.Call(ctx=Ctx(self.tenant, "eu"), actor=mia["principal"])
        self.assertTrue(self.c.relationships.reports_to(call, leo["principal"], mia["principal"]))  # graph edge survived
        _, ver = cl.call("GET", "/v1/evidence/verify", token=ada_t, expect=200)
        self.assertTrue(ver["ok"], ver)                                                     # one chain across both processes
        _, ev = cl.call("GET", "/v1/events/governance", token=ada_t, expect=200)
        self.assertIn("governance.access_request.fulfilled", [e["event_type"] for e in ev["events"]])

        # ---- the wrong master key cannot unseal any key (sqlite keystore; an HSM enforces its own PIN) ----
        if PROFILE != "sqlite":
            return
        self.open(master_key=os.urandom(32))
        with self.assertRaises(Permission):
            self.c.kms.sign(Ctx(self.tenant, "eu"), self.c.tenant_keys(Ctx(self.tenant, "eu"))["authority"], b"x")


if __name__ == "__main__":
    unittest.main(verbosity=2)
