"""A self-registered customer can add a first second factor, but only by proving control of their email address; and a tenant
can ask for a higher isolation tier, but only the platform operator can grant it."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402

from tests.harness import ORIGIN, Client, Harness, totp_now, fresh_container  # noqa: E402

PW = "violet harbor lantern"
CODE, CONFIRM = "/v1/auth/second-factor/code", "/v1/auth/second-factor/confirm"


class AccountSafety(Harness, unittest.TestCase):
    def setUp(self):
        self.clock = ManualClock()
        self.c = fresh_container(self.clock)
        self.api = Api(self.c)
        _, self.t = Client(self.api).call("POST", "/v1/platform/tenants", {"name": "Shop", "sovereign": "eu", "admins": [
            {"email": "ada@shop.test", "display_name": "Ada"}, {"email": "bo@shop.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        self.cl, self.secrets, self.pep = Client(self.api, self.t["tenant"]), {}, self.t["clients"]["pep"]
        self.sc = system_call(self.c.ctx_for(self.t["tenant"]), "test")

    # ---- second factor -----------------------------------------------------------------------------------------
    def customer(self, email="eve@mail.test"):
        self.c.registration.configure(self.sc, enabled=True)
        _, r = self.cl.call("POST", "/v1/registrations", {"email": email, "password": PW, "display_name": "Eve"}, expect=202)
        self.cl.call("POST", f"/v1/registrations/{r['registration']}/verify", {"code": self.mailed(email)}, expect=200)
        return self.sign_in(email)

    def sign_in(self, email, expect=200, **extra):
        return self.cl.call("POST", "/v1/auth/login", {"username": email, "password": PW, **extra}, expect=expect)[1].get("token")

    def mailed(self, email):
        return re.search(r"\b(\d{6})\b", self.c.channel.last_to(email)["body"]).group(1)

    def wrong(self, email):
        return "000000" if self.mailed(email) != "000000" else "111111"

    def test_customer_adds_a_second_factor(self):
        tok = self.customer()
        self.cl.call("POST", "/v1/auth/enroll/totp", {}, token=tok, expect=401)                 # the password session alone: still refused
        self.cl.call("POST", CODE, {}, token=tok, expect=202)
        _, out = self.cl.call("POST", CONFIRM, {"code": self.mailed("eve@mail.test")}, token=tok, expect=200)
        code = out["enrollment_code"]
        self.cl.call("POST", "/v1/auth/enroll/password", {"enrollment_code": code, "password": "another long passphrase"}, expect=401)
        _, t = self.cl.call("POST", "/v1/auth/enroll/totp", {"enrollment_code": code}, expect=201)
        _, s = self.cl.call("POST", "/v1/auth/step-up/totp", {"code": totp_now(t["secret_base32"], self.clock)}, token=tok, expect=200)
        self.assertEqual(s["aal"], "AAL2")
        # from now on that factor guards further changes, for this session's password-only twin too
        self.cl.call("POST", CODE, {}, token=self.sign_in("eve@mail.test"), expect=401)
        self.cl.call("POST", "/v1/auth/enroll/device-key", {"public_key": "11" * 32}, token=tok, expect=201)
        self.assertNotIn(self.mailed("eve@mail.test"), str(self.c.evidence.records(self.sc.ctx)))   # the code is never in evidence

    def test_a_stolen_password_is_not_enough(self):
        tok = self.customer()
        self.cl.call("POST", CONFIRM, {"code": "123456"}, token=tok, expect=409)                # nothing was asked for
        for i in range(5):
            self.cl.call("POST", CODE, {}, token=tok, expect=202)
            right, wrong = self.mailed("eve@mail.test"), self.wrong("eve@mail.test")
            for _ in range(5):
                self.cl.call("POST", CONFIRM, {"code": wrong}, token=tok, expect=400)
            self.cl.call("POST", CONFIRM, {"code": right}, token=tok, expect=409)               # attempts are used up
        self.cl.call("POST", CODE, {}, token=tok, expect=409)                                   # and so are the codes for this hour
        self.assertIn("someone may know your password", self.c.channel.last_to("eve@mail.test")["body"])

    def test_codes_expire_and_work_once(self):
        tok = self.customer()
        self.cl.call("POST", CODE, {}, token=tok, expect=202)
        self.clock.advance(601)
        self.cl.call("POST", CONFIRM, {"code": self.mailed("eve@mail.test")}, token=tok, expect=409)
        self.cl.call("POST", CODE, {}, token=tok, expect=202)
        code = self.mailed("eve@mail.test")
        self.cl.call("POST", CONFIRM, {"code": code}, token=tok, expect=200)
        self.cl.call("POST", CONFIRM, {"code": code}, token=tok, expect=409)

    def test_unfinished_setup_can_be_started_again(self):
        tok = self.customer()
        for _ in range(2):                                                                     # the first app never produced a code
            self.cl.call("POST", CODE, {}, token=tok, expect=202)
            _, out = self.cl.call("POST", CONFIRM, {"code": self.mailed("eve@mail.test")}, token=tok, expect=200)
            _, t = self.cl.call("POST", "/v1/auth/enroll/totp", {"enrollment_code": out["enrollment_code"]}, expect=201)
        _, me = self.cl.call("GET", "/v1/me", token=tok, expect=200)
        self.assertEqual([a["method"] for a in me["authenticators"]].count("TOTP"), 1)
        self.sign_in("eve@mail.test", totp=totp_now(t["secret_base32"], self.clock))

    def test_workforce_accounts_still_need_an_enrollment_code(self):
        self.cl.call("POST", "/v1/auth/enroll/password", {"enrollment_code": self.t["admins"][0]["enrollment_code"], "password": PW}, expect=201)
        tok = self.sign_in("ada@shop.test")
        sent = len(self.c.channel.sent)
        _, err = self.cl.call("POST", CODE, {}, token=tok, expect=409)
        self.assertIn("administrator", err["error"]["message"])
        self.cl.call("POST", CONFIRM, {"code": "123456"}, token=tok, expect=409)
        self.assertEqual(len(self.c.channel.sent), sent)

    # ---- isolation tier ------------------------------------------------------------------------------------------
    def test_only_the_operator_grants_a_tier(self):
        for who, a in zip(("ada", "bo"), self.t["admins"]):
            self.enroll(who, a["enrollment_code"], "correct horse battery staple")
        ada, bo = self.admin_session("ada", "ada@shop.test"), self.admin_session("bo", "bo@shop.test")
        changes = "/v1/tenant/isolation/changes"
        op = f"/v1/platform/tenants/{self.t['tenant']}/isolation/changes"
        _, ch = self.cl.call("POST", changes, {"tier": "I2", "basis": "growth"}, token=ada, expect=201)
        plain = Client(self.api)
        for t in (ada, bo):                                                                    # neither administrator can approve it
            self.cl.call("POST", f"{changes}/{ch['uid']}/approve", {}, token=t, expect=404)
            self.cl.call("POST", f"{changes}/{ch['uid']}/rekey", {}, token=t, expect=404)
            self.cl.call("POST", f"{op}/{ch['uid']}/approve", {"operator": "sam"}, token=t, expect=401)
        plain.call("GET", op, platform="wrong", expect=401)
        tier = lambda: self.cl.call("GET", "/v1/tenant/isolation", token=ada, expect=200)[1]    # noqa: E731
        self.assertEqual((tier()["tier"], tier()["rate_multiplier"]), ("I1", 1.0))
        _, pend = plain.call("GET", op, platform="pk", expect=200)
        self.assertEqual([c["uid"] for c in pend["changes"]], [ch["uid"]])
        plain.call("POST", f"{op}/{ch['uid']}/approve", {}, platform="pk", expect=400)          # who decided is recorded
        plain.call("POST", f"{op}/{ch['uid']}/approve", {"operator": "x:y z"}, platform="pk", expect=400)
        _, done = plain.call("POST", f"{op}/{ch['uid']}/approve", {"operator": "sam@ucp"}, platform="pk", expect=200)
        self.assertTrue(done["approved_by"].endswith(":operator:sam@ucp"))
        self.assertEqual((tier()["tier"], tier()["rate_multiplier"]), ("I2", 2.0))
        plain.call("POST", f"{op}/{ch['uid']}/approve", {"operator": "sam"}, platform="pk", expect=409)
        # another administrator of the tenant can still stop a request
        _, ch = self.cl.call("POST", changes, {"tier": "I3", "basis": "more"}, token=ada, expect=201)
        self.cl.call("POST", f"{changes}/{ch['uid']}/reject", {"reason": "too expensive"}, token=bo, expect=200)
        plain.call("POST", f"{op}/{ch['uid']}/approve", {"operator": "sam"}, platform="pk", expect=409)
        self.assertEqual(tier()["tier"], "I2")

    def test_another_process_sees_the_new_tier(self):
        t = self.c.tenancy
        other = type(t)(t.store, self.clock)
        self.assertEqual(other.tier(self.sc)["tier"], "I1")
        ch = t.propose_tier(self.sc, "I2", "growth")
        t.approve_tier(t.operator_call(self.sc.ctx, "sam"), ch["uid"])
        self.clock.advance(31)
        self.assertEqual(other.tier(self.sc)["tier"], "I2")


if __name__ == "__main__":
    unittest.main()
