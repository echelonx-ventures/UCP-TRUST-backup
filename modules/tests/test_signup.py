"""Company self sign-up, what a new company needs next (inviting and removing people), and the operator's suspend switch."""
import os
import re
import sys
import threading
import unittest
from unittest import mock
from urllib.parse import parse_qs

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ucp  # noqa: E402,F401
from ucp_memory.integrations import NoMessageChannel  # noqa: E402
from ucp.api.http import Api  # noqa: E402
from ucp.app import jobs  # noqa: E402
from ucp.app.container import Container, signup_from_env  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402
from ucp.tenancy.service import TenancyService  # noqa: E402

from tests.harness import ORIGIN, Client, Harness, fresh_container  # noqa: E402

TERMS = "https://acme.example/terms"
FORM = {"company": "Kite & Sons Ltd", "name": "Kim Kite", "email": "kim@kite.test", "region": "eu", "colleague_name": "Lee Kite",
        "colleague_email": "lee@kite.test", "accept_terms": True}
PW = "correct horse battery staple"


class Signup(Harness, unittest.TestCase):
    def setUp(self):
        self.clock = ManualClock()
        self.c = fresh_container(self.clock)
        self.c.signups.enabled, self.c.signups.terms_url = True, TERMS
        for b in ("signup", "signup_mail", "signup_create"):
            self.c.rate_limits[b] = (1000, 1000)
        self.api, self.mail, self.secrets = Api(self.c), self.c.channel, {}
        self.web = Client(self.api)

    def start(self, expect=202, **kw):
        return self.web.call("POST", "/v1/signups", {**FORM, **kw}, expect=expect)[1]

    def link(self, address, page):
        m = re.search(re.escape(f"{ORIGIN}/ui/#{page}?") + r"(\S+)", self.mail.last_to(address)["body"])
        return {k: v[0] for k, v in parse_qs(m.group(1)).items()}

    def tenants(self):
        return self.web.call("GET", "/v1/platform/tenants", platform="pk", expect=200)[1]["tenants"]

    def company(self, **kw):
        self.start(**kw)
        _, out = self.web.call("POST", "/v1/signups/confirm", self.link({**FORM, **kw}["email"], "signup"), expect=201)
        self.cl = Client(self.api, out["tenant"])
        return out

    # ---- the way in ------------------------------------------------------------------------------------------------
    def test_a_company_signs_up_and_gets_to_work(self):
        self.start()
        self.assertEqual((self.tenants(), [m["to"] for m in self.mail.sent]), ([], ["kim@kite.test"]))       # nothing exists yet; Lee is not mailed
        self.assertNotIn("Kite", self.mail.sent[0]["body"])
        code = self.link("kim@kite.test", "signup")
        _, out = self.web.call("POST", "/v1/signups/confirm", code, expect=201)
        self.assertEqual(set(out), {"tenant", "company", "email", "enrollment_code"})                        # no machine secrets, no colleague's code
        t = self.tenants()[0]
        self.assertEqual((t["name"], t["state"], t["isolation_tier"], t["self_sign_up"]), (FORM["company"], "ACTIVE", "I1", True))
        self.assertEqual(self.c.tenancy.tenant("eu", out["tenant"])["signup"]["terms_url"], TERMS)
        self.web.call("POST", "/v1/signups/confirm", code, expect=409)
        self.assertEqual(self.link("kim@kite.test", "enroll")["code"], out["enrollment_code"])               # also by mail, if the page is closed
        lee = self.link("lee@kite.test", "enroll")
        self.assertEqual(lee["tenant"], out["tenant"])
        self.assertNotEqual(lee["code"], out["enrollment_code"])
        # nothing typed into the form is left behind on the platform side
        for state in ("ISSUED", "CREATING"):
            self.assertEqual(self.c.signups.pending.find(TenancyService.platform_call("eu"), "state", state), [])
        self.cl = Client(self.api, out["tenant"])
        self.enroll("kim", out["enrollment_code"], PW)
        kim = self.admin_session("kim", "kim@kite.test")
        self.clock.advance(6 * 86400)                                                                       # Lee takes almost a week
        self.enroll("lee", lee["code"], PW)
        kim, lee_t = self.admin_session("kim", "kim@kite.test"), self.admin_session("lee", "lee@kite.test")
        # they invite someone, who signs in; Kim is their manager, so access requests have an approver
        _, p = self.cl.call("POST", "/v1/people", {"name": "Max", "email": "max@kite.test", "department": "Ops"}, token=kim, expect=201)
        self.assertEqual((p["emailed"], set(p)), (True, {"principal", "emailed"}))
        self.assertIn(f"Kim Kite invited you to {FORM['company']}", self.mail.last_to("max@kite.test")["body"])
        self.enroll("max", self.link("max@kite.test", "enroll")["code"], PW)
        max_t = self.login("max", "max@kite.test")
        sc = system_call(self.c.ctx_for(out["tenant"]), "t")
        self.assertEqual(self.c.relationships.manager_of(sc, p["principal"]), self.c.identity.resolve(sc, "EMAIL", "kim@kite.test"))
        self.cl.call("POST", "/v1/people", {"name": "Max", "email": "max@kite.test", "department": "Ops"}, token=kim, expect=409)
        # ordinary people can do neither; nobody removes themselves or an administrator this way
        self.cl.call("POST", "/v1/people", {"name": "Eve", "email": "eve@kite.test", "department": "Ops"}, token=max_t, expect=403)
        self.cl.call("POST", f"/v1/people/{p['principal']}/remove", {"reason": "x"}, token=max_t, expect=403)
        kim_uid = self.c.identity.resolve(sc, "EMAIL", "kim@kite.test")
        for tok in (kim, lee_t):
            self.cl.call("POST", f"/v1/people/{kim_uid}/remove", {"reason": "x"}, token=tok, expect=409)
        self.cl.call("POST", f"/v1/people/{p['principal']}/remove", {"reason": "left"}, token=kim, expect=200)
        self.cl.call("GET", "/v1/me", token=max_t, expect=401)
        self.cl.call("POST", "/v1/auth/login", {"username": "max@kite.test", "password": PW}, expect=401)

    def test_an_administrator_who_never_set_up_can_be_invited_again(self):
        out = self.company()
        self.enroll("kim", out["enrollment_code"], PW)
        sc = system_call(self.c.ctx_for(out["tenant"]), "t")
        self.clock.advance(8 * 86400)
        old = self.link("lee@kite.test", "enroll")["code"]
        self.cl.call("POST", "/v1/auth/enroll/password", {"enrollment_code": old, "password": PW}, expect=401)
        _, r = self.cl.call("POST", f"/v1/principals/{self.c.identity.resolve(sc, 'EMAIL', 'lee@kite.test')}/sign-in-reset", {"reason": "code expired"},
                            token=self.admin_session("kim", "kim@kite.test"), expect=201)
        self.assertEqual(r["state"], "DONE")
        self.enroll("lee", self.link("lee@kite.test", "enroll")["code"], PW)

    # ---- what it refuses ------------------------------------------------------------------------------------------------
    def test_closed_unless_opened(self):
        self.start()
        code = self.link("kim@kite.test", "signup")
        self.c.signups.enabled = False
        self.start(expect=409)
        self.web.call("POST", "/v1/signups/confirm", code, expect=409)
        self.assertEqual(self.web.call("GET", "/v1/signups/settings", expect=200)[1], {"enabled": False, "terms_url": None, "regions": []})
        for env, ok in (({}, (False, "")), ({"UCP_SIGNUP": "on", "UCP_SIGNUP_TERMS_URL": TERMS}, (True, TERMS)), ({"UCP_SIGNUP": ""}, (False, "")),
                        ({"UCP_SIGNUP": "on"}, None), ({"UCP_SIGNUP": "on", "UCP_SIGNUP_TERMS_URL": "http://x"}, None), ({"UCP_SIGNUP": "yes"}, None)):
            clean = {k: v for k, v in os.environ.items() if not k.startswith("UCP_SIGNUP")}
            with self.subTest(env), mock.patch.dict(os.environ, {**clean, **env}, clear=True):
                if ok:
                    self.assertEqual(signup_from_env(), ok)
                else:
                    self.assertRaises(ValueError, signup_from_env)

    def test_bad_input(self):
        for bad in ({"accept_terms": False}, {"accept_terms": "yes"}, {"region": "ae"}, {"email": "nope"}, {"email": "a@b"}, {"email": "kim@kite.test\r\nBcc: x@y.test"},
                    {"email": "x@mailinator.com"}, {"colleague_email": "KIM@kite.test"}, {"company": "Win at https://evil.test"}, {"name": "www.evil.test"},
                    {"company": "<b>x</b>"}, {"company": "x"}, {"name": "k" * 81}, {"company": 7}):
            with self.subTest(bad):
                self.start(expect=400, **bad)
        self.assertEqual(self.mail.sent, [])
        # an unsupported region is refused on the operator's route too, and leaves nothing behind
        self.web.call("POST", "/v1/platform/tenants", {"name": "X", "sovereign": "ae", "admins": [{"email": "a@x.test", "display_name": "A"},
                      {"email": "b@x.test", "display_name": "B"}]}, platform="pk", expect=400)

    def test_floods_are_limited(self):
        self.c.rate_limits.update(signup=(5 / 3600, 5), signup_mail=(3 / 3600, 3), signup_create=(1 / 3600, 1))
        for i in range(5):
            self.start(email=f"u{i}@kite.test")
        self.start(expect=429, email="u9@kite.test")                                                         # one network
        for i in range(3):
            self.web.call("POST", "/v1/signups", FORM, ip=f"192.0.2.{i}", expect=202)
        self.web.call("POST", "/v1/signups", {**FORM, "email": " KIM@kite.test"}, ip="192.0.2.9", expect=429)      # one mailbox, many networks
        self.web.call("POST", "/v1/signups/confirm", self.link("u1@kite.test", "signup"), expect=201)
        self.web.call("POST", "/v1/signups/confirm", self.link("u2@kite.test", "signup"), expect=429)         # the platform's hourly budget
        self.assertEqual(len(self.tenants()), 1)

    def test_one_address_cannot_collect_organizations(self):
        for _ in range(3):
            self.company()
        self.start()
        self.web.call("POST", "/v1/signups/confirm", self.link("kim@kite.test", "signup"), expect=409)
        self.assertEqual(len(self.tenants()), 3)

    def test_two_clicks_create_one_organization(self):
        self.start()
        code, out = self.link("kim@kite.test", "signup"), []
        ths = [threading.Thread(target=lambda: out.append(self.web.call("POST", "/v1/signups/confirm", code)[0])) for _ in range(4)]
        [t.start() for t in ths], [t.join() for t in ths]
        self.assertEqual((sorted(out), len(self.tenants())), ([201, 409, 409, 409], 1))

    def test_failures_leave_a_way_forward(self):
        self.c.notifications.channel = NoMessageChannel()
        self.assertEqual(self.start(expect=503)["error"]["code"], "EMAIL_UNAVAILABLE")
        self.c.notifications.channel = self.mail
        self.start()
        code, real = self.link("kim@kite.test", "signup"), self.c.signups.bootstrap
        self.c.signups.bootstrap = mock.Mock(side_effect=RuntimeError("database went away"))
        self.web.call("POST", "/v1/signups/confirm", code, expect=500)
        self.c.signups.bootstrap = real
        self.web.call("POST", "/v1/signups/confirm", code, expect=201)                                        # the same link still works

    def test_unconfirmed_details_are_deleted(self):
        self.start(region="in")
        pc = TenancyService.platform_call("in")
        self.clock.advance(24 * 3600 + 1)
        self.web.call("POST", "/v1/signups/confirm", self.link("kim@kite.test", "signup"), expect=409)
        self.assertEqual(len(self.c.signups.pending.find(pc, "state", "ISSUED")), 1)
        jobs.run_once(self.c)
        self.assertEqual(self.c.signups.pending.find(pc, "state", "ISSUED"), [])

    # ---- the operator's switch ----------------------------------------------------------------------------------------------
    def test_suspending_a_tenant_stops_everything_and_resuming_restores_it(self):
        out = self.company()
        self.enroll("kim", out["enrollment_code"], PW)
        tok, path = self.login("kim", "kim@kite.test"), f"/v1/platform/tenants/{out['tenant']}"
        other = self.company(email="zoe@other.test", colleague_email="yan@other.test")
        self.cl = Client(self.api, out["tenant"])
        body = {"operator": "sam", "reason": "abuse report 12"}
        self.web.call("POST", f"{path}/suspend", body, platform="wrong", expect=401)
        self.web.call("POST", f"{path}/suspend", {"operator": "sam"}, platform="pk", expect=400)
        self.web.call("POST", f"{path}/suspend", body, platform="pk", expect=200)
        for method, p in (("GET", "/v1/me"), ("POST", "/v1/auth/login"), ("GET", f"/oidc/{out['tenant']}/.well-known/openid-configuration")):
            s, e = self.cl.call(method, p, {"username": "kim@kite.test", "password": PW} if method == "POST" else None, token=tok if p == "/v1/me" else None)
            self.assertEqual(s, 403, (p, e))
        Client(self.api, other["tenant"]).call("GET", "/v1/registration/notice", expect=200)                  # nobody else is affected
        self.assertEqual({t["name"]: t["state"] for t in self.tenants() if t["tenant"] == out["tenant"]}, {FORM["company"]: "SUSPENDED"})
        self.web.call("POST", f"{path}/suspend", body, platform="pk", expect=409)
        self.web.call("POST", f"{path}/resume", body, platform="pk", expect=200)
        self.cl.call("GET", "/v1/me", token=tok, expect=200)


if __name__ == "__main__":
    unittest.main()
