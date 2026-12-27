"""Account recovery: password reset by email, and sign-in resets by administrators and the platform operator. Most of this
file is about what recovery must not allow."""
import os
import re
import sys
import threading
import unittest
from urllib.parse import parse_qs

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ucp  # noqa: E402,F401
from ucp_memory.integrations import NoMessageChannel  # noqa: E402
from ucp.api.http import Api  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402

from tests.harness import ORIGIN, Client, Harness, totp_now, fresh_container  # noqa: E402

OLD, NEW = "violet harbor lantern", "copper meadow whistle"
RESET, CONFIRM = "/v1/auth/password-reset", "/v1/auth/password-reset/confirm"


class Recovery(Harness, unittest.TestCase):
    def setUp(self):
        self.clock = ManualClock()
        self.c = fresh_container(self.clock)
        self.api = Api(self.c)
        _, self.t = Client(self.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        self.cl, self.secrets, self.pep = Client(self.api, self.t["tenant"]), {}, self.t["clients"]["pep"]
        self.sc = system_call(self.c.ctx_for(self.t["tenant"]), "test")
        self.mail = self.c.channel

    def joiner(self, email="leo@acme.test", no="E-1", password=OLD):
        _, j = self.cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": no, "email": email, "display_name": "Leo",
                                                      "department": "Ops"}, client=self.t["clients"]["hr"], expect=200)
        if password:
            self.cl.call("POST", "/v1/auth/enroll/password", {"enrollment_code": j["enrollment_code"], "password": password}, expect=201)
        return j["principal"], j["enrollment_code"]

    def sign_in(self, email="leo@acme.test", password=OLD, expect=200, **kw):
        return self.cl.call("POST", "/v1/auth/login", {"username": email, "password": password, **kw}, expect=expect)[1].get("token")

    def link(self, email="leo@acme.test", page="recover"):
        m = re.search(re.escape(f"{ORIGIN}/ui/#{page}?") + r"(\S+)", self.mail.last_to(email)["body"])
        q = parse_qs(m.group(1))
        self.assertEqual(q["tenant"], [self.t["tenant"]])
        return q["code"][0]

    def ask(self, email="leo@acme.test"):
        self.cl.call("POST", RESET, {"email": email}, expect=202)
        return self.link(email)

    def confirm(self, code, password=NEW, expect=200, **kw):
        return self.cl.call("POST", CONFIRM, {"code": code, "password": password, **kw}, expect=expect)[1]

    # ---- password reset --------------------------------------------------------------------------------------------
    def test_reset_by_email(self):
        self.joiner()
        old = self.sign_in()
        spare, code = self.ask(), self.ask()
        self.confirm(code, "short", expect=400)                                         # a weak password does not use the link up
        self.confirm(code)
        self.cl.call("GET", "/v1/me", token=old, expect=401)                            # signed out everywhere
        self.sign_in(expect=401)
        self.sign_in(password=NEW)
        self.assertIn("was just changed", self.mail.last_to("leo@acme.test")["body"])
        for used in (code, spare):                                                      # single use, and the other link is void
            self.confirm(used, "yet another long phrase", expect=409)
        self.assertNotIn(code, str(self.c.evidence.records(self.sc.ctx)))

    def test_links_expire(self):
        self.joiner()
        code = self.ask()
        self.clock.advance(30 * 60 + 1)
        self.confirm(code, expect=409)
        self.confirm("made-up", expect=409)

    def test_the_answer_does_not_tell_who_has_an_account(self):
        self.joiner()
        self.joiner("nopass@acme.test", "E-2", password=None)
        leaver, _ = self.joiner("gone@acme.test", "E-3")
        self.cl.call("POST", "/v1/hr/events", {"type": "LEAVER", "employee_no": "E-3"}, client=self.t["clients"]["hr"], expect=200)
        known = self.cl.call("POST", RESET, {"email": "leo@acme.test"})
        n = len(self.mail.sent)
        for other in ("nobody@acme.test", "nopass@acme.test", "gone@acme.test", "not an address", "E-1"):
            self.assertEqual(self.cl.call("POST", RESET, {"email": other}), known, other)
        self.assertEqual(len(self.mail.sent), n)                                        # and nobody else was mailed
        # neither does its timing: the answer does not wait for the lookup or the mail server
        started, release, jobs = threading.Event(), threading.Event(), []
        self.c.defer = lambda fn: jobs.append(threading.Thread(target=lambda: (started.set(), release.wait(10), fn()))) or jobs[-1].start()
        self.assertEqual(self.cl.call("POST", RESET, {"email": "leo@acme.test"}), known)
        self.assertTrue(started.wait(5) and len(self.mail.sent) == n)
        release.set()
        jobs[0].join(10)
        self.assertEqual(len(self.mail.sent), n + 1)

    def test_someone_else_cannot_flood_or_block_the_owner(self):
        self.joiner()
        n = len(self.mail.sent)
        first = self.ask()
        for _ in range(9):
            self.cl.call("POST", RESET, {"email": "leo@acme.test"}, expect=202)
        self.assertEqual(len(self.mail.sent) - n, 5)
        self.confirm(first)                                                             # a link already in the inbox still works

    def test_the_mailbox_alone_does_not_defeat_a_second_factor(self):
        _, code = self.joiner()
        _, t = self.cl.call("POST", "/v1/auth/enroll/totp", {"enrollment_code": code}, expect=201)
        now = lambda: totp_now(t["secret_base32"], self.clock)                          # noqa: E731
        self.sign_in(totp=now())
        self.clock.advance(31)
        link = self.ask()
        err = self.confirm(link, expect=401)["error"]
        self.assertEqual((err["code"], err["details"]), ("STEP_UP_REQUIRED", {"methods": ["TOTP"]}))
        for _ in range(5):
            self.confirm(link, totp="000000" if now() != "000000" else "111111", expect=400)
        self.confirm(link, totp=now(), expect=409)                                      # five guesses, then the link is dead
        self.sign_in()                                                                  # and the old password still stands
        self.confirm(self.ask(), totp=now())
        self.sign_in(password=NEW)

    def test_a_device_key_account_uses_the_device_key(self):
        _, code = self.joiner()
        self.cl.call("POST", "/v1/auth/enroll/device-key", {"enrollment_code": code, "public_key": "11" * 32}, expect=201)
        self.assertIn("passkey or device key", self.confirm(self.ask(), expect=409)["error"]["message"])
        self.sign_in()

    def test_a_locked_account_can_be_recovered_and_a_suspended_one_cannot(self):
        uid, _ = self.joiner()
        for _ in range(5):
            self.sign_in(password="wrong wrong wrong", expect=401)
        self.sign_in(expect=401)
        self.confirm(self.ask())
        self.sign_in(password=NEW)
        link = self.ask()
        self.c.identity.suspend(self.sc, uid, "TEST")
        self.confirm(link, OLD, expect=409)

    def test_one_link_used_twice_at_once_changes_the_password_once(self):
        self.joiner()
        code, out = self.ask(), []
        ths = [threading.Thread(target=lambda k=k: out.append(self.cl.call("POST", CONFIRM, {"code": code, "password": f"{NEW} {k}"})[0])) for k in range(4)]
        [t.start() for t in ths], [t.join() for t in ths]
        self.assertEqual(sorted(out), [200, 409, 409, 409])

    # ---- sign-in reset ---------------------------------------------------------------------------------------------------
    def admins(self):
        for who, a in zip(("ada", "bo"), self.t["admins"]):
            self.enroll(who, a["enrollment_code"], "correct horse battery staple")
        return self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test")

    def reset(self, uid, token, expect=201, reason="lost phone"):
        return self.cl.call("POST", f"/v1/principals/{uid}/sign-in-reset", {"reason": reason}, token=token, expect=expect)[1]

    def test_an_administrator_resets_a_person(self):
        uid, first_code = self.joiner()
        ada, _ = self.admins()
        old, link = self.sign_in(), self.ask()
        self.cl.call("POST", f"/v1/principals/{uid}/sign-in-reset", {"reason": "x"}, token=old, expect=403)       # not for everyone
        out = self.reset(uid, ada)
        self.assertEqual(out["state"], "DONE")
        code = self.link(page="enroll")
        self.assertNotIn(code, str(out))                                                # the administrator never sees it
        self.cl.call("GET", "/v1/me", token=old, expect=401)
        self.sign_in(expect=401)
        self.confirm(link, expect=409)
        self.cl.call("POST", "/v1/auth/enroll/totp", {"enrollment_code": first_code}, expect=401)                 # earlier codes are void
        self.enroll("leo", code, NEW)
        self.login("leo", "leo@acme.test")

    def test_an_expired_enrollment_code_can_be_replaced(self):
        uid, code = self.joiner(password=None)
        ada, _ = self.admins()
        self.clock.advance(25 * 3600)
        self.cl.call("POST", "/v1/auth/enroll/password", {"enrollment_code": code, "password": OLD}, expect=401)
        self.reset(uid, self.admin_session("ada", "ada@acme.test"))
        self.cl.call("POST", "/v1/auth/enroll/password", {"enrollment_code": self.link(page="enroll"), "password": OLD}, expect=201)

    def test_administrators_need_a_second_administrator(self):
        ada, bo = self.admins()
        ada_uid, bo_uid = (a["principal"] for a in self.t["admins"])
        self.reset(ada_uid, ada, expect=409)                                            # not oneself
        n = len(self.mail.sent)
        r = self.reset(bo_uid, ada)
        self.assertEqual((r["state"], len(self.mail.sent)), ("PENDING_APPROVAL", n))
        self.cl.call("GET", "/v1/me", token=bo, expect=200)                             # nothing has happened to Bo yet
        for tok in (ada, bo):                                                           # neither the requester nor Bo can approve it
            self.cl.call("POST", f"/v1/sign-in-resets/{r['uid']}/approve", {}, token=tok, expect=409)
        third, code = self.joiner("cy@acme.test", "E-9", password=None)
        self.c.authority.issue(self.sc, self.t["root_of_authority"], third, "ADMIN_AUTHORITY", {"actions": ["ucp:*"]}, self.t["root_scope"],
                               justification="test")
        self.enroll("cy", code, "correct horse battery staple")
        cy = self.admin_session("cy", "cy@acme.test")
        _, pend = self.cl.call("GET", "/v1/sign-in-resets", token=cy, expect=200)
        self.assertEqual([p["name"] for p in pend["pending"]], ["Bo"])
        self.cl.call("POST", f"/v1/sign-in-resets/{r['uid']}/approve", {}, token=cy, expect=200)
        self.cl.call("GET", "/v1/me", token=bo, expect=401)
        self.link("bo@acme.test", "enroll")
        r = self.reset(ada_uid, cy)
        self.cl.call("POST", f"/v1/sign-in-resets/{r['uid']}/reject", {}, token=ada, expect=200)
        self.cl.call("POST", f"/v1/sign-in-resets/{r['uid']}/approve", {}, token=cy, expect=409)

    def test_nothing_changes_if_the_email_cannot_be_sent(self):
        uid, first_code = self.joiner()
        ada, _ = self.admins()
        tok, real = self.sign_in(), self.c.notifications.channel
        self.c.notifications.channel = NoMessageChannel()
        self.reset(uid, ada, expect=409)
        self.c.notifications.channel = real
        self.cl.call("GET", "/v1/me", token=tok, expect=200)
        self.sign_in()
        self.cl.call("POST", "/v1/auth/enroll/totp", {"enrollment_code": first_code}, expect=201)
        n = len(self.mail.sent)
        self.clock.advance(3600)
        self.c.notifications.dispatch_due(self.sc)
        self.assertEqual(len(self.mail.sent), n)                                        # and the dead code is not mailed later

    def test_the_operator_rescues_a_locked_out_tenant(self):
        self.joiner()
        self.clock.advance(25 * 3600)                                                   # both administrators let their first codes expire
        path, op = f"/v1/platform/tenants/{self.t['tenant']}/sign-in-reset", Client(self.api)
        body = {"operator": "sam", "email": "ada@acme.test", "reason": "codes expired; called back"}
        op.call("POST", path, body, platform="wrong", expect=401)
        op.call("POST", path, {**body, "email": "leo@acme.test"}, platform="pk", expect=409)       # root administrators only
        out = op.call("POST", path, body, platform="pk", expect=201)[1]
        self.assertTrue(out["requested_by"].endswith(":operator:sam"))
        code = self.link("ada@acme.test", "enroll")
        self.assertNotIn(code, str(out))
        self.enroll("ada", code, "correct horse battery staple")
        self.admin_session("ada", "ada@acme.test")


if __name__ == "__main__":
    unittest.main()
