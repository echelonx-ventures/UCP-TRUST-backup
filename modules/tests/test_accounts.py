"""Finding an organization, changing an email address, administrators, operator accounts, RS256 tokens and browser access."""
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ucp  # noqa: E402,F401
from ucp_kernel import der  # noqa: E402
from ucp_kernel.crypto import rsa  # noqa: E402
from ucp_memory.integrations import NoMessageChannel  # noqa: E402
from ucp.api.http import Api  # noqa: E402
from ucp.app import jobs  # noqa: E402
from ucp.core.errors import ConflictVersion  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402
from ucp.federation import jose  # noqa: E402
from ucp.tenancy.directory import suggestion  # noqa: E402

from tests.harness import ORIGIN, Client, Harness, fresh_container, totp_now  # noqa: E402

PW = "violet harbor lantern"


class Base(Harness, unittest.TestCase):
    def setUp(self):
        self.clock = ManualClock()
        self.c = fresh_container(self.clock)
        self.api, self.mail, self.secrets = Api(self.c), self.c.channel, {}
        self.t = self.tenant("Acme")
        self.cl, self.pep = Client(self.api, self.t["tenant"]), self.t["clients"]["pep"]
        self.ctx = self.c.ctx_for(self.t["tenant"])
        self.sc = system_call(self.ctx, "test")

    def tenant(self, name, domain="acme.test", sovereign="eu"):
        return Client(self.api).call("POST", "/v1/platform/tenants", {"name": name, "sovereign": sovereign, "admins": [
            {"email": f"ada@{domain}", "display_name": "Ada"}, {"email": f"bo@{domain}", "display_name": "Bo"}]}, platform="pk", expect=201)[1]

    def admins(self):
        for a in self.t["admins"]:
            who = a["email"].split("@")[0]
            self.enroll(who, a["enrollment_code"], PW)
        return self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test")

    def raw(self, method, path, headers=None, body=b""):
        return self.api.handle_ex(method, path, headers or {}, body)


class Organizations(Base):
    def test_addresses(self):
        self.assertEqual(self.t["address"], "acme")
        other = self.tenant("ACME!", "other.test")
        self.assertEqual(other["address"], "acme-2")
        anon = Client(self.api)
        self.assertEqual(anon.call("GET", "/v1/sign-in/organizations/ACME", expect=200)[1], {"tenant": self.t["tenant"], "name": "Acme"})
        anon.call("GET", "/v1/sign-in/organizations/nobody", expect=404)
        ada, _ = self.admins()
        self.cl.call("PUT", "/v1/organization/address", {"address": "acme-2"}, token=ada, expect=409)            # somebody else's
        for bad in ("a", "-acme", "acme-", "a--b", "1acme", "admin", "Acme GmbH", "a" * 31):
            self.cl.call("PUT", "/v1/organization/address", {"address": bad}, token=ada, expect=400)
        o = self.cl.call("PUT", "/v1/organization/address", {"address": "acme-group"}, token=ada, expect=200)[1]
        self.assertEqual(o["link"], f"{ORIGIN}/ui/#login?org=acme-group")
        for a in ("acme", "acme-group"):                                                                       # the old one keeps leading here
            self.assertEqual(anon.call("GET", f"/v1/sign-in/organizations/{a}", expect=200)[1]["tenant"], self.t["tenant"])
        for n in range(3):
            self.cl.call("PUT", "/v1/organization/address", {"address": f"acme-x{n}"}, token=ada, expect=200)
        self.cl.call("PUT", "/v1/organization/address", {"address": "acme-x9"}, token=ada, expect=409)

    def test_a_person_without_rights_cannot_change_the_address(self):
        _, j = self.cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "E1", "email": "leo@acme.test", "display_name": "Leo", "department": "Ops"},
                            client=self.t["clients"]["hr"], expect=200)
        self.enroll("leo", j["enrollment_code"], PW)
        leo = self.admin_session("leo", "leo@acme.test")
        for method, path, body in (("PUT", "/v1/organization/address", {"address": "mine"}), ("GET", "/v1/administrators", None),
                                   ("POST", "/v1/administrators/changes", {"principal": j["principal"], "change": "ADD", "reason": "x"})):
            self.assertEqual(self.cl.call(method, path, body, token=leo)[0], 403, path)

    def test_names_become_usable_addresses(self):
        for name, want in (("Müller & Söhne GmbH", "muller-sohne-gmbh"), ("3M", "org-3m"), ("株式会社", "org"), ("Admin", "org-admin")):
            self.assertEqual(suggestion(name), want)

    def test_finding_by_email(self):
        two = self.tenant("Beta", "acme.test", "us")
        anon = Client(self.api)
        same = anon.call("POST", "/v1/auth/find-organization", {"email": "Ada@acme.test"}, expect=202)
        body = self.mail.last_to("ada@acme.test")["body"]
        self.assertIn(f"{ORIGIN}/ui/#login?org=acme\n", body + "\n")
        self.assertIn(f"{ORIGIN}/ui/#login?org={two['address']}", body)
        self.assertEqual(anon.call("POST", "/v1/auth/find-organization", {"email": "nobody@acme.test"}, expect=202), same)
        self.assertIsNone(self.mail.last_to("nobody@acme.test"))
        self.c.tenancy.set_suspended(self.c.tenancy.operator_call(self.c.ctx_for(two["tenant"]), "sam"), True, "test")
        self.c.identity.suspend(self.sc, self.t["admins"][0]["principal"], "test")
        self.assertEqual(self.c.directory.organizations_of("ada@acme.test"), [])                              # nowhere to sign in now
        # erasing the person takes the address out of the index as well
        self.c.identity.erase(self.sc, self.t["admins"][0]["principal"])
        self.assertEqual(self.c.directory.emails.find(system_call(type(self.ctx)("platform", "eu"), "x"), "tenants", [self.t["tenant"]]).__len__(), 1)   # only Bo

    def test_organizations_from_before_get_an_address_and_an_index(self):
        pc = self.c.tenancy.platform_call("eu")
        d, v = self.c.tenancy.tenants.get(pc, self.t["tenant"])
        d.pop("address")
        self.c.tenancy.tenants.update(pc, self.t["tenant"], v, d, "test", {})
        self.c.directory.note(self.sc, "ada@acme.test", False)
        self.assertEqual(self.c.directory.organizations_of("ada@acme.test"), [])
        jobs.run_once(self.c)
        self.assertEqual([o["address"] for o in self.c.directory.organizations_of("ada@acme.test")], ["acme"])


class EmailAddresses(Base):
    def customer(self, email="eve@mail.test"):
        self.c.registration.configure(self.sc, enabled=True)
        _, r = self.cl.call("POST", "/v1/registrations", {"email": email, "password": PW, "display_name": "Eve"})
        self.cl.call("POST", f"/v1/registrations/{r['registration']}/verify", {"code": self.code(email)}, expect=200)
        return self.sign_in(email)

    def code(self, email):
        return re.search(r"\b(\d{6})\b", self.mail.last_to(email)["body"]).group(1)

    def sign_in(self, email, expect=200, password=PW):
        return self.cl.call("POST", "/v1/auth/login", {"username": email, "password": password}, expect=expect)[1].get("token")

    def test_a_customer_moves_to_a_new_address(self):
        me, other = self.customer(), self.sign_in("eve@mail.test")
        self.cl.call("POST", "/v1/me/email", {"email": "new@mail.test"}, token=me, expect=400)                     # the session alone is not enough
        self.cl.call("POST", "/v1/me/email", {"email": "new@mail.test", "password": "wrong password here"}, token=me, expect=400)
        self.cl.call("POST", "/v1/auth/password-reset", {"email": "eve@mail.test"}, expect=202)
        link = re.search(r"code=(\S+)", self.mail.last_to("eve@mail.test")["body"]).group(1)
        self.cl.call("POST", "/v1/me/email", {"email": "New@mail.test", "password": PW}, token=me, expect=202)
        code = self.code("new@mail.test")
        self.cl.call("POST", "/v1/me/email/confirm", {"code": "000000" if code != "000000" else "111111"}, token=me, expect=400)
        self.sign_in("eve@mail.test")                                                                               # nothing changed yet
        self.cl.call("POST", "/v1/me/email/confirm", {"code": code}, token=me, expect=200)
        self.cl.call("GET", "/v1/me", token=me, expect=200)
        self.cl.call("GET", "/v1/me", token=other, expect=401)
        self.sign_in("eve@mail.test", expect=401)
        self.sign_in("new@mail.test")
        self.assertIn("another email address", self.mail.last_to("eve@mail.test")["body"])
        self.cl.call("POST", "/v1/auth/password-reset/confirm", {"code": link, "password": "copper meadow whistle"}, expect=409)   # went to the old mailbox
        self.customer("eve@mail.test")                                                                               # free again
        self.assertEqual(len(self.c.directory.organizations_of("new@mail.test")), 1)

    def test_codes_run_out(self):
        me = self.customer()
        self.cl.call("POST", "/v1/me/email", {"email": "new@mail.test", "password": PW}, token=me, expect=202)
        code = self.code("new@mail.test")
        wrong = "000000" if code != "000000" else "111111"
        for _ in range(5):
            self.cl.call("POST", "/v1/me/email/confirm", {"code": wrong}, token=me, expect=400)
        self.cl.call("POST", "/v1/me/email/confirm", {"code": code}, token=me, expect=409)

    def test_a_taken_address_is_not_revealed_and_not_given(self):
        me = self.customer()
        self.customer("ann@mail.test")
        a = self.cl.call("POST", "/v1/me/email", {"email": "ann@mail.test", "password": PW}, token=me, expect=202)[1]
        b = self.cl.call("POST", "/v1/me/email", {"email": "free@mail.test", "password": PW}, token=me, expect=202)[1]
        self.assertEqual(a.keys(), b.keys())
        self.assertNotRegex(self.mail.last_to("ann@mail.test")["body"], r"\b\d{6}\b")

    def test_a_second_factor_is_asked_for(self):
        me = self.customer()
        uid = self.cl.call("GET", "/v1/me", token=me)[1]["principal"]
        self.enroll("eve", self.c.authn.issue_enrollment(self.sc, uid), PW)
        me = self.sign_in("eve@mail.test")
        self.cl.call("POST", "/v1/me/email", {"email": "new@mail.test", "password": PW}, token=me, expect=401)
        self.cl.call("POST", "/v1/me/email", {"email": "new@mail.test"}, token=self.admin_session("eve", "eve@mail.test"), expect=202)

    def test_two_administrators_move_a_colleague(self):
        ada, bo = self.admins()
        _, j = self.cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "E1", "email": "leo@acme.test", "display_name": "Leo", "department": "Ops"},
                            client=self.t["clients"]["hr"], expect=200)
        self.enroll("leo", j["enrollment_code"], PW)
        leo = self.login("leo", "leo@acme.test")
        self.cl.call("POST", "/v1/me/email", {"email": "x@acme.test"}, token=leo, expect=409)
        path = f"/v1/principals/{j['principal']}/sign-in-reset"
        self.cl.call("POST", path, {"reason": "lost mailbox", "new_email": "bo@acme.test"}, token=ada, expect=409)       # someone else's
        r = self.cl.call("POST", path, {"reason": "lost mailbox", "new_email": "leo2@acme.test"}, token=ada, expect=201)[1]
        self.assertEqual(r["state"], "PENDING_APPROVAL")
        self.cl.call("POST", f"/v1/sign-in-resets/{r['uid']}/approve", {}, token=ada, expect=409)                          # not alone
        self.c.channel, was = self.c.channel, self.mail
        self.cl.call("POST", f"/v1/sign-in-resets/{r['uid']}/approve", {}, token=bo, expect=200)
        self.cl.call("GET", "/v1/me", token=leo, expect=401)
        code = re.search(r"enrollment code yourself: (\S+)", was.last_to("leo2@acme.test")["body"]).group(1)
        self.enroll("leo", code, PW)
        self.login("leo", "leo2@acme.test")
        self.sign_in("leo@acme.test", expect=401)
        self.assertIn("another email address", was.last_to("leo@acme.test")["body"])

    def test_nothing_moves_if_the_mail_cannot_be_sent(self):
        self.admins()
        self.c.mail.fallback = NoMessageChannel()
        op = self.c.tenancy.operator_call(self.ctx, "sam")
        with self.assertRaises(Exception):
            self.c.recovery.operator_reset(op, "ada@acme.test", "lost", "ada2@acme.test")
        self.c.mail.fallback = self.mail
        self.login("ada", "ada@acme.test")
        self.sign_in("ada2@acme.test", expect=401)

    def test_a_weak_password_does_not_use_the_code_up(self):
        code = self.t["admins"][0]["enrollment_code"]
        for weak in ("short", "ada-is-the-administrator"):
            self.cl.call("POST", "/v1/auth/enroll/password", {"enrollment_code": code, "password": weak}, expect=400)
        self.cl.call("POST", "/v1/auth/enroll/password", {"enrollment_code": code, "password": PW}, expect=201)

    def test_changing_the_password_ends_the_other_sessions(self):
        ada, _ = self.admins()
        other = self.login("ada", "ada@acme.test")
        self.cl.call("POST", "/v1/auth/enroll/password", {"password": "copper meadow whistle"}, token=ada, expect=201)
        self.cl.call("GET", "/v1/me", token=ada, expect=200)
        self.cl.call("GET", "/v1/me", token=other, expect=401)


class Administrators(Base):
    def join(self, who, no):
        _, j = self.cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": no, "email": f"{who}@acme.test", "display_name": who.title(), "department": "Ops"},
                            client=self.t["clients"]["hr"], expect=200)
        self.enroll(who, j["enrollment_code"], PW)
        return j["principal"]

    def change(self, token, uid, what, expect=201):
        return self.cl.call("POST", "/v1/administrators/changes", {"principal": uid, "change": what, "reason": "planned"}, token=token, expect=expect)[1]

    def decide(self, token, d, op="approve", expect=200):
        return self.cl.call("POST", f"/v1/administrators/changes/{d['uid']}/{op}", {}, token=token, expect=expect)[1]

    def names(self, token):
        return sorted(a["name"] for a in self.cl.call("GET", "/v1/administrators", token=token, expect=200)[1]["administrators"])

    def test_adding_and_removing(self):
        ada, bo = self.admins()
        uids = {a["email"][:2]: a["principal"] for a in self.t["admins"]}
        self.assertEqual(self.names(ada), ["Ada", "Bo"])
        cy, dee = self.join("cy", "E1"), self.join("dee", "E2")
        self.change(ada, uids["bo"], "REMOVE", expect=409)                                                       # one would remain
        self.change(ada, uids["bo"], "ADD", expect=409)
        self.change(ada, cy, "REMOVE", expect=409)
        d = self.change(ada, cy, "ADD")
        self.change(bo, cy, "ADD", expect=409)                                                                    # already waiting
        self.decide(ada, d, expect=409)
        self.assertNotEqual(self.cl.call("GET", "/v1/administrators", token=self.admin_session("cy", "cy@acme.test"))[0], 200)
        self.decide(bo, d)
        self.decide(bo, d, expect=409)
        cyt = self.admin_session("cy", "cy@acme.test")
        self.assertEqual(self.names(cyt), ["Ada", "Bo", "Cy"])
        # Ada gave Dee a role, and passed part of her rights on; then Ada stops being an administrator
        scope = self.c.system(self.ctx)["root_scope"]
        self.cl.call("POST", "/v1/actions", {"code": "app:doc.read", "resource_types": ["doc"], "criticality": "LOW", "side_effect_class": "READ_ONLY"}, token=ada, expect=201)
        self.cl.call("POST", "/v1/roles", {"name": "reader", "permissions": [{"effect": "ALLOW", "actions": ["app:doc.read"], "resource_types": ["doc"]}],
                                             "risk_rating": "LOW", "owner": uids["bo"]}, token=ada, expect=201)
        self.cl.call("POST", "/v1/role-assignments", {"principal": dee, "role": "reader", "scope": scope, "justification": "needs it"}, token=ada, expect=201)
        self.cl.call("POST", "/v1/grants", {"principal": dee, "actions": ["ucp:evidence.read"], "scope": scope, "justification": "helps"}, token=ada, expect=201)
        d = self.change(cyt, uids["ad"], "REMOVE")
        self.decide(ada, d, expect=409)                                                                            # not about herself
        self.decide(bo, d)
        self.assertNotEqual(self.cl.call("GET", "/v1/administrators", token=ada)[0], 200)
        self.assertEqual(self.names(cyt), ["Bo", "Cy"])                                                            # what she passed on ended
        self.assertEqual([r["role"] for r in self.c.entitlements.effective_roles(self.sc, dee)], ["reader"])
        self.assertEqual(self.c.tenancy.tenant("eu", self.t["tenant"])["root_admins"], [uids["bo"], cy])
        # Cy's authority does not hang on Ada, who proposed it; and the operator can rescue Cy now
        self.cl.call("POST", f"/v1/people/{uids['ad']}/remove", {"reason": "left"}, token=cyt, expect=200)
        self.assertEqual(self.names(cyt), ["Bo", "Cy"])
        Client(self.api).call("POST", f"/v1/platform/tenants/{self.t['tenant']}/sign-in-reset", {"operator": "sam", "email": "cy@acme.test", "reason": "lost phone"},
                              platform="pk", expect=201)
        self.assertTrue(self.c.evidence.verify(self.ctx)["ok"])

    def test_only_colleagues_and_rejection(self):
        ada, bo = self.admins()
        cy = self.join("cy", "E1")
        d = self.change(ada, cy, "ADD")
        self.decide(bo, d, "reject")
        self.decide(bo, d, expect=409)
        self.assertEqual(self.names(ada), ["Ada", "Bo"])
        self.change(ada, self.c.system(self.ctx)["pep_principal"], "ADD", expect=409)

    def test_a_failed_change_can_be_approved_again(self):
        ada, bo = self.admins()
        d = self.change(ada, self.join("cy", "E1"), "ADD")
        real = self.c.authority.issue
        self.c.authority.issue = lambda *a, **k: (_ for _ in ()).throw(ConflictVersion("busy"))
        self.decide(bo, d, expect=409)
        self.c.authority.issue = real
        self.decide(bo, d)
        self.assertEqual(self.names(ada), ["Ada", "Bo", "Cy"])


class Operators(Base):
    def op(self, method, path, body=None, token=None, key=None, expect=None, name=None):
        h = {**({"Authorization": f"Operator {token}"} if token else {}), **({"X-Platform-Key": key} if key else {}), **({"X-Operator": name} if name else {})}
        s, out = self.api.handle(method, path, h, json.dumps(body).encode() if body is not None else b"")
        if expect is not None:
            self.assertEqual(s, expect, out)
        return out

    def invite(self, email, role, **kw):
        return self.op("POST", "/v1/platform/operators", {"name": email.split("@")[0].title(), "email": email, "role": role}, expect=201, **kw)

    def join(self, who, code):
        t = self.op("POST", "/v1/auth/operator/enroll", {"code": code, "password": PW}, expect=201)
        self.secrets[who] = t["secret_base32"]
        return self.enter(who)

    def enter(self, who, expect=200, **kw):
        body = {"email": f"{who}@ops.test", "password": PW, "totp": totp_now(self.secrets[who], self.clock), **kw}
        out = self.op("POST", "/v1/auth/operator/login", body, expect=expect)
        self.clock.advance(31)
        return out.get("token")

    def code(self, who):
        return re.search(r"code=(\S+)", self.mail.last_to(f"{who}@ops.test")["body"]).group(1)

    def test_accounts_replace_the_key(self):
        self.assertEqual(self.op("GET", "/v1/auth/operator/options"), {"accounts": False, "key": True})
        r = self.invite("ann@ops.test", "OWNER", key="pk", name="sam")
        self.assertNotIn("link", r)                                        # mailed, so not shown to whoever invites
        ann = self.join("ann", self.code("ann"))
        self.op("POST", "/v1/auth/operator/enroll", {"code": self.code("ann"), "password": PW}, expect=401)     # once
        me = self.op("GET", "/v1/platform/console", token=ann, expect=200)["me"]
        self.assertEqual((me["email"], me["role"], me["ready"]), ("ann@ops.test", "OWNER", True))
        # what an operator does is recorded under their own name, whatever they claim
        self.op("POST", f"/v1/platform/tenants/{self.t['tenant']}/suspend", {"operator": "bob", "reason": "test"}, token=ann, name="bob", expect=200)
        self.assertTrue(self.c.tenancy.tenant("eu", self.t["tenant"])["suspension"]["by"].endswith(":operator:ann@ops.test"))
        self.op("POST", f"/v1/platform/tenants/{self.t['tenant']}/resume", {"operator": "ann@ops.test", "reason": "test"}, key="pk", expect=403)   # no posing
        self.op("PUT", "/v1/platform/key-access", {"allowed": False}, key="pk", name="sam", expect=409)
        self.op("PUT", "/v1/platform/key-access", {"allowed": False}, token=ann, expect=200)
        self.op("GET", "/v1/platform/console", key="pk", expect=401)
        self.op("POST", "/v1/platform/tenants", {"name": "X", "sovereign": "eu", "admins": []}, key="pk", expect=401)
        os.environ["UCP_PLATFORM_KEY_RECOVERY"] = "1"
        try:
            self.op("GET", "/v1/platform/console", key="pk", expect=200)
        finally:
            del os.environ["UCP_PLATFORM_KEY_RECOVERY"]
        self.op("POST", "/v1/auth/operator/logout", token=ann, expect=200)
        self.op("GET", "/v1/platform/console", token=ann, expect=401)

    def test_both_factors_are_needed_and_guessing_locks(self):
        self.invite("ann@ops.test", "OWNER", key="pk", name="sam")
        self.join("ann", self.code("ann"))
        self.op("POST", "/v1/auth/operator/login", {"email": "ann@ops.test", "password": PW}, expect=400)
        a = self.op("POST", "/v1/auth/operator/login", {"email": "ann@ops.test", "password": PW, "totp": "000000"}, expect=401)
        b = self.op("POST", "/v1/auth/operator/login", {"email": "ann@ops.test", "password": "wrong wrong wrong", "totp": "000000"}, expect=401)
        self.assertEqual(a, b)                                              # does not say which part was wrong
        for _ in range(4):
            self.op("POST", "/v1/auth/operator/login", {"email": "ann@ops.test", "password": "wrong wrong wrong", "totp": "000000"}, expect=401)
        self.enter("ann", expect=401)
        self.clock.advance(16 * 60)
        self.enter("ann")
        # a tenant's session is not an operator's, and the other way round
        ada, _ = self.admins()
        self.op("GET", "/v1/platform/console", token=ada, expect=401)

    def test_an_idle_session_ends(self):
        self.invite("ann@ops.test", "OWNER", key="pk", name="sam")
        ann = self.join("ann", self.code("ann"))
        self.clock.advance(31 * 60)
        self.op("GET", "/v1/platform/console", token=ann, expect=401)

    def test_rights(self):
        self.invite("ann@ops.test", "OWNER", key="pk", name="sam")
        ann = self.join("ann", self.code("ann"))
        ids = {w: self.invite(f"{w}@ops.test", r, token=ann)["uid"] for w, r in (("max", "MANAGER"), ("vic", "VIEWER"))}
        mx, vic = self.join("max", self.code("max")), self.join("vic", self.code("vic"))
        for tok, brand, invite in ((vic, 403, 403), (mx, 200, 403), (ann, 200, 201)):
            self.op("PUT", "/v1/platform/brand", {"name": "Gate", "support_url": ""}, token=tok, expect=brand)
            self.op("POST", "/v1/platform/operators", {"name": "New One", "email": "new@ops.test", "role": "VIEWER"}, token=tok, expect=invite)
            self.op("GET", "/v1/platform/console", token=tok, expect=200)
        for path, body in (("rate-limits", {"principal": {"per_minute": 600, "at_once": 100}}), ("retention", {"history_days": 10}), ("web-origins", {"origins": []}),
                           ("texts", {})):
            self.op("PUT", f"/v1/platform/{path}", body, token=mx, expect=200)
        self.op("PUT", "/v1/platform/key-access", {"allowed": False}, token=mx, expect=403)
        me = self.op("GET", "/v1/platform/session", token=ann)["uid"]
        for op, body in (("remove", {}), ("role", {"role": "VIEWER"}), ("reset", {})):
            self.op("POST", f"/v1/platform/operators/{me}/{op}", body, token=ann, expect=409)          # not oneself
        self.op("PUT", "/v1/platform/key-access", {"allowed": False}, token=ann, expect=200)
        self.op("POST", f"/v1/platform/operators/{ids['max']}/role", {"role": "OWNER"}, token=ann, expect=200)
        self.op("POST", f"/v1/platform/operators/{me}/role", {"role": "MANAGER"}, token=mx, expect=200)    # takes effect at once
        self.op("POST", f"/v1/platform/operators/{ids['vic']}/remove", {}, token=ann, expect=403)
        self.op("POST", f"/v1/platform/operators/{ids['vic']}/reset", {}, token=mx, expect=200)
        self.op("GET", "/v1/platform/console", token=vic, expect=401)
        self.op("POST", f"/v1/platform/operators/{ids['vic']}/remove", {}, token=mx, expect=200)
        self.op("POST", "/v1/auth/operator/enroll", {"code": self.code("vic"), "password": PW}, expect=401)
        self.assertNotIn("link", self.invite("vic@ops.test", "VIEWER", token=mx))                          # and can come back
        self.join("vic", self.code("vic"))

    def test_the_first_operator_comes_before_email(self):
        self.c.mail.fallback = NoMessageChannel()
        r = self.invite("ann@ops.test", "OWNER", key="pk", name="sam")
        self.assertFalse(r["emailed"])
        self.join("ann", re.search(r"code=(\S+)", r["link"]).group(1))


class TokensAndBrowsers(Base):
    def app(self, ada, slug, **kw):
        return self.cl.call("POST", "/v1/federation/partners", {"name": slug, "slug": slug, "redirect_uris": [f"https://{slug}.example.com/cb"], **kw}, token=ada, expect=201)[1]

    def sign(self, client_id):
        call = system_call(self.ctx, "x")
        p = self.c.federation.partner(call, client_id)
        return self.api.oidc._sign(call, p, {"sub": "u"}), call

    def test_rs256(self):
        ada, _ = self.admins()
        jwks = f"/oidc/{self.t['tenant']}/jwks"
        first = self.raw("GET", jwks)[1]
        a, b = self.app(ada, "one")["application"], self.app(ada, "two", token_alg="EdDSA")["application"]
        keys = {k["kid"]: k for k in self.raw("GET", jwks)[1]["keys"]}
        self.assertEqual(first["keys"], list(keys.values()))                 # a key set remembered from before works for later applications
        for app, alg in ((a, "RS256"), (b, "EdDSA")):
            token, call = self.sign(app["client_id"])
            h = json.loads(jose.b64u_decode(token.split(".")[0]))
            self.assertEqual((h["alg"], keys[h["kid"]]["alg"]), (alg, alg))
            self.assertEqual(jose.decode(token, self.api.oidc._verifier(call), algs=("RS256", "EdDSA"))["sub"], "u")
            if alg == "RS256":                                              # as an off-the-shelf library checks it: from the published key alone
                num = lambda x: int.from_bytes(jose.b64u_decode(x), "big")      # noqa: E731
                k = keys[h["kid"]]
                self.assertTrue(rsa.verify(num(k["n"]), num(k["e"]), token.rsplit(".", 1)[0].encode(), jose.b64u_decode(token.rsplit(".", 1)[1])))
                forged = token.split(".")[0] + "." + jose.b64u(b'{"sub":"other"}') + "." + token.split(".")[2]
                with self.assertRaises(ValueError):
                    jose.decode(forged, self.api.oidc._verifier(call), algs=("RS256", "EdDSA"))
        self.assertTrue(der)
        self.cl.call("POST", "/v1/federation/partners", {"name": "x", "slug": "xx", "redirect_uris": ["https://x.test/"], "token_alg": "none"}, token=ada, expect=400)
        self.assertIn("RS256", self.raw("GET", f"/oidc/{self.t['tenant']}/.well-known/openid-configuration")[1]["id_token_signing_alg_values_supported"])

    def test_browser_applications(self):
        ada, _ = self.admins()
        self.app(ada, "shop", client_type="PUBLIC")
        ask = lambda path, origin, method="OPTIONS": self.raw(method, path, {"Origin": origin})      # noqa: E731
        acao = "Access-Control-Allow-Origin"
        token = f"/oidc/{self.t['tenant']}/token"
        s, _, h = ask(token, "https://shop.example.com")
        self.assertEqual((s, h[acao]), (204, "https://shop.example.com"))
        self.assertNotIn("Access-Control-Allow-Credentials", h)
        s, _, h = ask(token, "https://evil.example.com")
        self.assertEqual((s, acao in h), (403, False))
        self.assertNotIn(acao, ask(token, "https://evil.example.com", "POST")[2])
        self.assertEqual(ask(token, "https://shop.example.com", "POST")[2][acao], "https://shop.example.com")
        self.assertEqual(ask(f"/oidc/{self.t['tenant']}/jwks", "https://any.test", "GET")[2][acao], "*")
        self.assertNotIn(acao, ask(f"/oidc/{self.t['tenant']}/authorize", "https://shop.example.com", "GET")[2])
        # the API opens only to the sites the operator named, and never its operator part
        self.assertEqual(ask("/v1/me", "https://portal.example.com")[0], 403)
        put = lambda o: Client(self.api).call("PUT", "/v1/platform/web-origins", {"origins": o}, platform="pk")[0]      # noqa: E731
        for bad in (["*"], ["http://portal.example.com"], ["https://portal.example.com/x"], "x"):
            self.assertEqual(put(bad), 400)
        self.api.handle("PUT", "/v1/platform/web-origins", {"X-Platform-Key": "pk", "X-Operator": "sam"}, b'{"origins": ["https://portal.example.com"]}')
        self.assertEqual(ask("/v1/me", "https://portal.example.com")[0], 204)
        for never in ("/v1/platform/console", "/v1/auth/operator/login", "/v1/auth/external/finish"):
            self.assertEqual(ask(never, "https://portal.example.com")[0], 403, never)


if __name__ == "__main__":
    unittest.main()
