"""Customer identity end to end: self-registration (enumeration-resistant, guardian consent, fraud review),
consent with signed receipts and the LAW 7 compliance gate, identity proofing (ICAO MRZ, manual review SoD),
screening (hit disposition SoD), fraud (credential stuffing → risk → case → suspension), and data-subject
requests (export, legal hold, real erasure, external processors, deadlines)."""
import base64
import json
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.errors import GuardFailed  # noqa: E402
from ucp.core.store import Call, system_call  # noqa: E402
from ucp.core.util import DAY, ManualClock, canonical_json  # noqa: E402
from ucp_kernel.crypto import ed25519  # noqa: E402
from ucp_memory.integrations import mrz_check_digit  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402

NOTICE = "We use your data to run your account. With your permission we also send offers and measure usage."


def passport(surname, given, number, birth, expiry, sex="F", nat="UTO"):
    """Builds a TD3 MRZ with correct ICAO 9303 check digits (birth/expiry as YYMMDD)."""
    l1 = (f"P<{nat}{surname}<<{given.replace(' ', '<')}" + "<" * 44)[:44]
    num = (number + "<" * 9)[:9]
    opt = "<" * 14
    body = f"{num}{mrz_check_digit(num)}{nat}{birth}{mrz_check_digit(birth)}{sex}{expiry}{mrz_check_digit(expiry)}{opt}<"
    composite = body[0:10] + body[13:20] + body[21:43]
    return [l1, body + mrz_check_digit(composite)]


class CustomerIdentity(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock()
        cls.c = Container(profile=os.environ.get("UCP_PROFILE", "memory"), data_dir=os.environ.get("UCP_DATA_DIR"), clock=cls.clock,
                          rp_origin=ORIGIN, platform_key="pk", master_key=bytes(range(32)))
        cls.api = Api(cls.c)
        _, cls.t = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Shop", "sovereign": "eu", "admins": [
            {"email": "ada@shop.test", "display_name": "Ada"}, {"email": "bo@shop.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.pep, cls.secrets = cls.t["clients"]["pep"], {}
        cls.mail = cls.c.channel

    def code_for(self, address):
        m = self.mail.last_to(address)
        self.assertIsNotNone(m, f"no message to {address}")
        found = re.search(r"\b(\d{6})\b", m["body"])
        return found.group(1) if found else None

    seq = 0

    def register(self, email, name, consents, ip=None, **extra):
        CustomerIdentity.seq += 1                                    # ordinary sign-ups come from different networks
        _, r = self.cl.call("POST", "/v1/registrations", {"email": email, "password": "violet harbor lantern", "display_name": name,
                                                          "consents": consents, **extra}, device="phone-1", expect=202,
                            ip=ip or f"192.0.2.{CustomerIdentity.seq}")
        return r

    def customer_login(self, email):
        _, s = self.cl.call("POST", "/v1/auth/login", {"username": email, "password": "violet harbor lantern"}, expect=200)
        return s["token"]

    def test_customer_identity(self):
        cl, root = self.cl, self.t["root_scope"]
        ada, bo = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        self.enroll("bo", bo["enrollment_code"], "another long passphrase")
        ada_t, bo_t = self.admin_session("ada", "ada@shop.test"), self.admin_session("bo", "bo@shop.test")

        # ---- setup: notice, birthright, registration settings ----
        tmpl = {"key": "customer-notice", "version": "1", "data_categories": ["CONTACT", "USAGE", "BIOMETRIC"],
                "purposes": [{"code": "marketing", "description": "offers by email"}, {"code": "analytics", "description": "usage statistics"},
                             {"code": "identity_verification", "description": "check your ID document and selfie"}],
                "jurisdictions": ["EU-GDPR"], "processors": ["Mailer Co"]}
        cl.call("POST", "/v1/consent/templates", {**tmpl, "texts": {"fr": NOTICE}}, token=ada_t, expect=400)   # required locale missing
        cl.call("POST", "/v1/consent/templates", {**tmpl, "texts": {"en": NOTICE}}, token=ada_t, expect=201)
        cl.call("POST", "/v1/actions", {"code": "shop:order.place", "resource_types": ["order"], "criticality": "LOW",
                                        "side_effect_class": "REVERSIBLE"}, token=ada_t, expect=201)
        cl.call("POST", "/v1/actions", {"code": "crm:customer.email", "resource_types": ["customer"], "criticality": "LOW",
                                        "side_effect_class": "READ_ONLY"}, token=ada_t, expect=201)
        perm = lambda a, t: [{"effect": "ALLOW", "actions": [a], "resource_types": [t]}]  # noqa: E731
        cl.call("POST", "/v1/roles", {"name": "shopper", "permissions": perm("shop:order.place", "order"), "risk_rating": "LOW",
                                      "owner": bo["principal"]}, token=ada_t, expect=201)
        cl.call("POST", "/v1/roles", {"name": "marketer", "permissions": perm("crm:customer.email", "customer"), "risk_rating": "LOW",
                                      "owner": bo["principal"]}, token=ada_t, expect=201)
        cl.call("PUT", "/v1/birthright/Customers", {"roles": [{"role": "shopper"}]}, token=ada_t, expect=200)
        cl.call("POST", "/v1/registrations", {"email": "x@y.test", "password": "violet harbor lantern", "display_name": "X"}, expect=409)
        cl.call("PUT", "/v1/registration/settings", {"enabled": True, "consent_template": "customer-notice"}, token=ada_t, expect=200)
        _, notice = cl.call("GET", "/v1/registration/notice", expect=200)
        self.assertEqual((notice["jurisdiction"], notice["guardian_below_age"]), ("EU-GDPR", 16))

        # ---- self-registration ----
        s, out = cl.call("POST", "/v1/registrations", {"email": "eve@mail.test", "password": "short", "display_name": "Eve"})
        self.assertEqual(s, 400)
        r = self.register("eve@mail.test", "Eve Example", {"marketing": True, "analytics": False, "identity_verification": True})
        self.assertEqual(r["next"], "VERIFY_EMAIL")
        code = self.code_for("eve@mail.test")
        cl.call("POST", f"/v1/registrations/{r['registration']}/verify", {"code": "000000" if code != "000000" else "111111"}, expect=400)
        _, done = cl.call("POST", f"/v1/registrations/{r['registration']}/verify", {"code": code}, expect=200)
        eve = done["principal"]
        self.assertEqual((done["next"], len(done["birthright_grants"])), ("SIGN_IN", 1))
        # enumeration: a second registration for the same address looks identical, and only mails "account exists"
        r2 = self.register("eve@mail.test", "Eve Again", {})
        self.assertEqual(set(r2), {"registration", "next"})
        self.assertIn("already has an account", self.mail.last_to("eve@mail.test")["body"])
        cl.call("POST", f"/v1/registrations/{r2['registration']}/verify", {"code": code}, expect=400)
        # attempts are limited
        r3 = self.register("sam@mail.test", "Sam", {})
        for _ in range(5):
            cl.call("POST", f"/v1/registrations/{r3['registration']}/verify", {"code": "999999"})
        cl.call("POST", f"/v1/registrations/{r3['registration']}/verify", {"code": self.code_for("sam@mail.test")}, expect=409)

        # a minor needs a guardian, whose consent is recorded through a GUARDIAN_OF relationship
        cl.call("POST", "/v1/registrations", {"email": "tim@mail.test", "password": "violet harbor lantern", "display_name": "Tim",
                                              "date_of_birth": "2014-03-01"}, expect=400)
        r = self.register("tim@mail.test", "Tim", {"marketing": True}, date_of_birth="2014-03-01", guardian_email="pat@mail.test")
        _, step = cl.call("POST", f"/v1/registrations/{r['registration']}/verify", {"code": self.code_for("tim@mail.test")}, expect=200)
        self.assertEqual(step["next"], "GUARDIAN_CONSENT")
        _, done = cl.call("POST", f"/v1/registrations/{r['registration']}/guardian", {"code": self.code_for("pat@mail.test"),
                                                                                      "guardian_name": "Pat"}, expect=200)
        tim = done["principal"]
        tim_consent = self.c.consent.for_subject(self.sc(), tim)[0]
        self.assertNotEqual(tim_consent["given_by"], tim)
        self.assertIsNotNone(tim_consent["guardian_relationship"])

        # a disposable address is held for review: no code until a person approves
        before = len(self.mail.sent)
        r = self.register("bot@mailinator.com", "Bot", {})
        self.assertEqual(len(self.mail.sent), before)
        _, pend = cl.call("GET", "/v1/registrations/review", token=bo_t, expect=200)
        self.assertEqual([p["uid"] for p in pend["registrations"]], [r["registration"]])
        self.assertNotIn("password_verifier", pend["registrations"][0])
        cl.call("POST", f"/v1/registrations/{r['registration']}/review", {"decision": "APPROVE"}, token=bo_t, expect=200)
        cl.call("POST", f"/v1/registrations/{r['registration']}/verify", {"code": self.code_for("bot@mailinator.com")}, expect=200)
        # many registrations from one network are blocked, with an unchanged response
        for i in range(12):
            r = self.register(f"burst{i}@mail.test", f"Burst {i}", {}, ip="203.0.113.9")
        self.assertIsNone(self.mail.last_to("burst11@mail.test"))
        _, alerts = cl.call("GET", "/v1/fraud/alerts", token=bo_t, expect=200)
        self.assertEqual(sorted({a["rule"] for a in alerts["alerts"]}), ["R-REG-DISP", "R-REG-VEL"])

        # ---- consent: receipts and the LAW 7 compliance gate ----
        eve_t = self.customer_login("eve@mail.test")
        _, mine = cl.call("GET", "/v1/me/consents", token=eve_t, expect=200)
        receipt = mine["consents"][0]["receipt"]
        body = {k: v for k, v in receipt.items() if k not in ("signature", "public_key", "alg")}
        self.assertTrue(ed25519.verify(bytes.fromhex(receipt["public_key"]), canonical_json(body).encode(),
                                       base64.b64decode(receipt["signature"])))               # independent check
        self.assertTrue(cl.call("POST", "/v1/consent/receipts/verify", {"receipt": receipt}, expect=200)[1]["valid"])
        forged = json.loads(json.dumps(receipt))
        forged["purposes"][1]["granted"] = True
        self.assertFalse(cl.call("POST", "/v1/consent/receipts/verify", {"receipt": forged}, expect=200)[1]["valid"])
        _, g = cl.call("POST", "/v1/role-assignments", {"principal": bo["principal"], "role": "marketer", "scope": root,
                                                        "justification": "campaigns"}, token=ada_t, expect=201)
        customer = {"type": "customer", "scope": root, "classification": "CONFIDENTIAL", "data_subject": eve}

        def gate(purpose):
            ctx = {"ip": "10.1.2.3", "device_id": "laptop-1", **({"purpose": purpose} if purpose else {})}
            return self.decide(bo_t, "crm:customer.email", customer, context=ctx)
        self.assertEqual(gate("marketing")["outcome"], "PERMIT")
        d = gate("analytics")
        self.assertEqual((d["outcome"], d["deciding_step"]), ("DENY", "COMPLIANCE"))
        self.assertEqual(gate(None)["deciding_step"], "COMPLIANCE")
        cl.call("POST", f"/v1/me/consents/{mine['consents'][0]['uid']}/withdraw", {"purposes": ["marketing"]}, token=eve_t, expect=200)
        self.assertEqual(gate("marketing")["outcome"], "DENY")
        _, ev = cl.call("GET", "/v1/events/consent", token=ada_t, expect=200)
        w = next(e for e in ev["events"] if e["event_type"] == "consent.withdrawn")
        self.assertEqual((w["payload"]["processors"], w["payload"]["purposes"]), (["Mailer Co"], ["marketing"]))
        cl.call("POST", "/v1/lawful-bases", {"purpose": "fraud_prevention", "basis": "LEGITIMATE_INTEREST", "jurisdictions": ["EU-GDPR"]},
                token=ada_t, expect=400)                                                        # needs a balancing assessment
        cl.call("POST", "/v1/lawful-bases", {"purpose": "fraud_prevention", "basis": "LEGITIMATE_INTEREST", "jurisdictions": ["EU-GDPR"],
                                             "assessment_ref": "LIA-2026-07"}, token=ada_t, expect=201)
        self.assertEqual(gate("fraud_prevention")["outcome"], "PERMIT")

        # ---- identity proofing ----
        _, pc = cl.call("POST", "/v1/me/proofing", {}, token=eve_t, expect=201)
        doc = {"type": "PASSPORT", "mrz": passport("EXAMPLE", "EVE", "X1234567", "900101", "310101")}
        _, st = cl.call("POST", f"/v1/me/proofing/{pc['uid']}/evidence", {"type": "DOCUMENT", "payload": doc}, token=eve_t, expect=200)
        self.assertEqual(st["state"], "COLLECTING")
        _, st = cl.call("POST", f"/v1/me/proofing/{pc['uid']}/evidence", {"type": "LIVENESS", "payload": {"liveness_score": 0.97,
                        "face_match_score": 0.96}}, token=eve_t, expect=200)
        self.assertEqual((st["state"], st["ial_achieved"]), ("DETERMINED", "IAL2"))
        self.assertNotIn("X1234567", json.dumps(self.c.proofing.get(self.sc(), pc["uid"])))   # no raw document
        _, me = cl.call("GET", "/v1/me", token=eve_t, expect=200)
        self.assertEqual((me["attributes"]["identity_assurance"], me["attributes"]["legal_name"]), ("IAL2", "EVE EXAMPLE"))
        _, pc2 = cl.call("POST", "/v1/me/proofing", {}, token=eve_t, expect=201)
        specimen = ["P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<", "L898902C36UTO7408122F1204159ZE184226B<<<<<10"]
        _, st = cl.call("POST", f"/v1/me/proofing/{pc2['uid']}/evidence", {"type": "DOCUMENT", "payload": {"type": "PASSPORT", "mrz": specimen}},
                        token=eve_t, expect=200)
        self.assertEqual(st["state"], "FAILED")                                                  # ICAO specimen: valid digits, expired
        self.assertIn({"name": "not_expired", "result": "FAIL"}, st["evidence"][0]["checks"])
        r = self.register("mia@mail.test", "Mia", {"identity_verification": True})
        cl.call("POST", f"/v1/registrations/{r['registration']}/verify", {"code": self.code_for("mia@mail.test")}, expect=200)
        mia_t = self.customer_login("mia@mail.test")
        _, pc3 = cl.call("POST", "/v1/me/proofing", {}, token=mia_t, expect=201)
        cl.call("POST", f"/v1/me/proofing/{pc3['uid']}/evidence", {"type": "DOCUMENT", "payload": {"type": "PASSPORT",
                "mrz": passport("SAMPLE", "MIA", "Y7654321", "880512", "300101")}}, token=mia_t, expect=200)
        _, st = cl.call("POST", f"/v1/me/proofing/{pc3['uid']}/evidence", {"type": "LIVENESS", "payload": {"liveness_score": 0.82,
                        "face_match_score": 0.9}}, token=mia_t, expect=200)
        self.assertEqual(st["state"], "MANUAL_REVIEW")
        _, rv = cl.call("GET", "/v1/proofing/reviews", token=bo_t, expect=200)
        self.assertEqual([x["uid"] for x in rv["cases"]], [pc3["uid"]])
        _, st = cl.call("POST", f"/v1/proofing/{pc3['uid']}/review", {"decision": "APPROVE"}, token=bo_t, expect=200)
        self.assertEqual(st["ial_achieved"], "IAL2")
        r = self.register("lee@mail.test", "Lee", {"marketing": True})                         # no consent for identity verification
        cl.call("POST", f"/v1/registrations/{r['registration']}/verify", {"code": self.code_for("lee@mail.test")}, expect=200)
        cl.call("POST", "/v1/me/proofing", {}, token=self.customer_login("lee@mail.test"), expect=409)

        # ---- screening ----
        _, sc = cl.call("POST", "/v1/screening", {"subject": eve}, token=bo_t, expect=201)
        self.assertEqual(sc["state"], "CLEAR")
        hits = {}
        for email, name in (("anna@mail.test", "Anna Maria Eriksson"), ("mara@mail.test", "Mara Testova")):
            r = self.register(email, name, {})
            cl.call("POST", f"/v1/registrations/{r['registration']}/verify", {"code": self.code_for(email)}, expect=200)
            pid = self.c.identity.resolve(self.sc(), "EMAIL", email)
            _, sc = cl.call("POST", "/v1/screening", {"subject": pid}, token=bo_t, expect=201)
            self.assertEqual(sc["state"], "POTENTIAL_HIT")
            hits[name] = (sc, pid)
        sc, _ = hits["Anna Maria Eriksson"]
        cl.call("POST", f"/v1/screening/{sc['uid']}/dispose", {"hit_ref": "PEP-0001", "disposition": "CLEARED", "rationale": "different person"},
                token=bo_t, expect=409)                                                         # operator cannot dispose (SoD)
        _, out = cl.call("POST", f"/v1/screening/{sc['uid']}/dispose", {"hit_ref": "PEP-0001", "disposition": "CLEARED",
                                                                        "rationale": "birth date differs"}, token=ada_t, expect=200)
        self.assertEqual(out["state"], "CLEARED")
        sc, mara = hits["Mara Testova"]
        cl.call("POST", f"/v1/screening/{sc['uid']}/dispose", {"hit_ref": "SAN-0002", "disposition": "CONFIRMED", "rationale": "match"},
                token=ada_t, expect=200)
        self.assertEqual(self.c.identity.get(self.sc(), mara)["state"], "SUSPENDED")

        # ---- fraud: credential stuffing raises risk for that network, then a case suspends the account ----
        for i in range(10):                                                                     # one network, ten accounts
            self.api.handle("POST", "/v1/auth/login", {"X-Tenant": self.t["tenant"], "X-Device-Id": "bot"},
                            json.dumps({"username": f"victim{i}@mail.test", "password": "guess guess guess"}).encode(), "198.51.100.7")
        _, alerts = cl.call("GET", "/v1/fraud/alerts", token=bo_t, expect=200)
        stuffing = next(a for a in alerts["alerts"] if a["rule"] == "R-ATO-STUFF")
        mia = self.c.identity.resolve(self.sc(), "EMAIL", "mia@mail.test")
        order = {"type": "order", "scope": root, "classification": "INTERNAL"}
        clean = self.decide(mia_t, "shop:order.place", order, context={"ip": "10.9.9.9", "device_id": "phone-1"})
        flagged = self.decide(mia_t, "shop:order.place", order, context={"ip": "198.51.100.7", "device_id": "phone-1"})
        recs = {r["details"]["decision_id"]: r["details"] for r in self.c.evidence.query(self.c.ctx_for(self.t["tenant"])) if r["evidence_class"] == "DECISION"}
        self.assertIn("F-FRD-02", recs[flagged["decision_id"]]["risk"]["factors"])
        self.assertNotIn("F-FRD-02", recs[clean["decision_id"]]["risk"]["factors"])
        self.assertGreater(recs[flagged["decision_id"]]["risk"]["score"], recs[clean["decision_id"]]["risk"]["score"])
        cl.call("POST", "/v1/fraud/cases", {"alerts": [stuffing["uid"]], "assignee": mia, "linked_principals": [mia]}, token=bo_t, expect=409)
        _, case = cl.call("POST", "/v1/fraud/cases", {"alerts": [stuffing["uid"]], "assignee": bo["principal"], "linked_principals": [mia]},
                          token=bo_t, expect=201)
        _, decided = cl.call("POST", f"/v1/fraud/cases/{case['uid']}/decide", {"outcome": "CONFIRMED"}, token=bo_t, expect=200)
        self.assertIn("SUSPEND", [a["action"] for a in decided["actions_taken"]])
        cl.call("GET", "/v1/me", token=mia_t, expect=401)                                       # sessions ended
        cl.call("POST", f"/v1/fraud/cases/{case['uid']}/close", {"label": "ATO_CONFIRMED", "confidence": 0.9, "usable_for_training": True},
                token=bo_t, expect=409)                                                         # no lawful basis for training
        cl.call("POST", f"/v1/fraud/cases/{case['uid']}/close", {"label": "ATO_CONFIRMED", "confidence": 0.9}, token=bo_t, expect=200)

        # ---- data-subject requests ----
        _, dsr = cl.call("POST", "/v1/me/privacy-requests", {"right": "ACCESS"}, token=eve_t, expect=201)
        self.assertTrue(dsr["needs_code"])                                                       # one-factor session: email code
        self.assertEqual(dsr["deadline"] - dsr["received_at"], 30 * DAY)                         # GDPR one month
        cl.call("POST", f"/v1/me/privacy-requests/{dsr['uid']}/verify", {"code": "000000"}, token=eve_t, expect=400)
        _, dsr = cl.call("POST", f"/v1/me/privacy-requests/{dsr['uid']}/verify", {"code": self.code_for("eve@mail.test")}, token=eve_t, expect=200)
        self.assertEqual(dsr["state"], "FULFILLED")
        _, export = cl.call("GET", f"/v1/me/privacy-requests/{dsr['uid']}/export", token=eve_t, expect=200)
        self.assertEqual(export["profile"]["identifiers"][0]["value"], "eve@mail.test")
        self.assertTrue(export["consents"] and export["sessions"] and export["activity"])
        cl.call("GET", f"/v1/me/privacy-requests/{dsr['uid']}/export", token=bo_t, expect=409)    # only the subject

        _, hold = cl.call("POST", "/v1/legal-holds", {"subjects": [eve], "basis": "pending litigation 2026-17"}, token=ada_t, expect=201)
        _, er = cl.call("POST", "/v1/me/privacy-requests", {"right": "ERASURE"}, token=eve_t, expect=201)
        _, er = cl.call("POST", f"/v1/me/privacy-requests/{er['uid']}/verify", {"code": self.code_for("eve@mail.test")}, token=eve_t, expect=200)
        self.assertEqual(er["state"], "PARTIALLY_FULFILLED")
        self.assertEqual({s.get("exemption_reason") for s in er["systems"]}, {"LEGAL_HOLD"})
        self.customer_login("eve@mail.test")                                                    # nothing was erased under the hold
        cl.call("POST", f"/v1/legal-holds/{hold['uid']}/release", token=bo_t, expect=409)         # only the placing authority
        cl.call("POST", f"/v1/legal-holds/{hold['uid']}/release", token=ada_t, expect=200)

        _, crm = cl.call("POST", "/v1/privacy/assets", {"name": "CRM", "processor": "Mailer Co", "categories": ["CONTACT"]}, token=ada_t, expect=201)
        t_before_erasure = self.clock.now()
        _, er = cl.call("POST", "/v1/me/privacy-requests", {"right": "ERASURE"}, token=eve_t, expect=201)
        _, er = cl.call("POST", f"/v1/me/privacy-requests/{er['uid']}/verify", {"code": self.code_for("eve@mail.test")}, token=eve_t, expect=200)
        self.assertEqual(er["state"], "IN_PROGRESS")                                            # the CRM must confirm
        cl.call("POST", "/v1/auth/login", {"username": "eve@mail.test", "password": "violet harbor lantern"}, expect=401)
        ctx = self.c.ctx_for(self.t["tenant"])
        stub = self.c.identity.get(self.sc(), eve)
        self.assertEqual((stub["display_name"], stub["identifiers"], stub["flags"]), ("Erased user", [], ["ERASED"]))
        with self.assertRaises(Exception):
            self.c.aggregates.load_as_of(ctx, "principal", eve, t_before_erasure)                 # history is gone too
        if hasattr(self.c.aggregates, "_docs"):                                                # memory profile: scan every version
            self.assertEqual([k for k, u, d in self._scan(ctx) if "eve@mail.test" in json.dumps(d)], [])
        self.assertFalse(any("eve@mail.test" in json.dumps(d) for d in self._all_docs(ctx)))
        self.clock.advance(31 * 86400)
        ada_t = self.admin_session("ada", "ada@shop.test")                                     # a month later: sign in again
        _, od = cl.call("GET", "/v1/privacy/overdue", token=ada_t, expect=200)
        self.assertEqual([d["uid"] for d in od["overdue"]], [er["uid"]])                          # deadline breach detected
        _, er = cl.call("POST", f"/v1/privacy/requests/{er['uid']}/assets/{crm['uid']}/complete", {}, token=ada_t, expect=200)
        self.assertEqual(er["state"], "FULFILLED")
        r = self.register("eve@mail.test", "Eve Returns", {})                                     # the address is free again
        self.assertIn("Your code is", self.mail.last_to("eve@mail.test")["body"])

        # ---- the evidence chain survives erasure ----
        _, ver = cl.call("GET", "/v1/evidence/verify", token=ada_t, expect=200)
        self.assertTrue(ver["ok"], ver)

    def sc(self):
        return system_call(self.c.ctx_for(self.t["tenant"]), "test")

    def _scan(self, ctx):
        mem = self.c.aggregates._docs
        for (t, sov, k, u), hist in mem.items():
            if t == ctx.tenant:
                for h in hist:
                    if h["doc"] is not None:
                        yield k, u, h["doc"]

    def _all_docs(self, ctx):
        kinds = ("principal", "identifier", "registration_session", "proofing_case", "session", "authenticator", "authn_profile", "consent_record")
        for k in kinds:
            for state in ("ACTIVE", "DEACTIVATED", "COMPLETED", "DETERMINED", "FAILED", "REVOKED", "EXPIRED", "GRANTED", "WITHDRAWN",
                          "PARTIALLY_WITHDRAWN", "SUPERSEDED", "STARTED"):
                for u in self.c.aggregates.query(ctx, k, "state", state):
                    yield self.c.aggregates.load(ctx, k, u)[0]


if __name__ == "__main__":
    unittest.main(verbosity=2)


class ProofingRules(unittest.TestCase):
    """Rules that must hold whatever the verification vendor reports."""

    class LenientVendor:
        """A vendor that flags a failed check but still reports high confidence."""

        def verify_document(self, ctx, document, as_of):
            return {"checks": [{"name": "security_features", "result": "FAIL"}], "confidence": 0.95,
                    "attributes": {"surname": "X", "given_names": "Y", "birth_date": "1990-01-01", "nationality": "UTO", "document_number": "1"}}

        def verify_liveness(self, ctx, capture, document_attributes):
            return {"checks": [{"name": "liveness", "result": "PASS"}], "confidence": float(capture["score"])}

    def setUp(self):
        self.c = Container(clock=ManualClock(), platform_key="k", identity_verifier=self.LenientVendor())
        t = self.c.bootstrap_tenant("T", "eu", [{"email": "a@t.test", "display_name": "A"}, {"email": "b@t.test", "display_name": "B"}])
        self.ctx = self.c.ctx_for(t["tenant"])
        sc = system_call(self.ctx, "test")
        self.c.consent.record_lawful_basis(sc, "identity_verification", "LEGAL_OBLIGATION", ["EU-GDPR"], t["admins"][0]["principal"])
        self.subject = self.c.identity.create_principal(sc, "PRN.HUM.CUS.CONSUMER", "S", [{"namespace": "EMAIL", "value": "s@t.test"}],
                                                        verified_by="EMAIL_OTP")
        self.c.identity.activate(sc, self.subject)
        self.reviewer = t["admins"][1]["principal"]

    def case(self, score):
        me = Call(ctx=self.ctx, actor=self.subject)
        pc = self.c.proofing.start(me, self.subject)
        self.c.proofing.submit(me, pc["uid"], "DOCUMENT", {"type": "PASSPORT"})
        return pc["uid"], me

    def test_failed_document_check_fails_the_case_even_with_high_vendor_confidence(self):
        uid, _ = self.case(0.95)
        self.assertEqual(self.c.proofing.get(Call(ctx=self.ctx, actor=self.reviewer), uid)["state"], "FAILED")

    def test_subject_cannot_review_their_own_case(self):
        class Vendor(self.LenientVendor):
            def verify_document(self, ctx, document, as_of):
                out = super().verify_document(ctx, document, as_of)
                return dict(out, checks=[{"name": "mrz", "result": "PASS"}])
        self.c.proofing.verifier = Vendor()
        me = Call(ctx=self.ctx, actor=self.subject)
        pc = self.c.proofing.start(me, self.subject)
        self.c.proofing.submit(me, pc["uid"], "DOCUMENT", {"type": "PASSPORT"})
        d = self.c.proofing.submit(me, pc["uid"], "LIVENESS", {"score": 0.8})
        self.assertEqual(d["state"], "MANUAL_REVIEW")
        with self.assertRaises(GuardFailed):
            self.c.proofing.review(me, pc["uid"], "APPROVE")
        d = self.c.proofing.review(Call(ctx=self.ctx, actor=self.reviewer), pc["uid"], "APPROVE")
        self.assertEqual((d["state"], d["reviewer"]), ("DETERMINED", self.reviewer))
