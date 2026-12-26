"""Continuity end to end: jurisdiction rules (bi-temporal parameters with approved overrides, nexus and conflict
resolution, holiday calendars), legal texts (approval SoD, no cross-jurisdiction fallback), notifications (verified
endpoints, preferences, quiet hours, retries, bounces, complaints, a real SMTP exchange), continuity plans (coverage
gaps, successor activation, exercises), succession and inheritance (signed plans, multi-party and authoritative
evidence, proof of life, contest and adjudication, memorialization, copies to nominees, incapacity and its reversal)
and forensics (automatic legal hold, scoped captures, chain of custody, referral SoD, signed export)."""
import base64
import copy
import json
import datetime as dt
import os
import re
import socketserver
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.errors import GuardFailed, NotFound  # noqa: E402
from ucp.core.store import Call, system_call  # noqa: E402
from ucp.core.util import DAY, HOUR, ManualClock  # noqa: E402
from ucp.credentials.wallet import ReferenceWallet  # noqa: E402
from ucp.forensics.service import verify_bundle  # noqa: E402
from ucp.succession.service import DEATH_VCT, INCAPACITY_VCT  # noqa: E402
from ucp_contracts import Invalid, Unavailable  # noqa: E402
from ucp_kernel.crypto import ed25519  # noqa: E402
from ucp_smtp import SmtpMessageChannel  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402
from tests.test_credentials import ExternalIssuer  # noqa: E402


class FlakyChannel:
    """Wraps the memory channel; fails the next `n` sends as if the relay were down."""

    def __init__(self, inner, n):
        self.inner, self.n = inner, n

    def send(self, ctx, channel, address, subject, body):
        if self.n > 0:
            self.n -= 1
            raise Unavailable("relay down")
        return self.inner.send(ctx, channel, address, subject, body)


class SmtpSink(socketserver.ThreadingTCPServer):
    """A minimal RFC 5321 server that accepts mail and keeps it (no TLS, no auth)."""
    allow_reuse_address = True

    def __init__(self):
        self.messages = []
        super().__init__(("127.0.0.1", 0), _SmtpHandler)


class _SmtpHandler(socketserver.StreamRequestHandler):
    def reply(self, line):
        self.wfile.write((line + "\r\n").encode())

    def handle(self):
        self.reply("220 sink ESMTP")
        mail_from, rcpts = None, []
        while True:
            line = self.rfile.readline().decode().rstrip("\r\n")
            if not line:
                return
            verb = line.split(" ", 1)[0].upper()
            if verb in ("EHLO", "HELO"):
                self.reply("250-sink")
                self.reply("250 8BITMIME")
            elif verb == "MAIL":
                mail_from, rcpts = line[10:].strip("<>"), []
                self.reply("250 OK")
            elif verb == "RCPT":
                addr = line[8:].strip("<>")
                if addr.endswith("@reject.test"):
                    self.reply("550 no such user")
                else:
                    rcpts.append(addr)
                    self.reply("250 OK")
            elif verb == "DATA":
                self.reply("354 go ahead")
                data = []
                while True:
                    ln = self.rfile.readline().decode()
                    if ln in (".\r\n", ".\n"):
                        break
                    data.append(ln)
                self.server.messages.append({"from": mail_from, "to": rcpts, "data": "".join(data)})
                self.reply("250 queued")
            elif verb == "QUIT":
                self.reply("221 bye")
                return
            else:
                self.reply("250 OK")


class Continuity(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock()
        cls.c = Container(profile=os.environ.get("UCP_PROFILE", "memory"), data_dir=os.environ.get("UCP_DATA_DIR"), clock=cls.clock,
                          rp_origin=ORIGIN, platform_key="pk", master_key=bytes(range(32)))
        cls.api = Api(cls.c)
        _, cls.t = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"},
            {"email": "cy@acme.test", "display_name": "Cy"}]}, platform="pk", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.pep, cls.hr, cls.secrets = cls.t["clients"]["pep"], cls.t["clients"]["hr"], {}
        cls.mail = cls.c.channel
        cls.ctx = cls.c.ctx_for(cls.t["tenant"])

    def sc(self):
        return system_call(self.ctx, "t")

    def joiner(self, emp, email, name, pw):
        _, j = self.cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": emp, "email": email, "display_name": name,
                                                      "department": "Operations"}, client=self.hr, expect=200)
        self.enroll(name.lower(), j["enrollment_code"], pw, device=False)
        return j["principal"]

    def code_for(self, address):
        return re.search(r"\b(\d{6})\b", self.mail.last_to(address)["body"]).group(1)

    def test_continuity(self):
        cl, c = self.cl, self.c
        ada, bo, cy = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        self.enroll("bo", bo["enrollment_code"], "another long passphrase")
        self.enroll("cy", cy["enrollment_code"], "third admin passphrase")
        ada_t, bo_t, cy_t = (self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test"),
                             self.admin_session("cy", "cy@acme.test"))
        people = {n: self.joiner(e, f"{n.lower()}@acme.test", n, f"amber river {e} signal")
                  for e, n in (("E-1", "Leo"), ("E-2", "Mia"), ("E-3", "Zoe"), ("E-4", "Kai"), ("E-5", "Ola"), ("E-6", "Pim"))}
        tok = {n: self.login(n.lower(), f"{n.lower()}@acme.test") for n in people}

        # ---- jurisdiction: parameters, approved and bi-temporal overrides, nexus, holidays ----
        _, p = cl.call("GET", "/v1/jurisdictions/EU-GDPR/parameters/dsr_days", token=ada_t, expect=200)
        self.assertEqual(p["value"], 30)
        eff = self.clock.now() + 10 * DAY
        _, ov = cl.call("POST", "/v1/jurisdiction-overrides", {"jurisdiction": "EU-GDPR", "parameter": "dsr_days", "value": 21,
                                                               "valid_from": eff, "basis": "internal SLA"}, token=ada_t, expect=201)
        cl.call("POST", "/v1/jurisdiction-overrides", {"jurisdiction": "EU-GDPR", "parameter": "dsr_days", "value": 20, "valid_from": eff + DAY,
                                                       "basis": "overlap"}, token=ada_t, expect=409)
        cl.call("POST", "/v1/jurisdiction-overrides", {"jurisdiction": "EU-GDPR", "parameter": "rights", "value": [], "valid_from": eff,
                                                       "basis": "x"}, token=ada_t, expect=400)
        cl.call("POST", f"/v1/jurisdiction-overrides/{ov['uid']}/approve", {}, token=ada_t, expect=409)               # second person
        cl.call("POST", f"/v1/jurisdiction-overrides/{ov['uid']}/approve", {}, token=bo_t, expect=200)
        self.assertEqual(cl.call("GET", "/v1/jurisdictions/EU-GDPR/parameters/dsr_days", token=ada_t)[1]["value"], 30)   # not yet in force
        self.assertEqual(cl.call("GET", f"/v1/jurisdictions/EU-GDPR/parameters/dsr_days?at={eff}", token=ada_t)[1]["value"], 21)
        j = c.jurisdiction
        self.assertEqual(j.applicable(residency="DE", establishment="US-CA", data_location="in"), ["EU-GDPR", "US-CA-CCPA", "IN-DPDP"])
        self.assertEqual(j.strictest(["EU-GDPR", "US-CA-CCPA", "IN-DPDP"], "dsr_days"), 30)
        self.assertEqual(j.strictest(["EU-GDPR", "US-CA-CCPA", "IN-DPDP"], "guardian_below_age"), 18)
        _, h = Client(self.api, self.t["tenant"]).call("GET", "/v1/jurisdictions/DE/holidays/2027", expect=200)
        self.assertEqual(h["holidays"]["2027-03-29"], "Ostermontag")                                         # Easter 2027 is 28 March
        _, us = cl.call("GET", "/v1/jurisdictions/US-CA/holidays/2027", expect=200)
        self.assertEqual(us["holidays"]["2027-11-25"], "Thanksgiving Day")
        self.assertEqual(us["holidays"]["2027-07-05"], "Independence Day")                                    # 4 July 2027 is a Sunday
        cl.call("POST", "/v1/jurisdictions/IN/holidays", {"dates": {"2027-10-29": "Diwali"}}, token=ada_t, expect=200)
        self.assertTrue(j.is_holiday("IN", dt.date(2027, 10, 29), Call(ctx=self.ctx, actor="x")))
        cl.call("POST", "/v1/jurisdictions/IN/holidays", {"dates": {"2027-13-01": "bad"}}, token=ada_t, expect=400)

        # ---- legal texts: second-person approval, digest, no cross-jurisdiction fallback ----
        _, de = cl.call("POST", "/v1/legal-texts", {"document_kind": "PRIVACY_NOTICE", "jurisdiction": "EU-GDPR", "locale": "de", "version": "1",
                                                    "text": "Wir verarbeiten Ihre Daten, um Ihr Konto zu führen."}, token=ada_t, expect=201)
        _, en = cl.call("POST", "/v1/legal-texts", {"document_kind": "PRIVACY_NOTICE", "jurisdiction": "EU-GDPR", "locale": "en", "version": "1",
                                                    "text": "We process your data to run your account."}, token=ada_t, expect=201)
        cl.call("GET", "/v1/legal-texts/PRIVACY_NOTICE/EU-GDPR?locale=de", expect=404)                         # drafts are not served
        cl.call("POST", f"/v1/legal-texts/{de['uid']}/approve", {}, token=ada_t, expect=409)
        cl.call("POST", f"/v1/legal-texts/{de['uid']}/approve", {}, token=bo_t, expect=200)
        cl.call("POST", f"/v1/legal-texts/{en['uid']}/approve", {}, token=bo_t, expect=200)
        s, out = self.api.handle("GET", "/v1/legal-texts/PRIVACY_NOTICE/EU-GDPR", {"X-Tenant": self.t["tenant"], "Accept-Language": "de-AT,en;q=0.5"}, b"")
        self.assertEqual((s, out["locale"], out["text_digest"]), (200, "de", de["text_digest"]))
        self.assertEqual(cl.call("GET", "/v1/legal-texts/PRIVACY_NOTICE/EU-GDPR?locale=pt-BR", expect=200)[1]["locale"], "en")  # in-jurisdiction
        cl.call("GET", "/v1/legal-texts/PRIVACY_NOTICE/US-CA-CCPA?locale=en", expect=404)                       # never borrowed from the EU
        self.assertEqual(c.localization.gaps(Call(ctx=self.ctx, actor="x"), "PRIVACY_NOTICE", ["EU-GDPR", "IN-DPDP"]), {"IN-DPDP": ["en", "hi"]})
        _, de2 = cl.call("POST", "/v1/legal-texts", {"document_kind": "PRIVACY_NOTICE", "jurisdiction": "EU-GDPR", "locale": "de", "version": "2",
                                                     "text": "Neue Fassung."}, token=bo_t, expect=201)
        cl.call("POST", f"/v1/legal-texts/{de2['uid']}/approve", {}, token=ada_t, expect=200)
        self.assertEqual(cl.call("GET", "/v1/legal-texts/PRIVACY_NOTICE/EU-GDPR?locale=de", expect=200)[1]["version"], "2")
        self.assertEqual(c.localization.texts.get(self.sc(), de["uid"])[0]["state"], "SUPERSEDED")

        # ---- notifications: verified endpoints, preferences, quiet hours, retries, bounces, complaints ----
        leo, mia, zoe, kai, ola, pim = (people[n] for n in ("Leo", "Mia", "Zoe", "Kai", "Ola", "Pim"))
        _, ep = cl.call("POST", "/v1/me/contact-endpoints", {"channel": "EMAIL", "address": "leo.home@mail.test", "locale": "de"},
                        token=tok["Leo"], expect=201)
        self.assertNotIn("address", ep)
        self.assertIn("Adresse", self.mail.last_to("leo.home@mail.test")["subject"])                             # German variant
        cl.call("POST", f"/v1/me/contact-endpoints/{ep['uid']}/verify", {"code": "000000"}, token=tok["Leo"], expect=409)
        cl.call("POST", f"/v1/me/contact-endpoints/{ep['uid']}/verify", {"code": self.code_for("leo.home@mail.test")}, token=tok["Mia"], expect=409)
        cl.call("POST", f"/v1/me/contact-endpoints/{ep['uid']}/verify", {"code": self.code_for("leo.home@mail.test")}, token=tok["Leo"], expect=200)
        cl.call("POST", "/v1/me/contact-endpoints", {"channel": "EMAIL", "address": "LEO.home@mail.test"}, token=tok["Leo"], expect=409)
        cl.call("POST", "/v1/me/contact-endpoints", {"channel": "SMS", "address": "0151 123"}, token=tok["Leo"], expect=400)
        raw = c.notifications.endpoints.get(self.sc(), ep["uid"])[0]
        self.assertNotIn("leo.home", str(raw))                                                                   # stored sealed
        cl.call("PUT", "/v1/me/notification-preferences", {"opt_out": ["SECURITY"]}, token=tok["Leo"], expect=409)
        cl.call("PUT", "/v1/me/notification-preferences", {"opt_out": ["MARKETING"], "quiet_hours": [22, 7], "timezone_offset_min": 60},
                token=tok["Leo"], expect=200)
        n = c.notifications.notify(self.sc(), leo, "product_news", {"headline": "x"})
        self.assertEqual(n["state"], "SUPPRESSED")
        # quiet hours: 23:30 local (22:30 UTC) defers a transactional message to 07:00 local; security goes now
        day = dt.datetime.fromtimestamp(self.clock.now() / 1e9, dt.timezone.utc).replace(hour=22, minute=30, second=0, microsecond=0)
        self.clock.advance((day + dt.timedelta(days=1)).timestamp() - self.clock.now() / 1e9)
        before = len(self.mail.sent)
        n = c.notifications.notify(self.sc(), leo, "continuity_gap", {"plan": "p", "role": "r", "have": 1, "need": 2})
        d = c.notifications.delivery(self.sc(), n["deliveries"][0])
        self.assertEqual((d["state"], len(self.mail.sent)), ("QUEUED", before))
        self.assertEqual(c.notifications.dispatch_due(self.sc()), 0)
        c.notifications.notify(self.sc(), leo, "verify_email", {"code": "123456"})
        self.assertEqual(len(self.mail.sent), before + 1)
        self.clock.advance(int(8.6 * 3600))
        tok = {k: self.login(k.lower(), f"{k.lower()}@acme.test") for k in people}                                 # sessions idled out
        ada_t, bo_t, cy_t = (self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test"),
                             self.admin_session("cy", "cy@acme.test"))
        cl.call("POST", "/v1/notifications/dispatch", {}, token=ada_t, expect=200)
        self.assertEqual(c.notifications.delivery(self.sc(), n["deliveries"][0])["state"], "SENT")
        with self.assertRaises(NotFound):
            c.notifications.payloads.get(self.sc(), n["deliveries"][0])                                          # rendering data is gone
        # relay outage: retried with back-off, then delivered; a permanent outage ends FAILED
        real = c.notifications.channel
        c.notifications.channel = FlakyChannel(real, 2)
        n = c.notifications.notify(self.sc(), leo, "verify_email", {"code": "222222"})
        did = n["deliveries"][0]
        self.assertEqual(c.notifications.delivery(self.sc(), did)["attempts"], 1)
        self.clock.advance(61)
        c.notifications.dispatch_due(self.sc())
        self.clock.advance(5 * 60 + 1)
        c.notifications.dispatch_due(self.sc())
        self.assertEqual(c.notifications.delivery(self.sc(), did)["state"], "SENT")
        c.notifications.channel = FlakyChannel(real, 99)
        did = c.notifications.notify(self.sc(), leo, "verify_email", {"code": "333333"})["deliveries"][0]
        for wait in (61, 301, 1801):
            self.clock.advance(wait)
            c.notifications.dispatch_due(self.sc())
        d = c.notifications.delivery(self.sc(), did)
        self.assertEqual((d["state"], d["attempts"]), ("FAILED", 4))
        with self.assertRaises(NotFound):
            c.notifications.payloads.get(self.sc(), did)
        c.notifications.channel = real
        tok = {k: self.login(k.lower(), f"{k.lower()}@acme.test") for k in people}
        ada_t, bo_t, cy_t = (self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test"),
                             self.admin_session("cy", "cy@acme.test"))
        # provider callbacks: a hard bounce suspends the endpoint; a complaint opts out of marketing
        _, cbc = cl.call("POST", "/v1/machine-clients", {"legacy": True, "name": "mail-callbacks", "actions": ["ucp:notification.callback"]},
                         token=ada_t, expect=201)
        did = c.notifications.notify(self.sc(), leo, "account_exists", {})["deliveries"][0]
        pid = c.notifications.delivery(self.sc(), did)["provider_id"]
        cl.call("POST", "/v1/notifications/provider-status", {"provider_id": pid, "status": "BOUNCED_HARD"}, client=cbc, expect=200)
        self.assertEqual(c.notifications.endpoints_of(self.sc(), leo)[0]["state"], "SUSPENDED")
        self.assertEqual(c.notifications.notify(self.sc(), leo, "account_exists", {})["state"], "ACCEPTED")
        cl.call("POST", "/v1/me/contact-endpoints", {"channel": "EMAIL", "address": "mia.alt@mail.test"}, token=tok["Mia"], expect=201)
        mep = c.notifications.endpoints_of(self.sc(), mia)[0]["uid"]
        cl.call("POST", f"/v1/me/contact-endpoints/{mep}/verify", {"code": self.code_for("mia.alt@mail.test")}, token=tok["Mia"], expect=200)
        did = c.notifications.notify(self.sc(), mia, "product_news", {"headline": "Spring"})["deliveries"][0]
        pid = c.notifications.delivery(self.sc(), did)["provider_id"]
        cl.call("POST", "/v1/notifications/provider-status", {"provider_id": pid, "status": "DELIVERED"}, client=cbc, expect=200)
        cl.call("POST", "/v1/notifications/provider-status", {"provider_id": pid, "status": "COMPLAINT"}, client=cbc, expect=200)
        self.assertEqual(c.notifications.notify(self.sc(), mia, "product_news", {"headline": "x"})["state"], "SUPPRESSED")
        cl.call("POST", "/v1/notifications/provider-status", {"provider_id": pid, "status": "DELIVERED"}, token=ada_t, expect=401)
        cl.call("POST", "/v1/notification-templates", {"key": "verify_email", "category": "SECURITY", "variants": {"en": {"subject": "x", "body": "y"}}},
                token=ada_t, expect=409)
        cl.call("POST", "/v1/notification-templates", {"key": "shift_reminder", "category": "TRANSACTIONAL",
                                                       "variants": {"en": {"subject": "Shift", "body": "Your shift starts at {time}."},
                                                                    "fr": {"subject": "Service", "body": "Votre service commence à {time}."}}},
                token=ada_t, expect=201)
        self.assertEqual(c.notifications.render(self.sc(), "shift_reminder", {"time": "08:00"}, ["fr-CA"])[2], "Votre service commence à 08:00.")
        # real SMTP exchange with the standard-library adapter
        sink = SmtpSink()
        threading.Thread(target=sink.serve_forever, daemon=True).start()
        try:
            smtp = SmtpMessageChannel("127.0.0.1", sink.server_address[1], sender="no-reply@acme.test", starttls=False)
            mid = smtp.send(self.ctx, "EMAIL", "leo@acme.test", "Hello", "Body line\n.leading dot")
            self.assertTrue(mid.startswith("<") and mid.endswith("@acme.test>"))
            m = sink.messages[-1]
            self.assertEqual((m["from"], m["to"]), ("no-reply@acme.test", ["leo@acme.test"]))
            self.assertIn("Subject: Hello", m["data"])
            self.assertIn(f"Message-ID: {mid}", m["data"])
            self.assertIn("..leading dot", m["data"])                                                            # dot-stuffed on the wire
            with self.assertRaises(Invalid):
                smtp.send(self.ctx, "EMAIL", "x@reject.test", "Hi", "b")
            with self.assertRaises(Invalid):
                smtp.send(self.ctx, "EMAIL", "a@b.test\r\nBcc: evil@x.test", "Hi", "b")
            with self.assertRaises(Invalid):
                smtp.send(self.ctx, "EMAIL", "a@b.test", "Hi\r\nBcc: evil@x.test", "b")
            with self.assertRaises(Invalid):
                smtp.send(self.ctx, "SMS", "+4915112345678", "Hi", "b")
            with self.assertRaises(Unavailable):
                SmtpMessageChannel("127.0.0.1", 1, starttls=False, timeout=1).send(self.ctx, "EMAIL", "a@b.test", "s", "b")
        finally:
            sink.shutdown()
            sink.server_close()

        # ---- continuity: coverage gaps, successor activation, exercises ----
        root = self.t["root_scope"]
        cl.call("POST", "/v1/actions", {"code": "iam:break_glass.use", "resource_types": ["tenant"], "criticality": "CRITICAL",
                                        "side_effect_class": "IRREVERSIBLE"}, token=ada_t, expect=201)
        for name in ("break-glass-custodian", "auditor"):
            cl.call("POST", "/v1/roles", {"name": name, "permissions": [{"effect": "ALLOW", "actions": ["iam:break_glass.use"], "resource_types": ["tenant"]}],
                                          "risk_rating": "HIGH", "owner": bo["principal"]}, token=ada_t, expect=201)
        cl.call("POST", "/v1/sod-rules", {"name": "custodian-not-auditor", "roles": ["break-glass-custodian", "auditor"]}, token=ada_t, expect=201)
        cl.call("POST", "/v1/role-assignments", {"principal": leo, "role": "break-glass-custodian", "scope": root, "justification": "primary"},
                token=ada_t, expect=201)
        cl.call("POST", "/v1/role-assignments", {"principal": zoe, "role": "auditor", "scope": root, "justification": "audit"}, token=ada_t, expect=201)
        roles = [{"role": "break-glass-custodian", "min_coverage": 2, "successors": [leo, zoe, kai]}]
        cl.call("POST", "/v1/continuity-plans", {"name": "IAM", "owner": ola, "critical_roles": [{**roles[0], "min_coverage": 1}]}, token=ada_t, expect=400)
        cl.call("POST", "/v1/continuity-plans", {"name": "IAM", "owner": ola, "critical_roles": roles, "test_interval_days": 400}, token=ada_t, expect=400)
        _, plan = cl.call("POST", "/v1/continuity-plans", {"name": "IAM", "owner": ola, "critical_roles": roles}, token=ada_t, expect=201)
        cl.call("POST", f"/v1/continuity-plans/{plan['uid']}/approve", {}, token=ada_t, expect=409)
        cl.call("POST", f"/v1/continuity-plans/{plan['uid']}/assess", {}, token=ada_t, expect=409)               # not active yet
        cl.call("POST", f"/v1/continuity-plans/{plan['uid']}/approve", {}, token=bo_t, expect=200)
        _, a = cl.call("POST", f"/v1/continuity-plans/{plan['uid']}/assess", {}, token=ada_t, expect=200)
        self.assertEqual((a["gaps"], a["roles"][0]["have"], a["roles"][0]["holders"]), (1, 1, [leo]))
        self.assertIn("1 of 2", self.mail.last_to("ola@acme.test")["body"])
        cl.call("POST", f"/v1/continuity-plans/{plan['uid']}/activate", {"role": "break-glass-custodian", "absent": leo, "reason": "x", "days": 31},
                token=ada_t, expect=400)
        _, act = cl.call("POST", f"/v1/continuity-plans/{plan['uid']}/activate", {"role": "break-glass-custodian", "absent": leo,
                                                                                    "reason": "Leo on leave", "days": 5}, token=ada_t, expect=200)
        self.assertEqual(act["successor"], kai)                                                                 # Leo absent, Zoe SoD
        self.assertEqual([s["reason"] for s in act["skipped"]], ["ABSENT", "SOD_CONFLICT"])
        self.assertEqual(cl.call("POST", f"/v1/continuity-plans/{plan['uid']}/assess", {}, token=ada_t)[1]["gaps"], 0)
        with self.assertRaises(GuardFailed):
            c.continuity.activate(Call(ctx=self.ctx, actor=leo), plan["uid"], "break-glass-custodian", leo, "self")
        with self.assertRaises(GuardFailed) as nobody:                                                          # nobody left
            c.continuity.activate(Call(ctx=self.ctx, actor=ada["principal"]), plan["uid"], "break-glass-custodian", kai, "x")
        self.assertEqual([x["reason"] for x in nobody.exception.details["skipped"]], ["ALREADY_HOLDS", "SOD_CONFLICT", "ABSENT"])
        cl.call("POST", f"/v1/continuity-plans/{plan['uid']}/tests", {"outcome": "PASS"}, token=ada_t, expect=200)
        with self.assertRaises(GuardFailed):
            c.continuity.record_test(Call(ctx=self.ctx, actor=ola), plan["uid"], "PASS")
        self.clock.advance(6 * DAY // 10**9)
        self.assertEqual(c.continuity.holders(self.sc(), "break-glass-custodian", root), [leo])                 # cover expired by itself
        self.clock.advance(360 * DAY // 10**9)
        ada_t, bo_t, cy_t = (self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test"),
                             self.admin_session("cy", "cy@acme.test"))
        self.assertEqual([o["plan"] for o in cl.call("GET", "/v1/continuity-plans/overdue-tests", token=ada_t, expect=200)[1]["overdue"]], [plan["uid"]])
        tok = {k: self.login(k.lower(), f"{k.lower()}@acme.test") for k in people}

        # ---- forensics: legal hold at opening, scoped captures, custody chain, referral SoD, signed export ----
        cl.call("POST", "/v1/investigations", {"title": "x", "subjects": [leo], "lead": leo, "basis": "b"}, token=ada_t, expect=409)
        _, inv = cl.call("POST", "/v1/investigations", {"title": "Account takeover", "subjects": [leo], "lead": bo["principal"],
                                                        "basis": "fraud report FR-12"}, token=ada_t, expect=201)
        iid = inv["uid"]
        self.assertEqual([h["uid"] for h in c.privacy.holds_for(self.sc(), leo)], [inv["legal_hold"]])
        cl.call("GET", f"/v1/investigations/{iid}", token=ada_t, expect=409)                                     # opener is not on the team
        cl.call("POST", f"/v1/investigations/{iid}/members", {"member": cy["principal"]}, token=ada_t, expect=409)
        cl.call("POST", f"/v1/investigations/{iid}/members", {"member": leo}, token=bo_t, expect=409)
        cl.call("POST", f"/v1/investigations/{iid}/members", {"member": cy["principal"]}, token=bo_t, expect=200)
        _, c1 = cl.call("POST", f"/v1/investigations/{iid}/captures", {"source": "EVIDENCE", "selector": {"subject": leo}}, token=bo_t, expect=201)
        cl.call("POST", f"/v1/investigations/{iid}/captures", {"source": "EVIDENCE", "selector": {"subject": mia}}, token=bo_t, expect=409)
        cl.call("POST", f"/v1/investigations/{iid}/captures", {"source": "AGGREGATE", "selector": {"subject": leo, "kind": "principal", "uid": mia}},
                token=bo_t, expect=409)
        _, c2 = cl.call("POST", f"/v1/investigations/{iid}/captures", {"source": "AGGREGATE", "selector": {"subject": leo, "kind": "principal"}},
                        token=cy_t, expect=201)
        _, c3 = cl.call("POST", f"/v1/investigations/{iid}/captures", {"source": "EXTERNAL", "selector": {
            "subject": leo, "filename": "mail.eml", "content_b64": base64.b64encode(b"From: attacker").decode()}}, token=cy_t, expect=201)
        _, c4 = cl.call("POST", f"/v1/investigations/{iid}/captures", {"source": "SESSIONS", "selector": {"subject": leo}}, token=cy_t, expect=201)
        _, v = cl.call("GET", f"/v1/investigations/{iid}/captures/{c2['id']}", token=cy_t, expect=200)
        self.assertEqual(v["content"]["document"]["uid"], leo)
        self.assertGreater(len(cl.call("GET", f"/v1/investigations/{iid}/captures/{c1['id']}", token=bo_t)[1]["content"]["records"]), 0)
        cl.call("GET", f"/v1/investigations/{iid}/captures/{c1['id']}", token=ada_t, expect=409)
        cl.call("POST", f"/v1/investigations/{iid}/transfer", {"to": cy["principal"], "note": "shift"}, token=cy_t, expect=409)   # not custodian
        cl.call("POST", f"/v1/investigations/{iid}/transfer", {"to": cy["principal"], "note": "shift"}, token=bo_t, expect=200)
        _, chk = cl.call("GET", f"/v1/investigations/{iid}/custody", token=bo_t, expect=200)
        self.assertEqual((chk["chain_valid"], chk["all_captures_logged"], chk["entries"]), (True, True, 7))   # 4 captures, 2 reads, 1 hand-over
        # tampering: a recorded digest edited behind the service is caught on read; a custody entry edited breaks the chain
        doc, ver = c.forensics.cases.get(self.sc(), iid)
        original = copy.deepcopy(doc)
        doc["captures"][2]["digest"] = "sha256:" + "0" * 64
        doc["custody"][1]["by"] = "someone-else"
        c.forensics.cases.update(self.sc(), iid, ver, doc, "test.tamper", {})
        cl.call("GET", f"/v1/investigations/{iid}/captures/{c3['id']}", token=bo_t, expect=409)
        self.assertFalse(cl.call("GET", f"/v1/investigations/{iid}/custody", token=bo_t)[1]["chain_valid"])
        _, ver = c.forensics.cases.get(self.sc(), iid)
        c.forensics.cases.update(self.sc(), iid, ver, original, "test.restore", {})
        self.assertTrue(cl.call("GET", f"/v1/investigations/{iid}/custody", token=bo_t)[1]["chain_valid"])
        cl.call("POST", f"/v1/investigations/{iid}/referral", {"to": "Police", "legal_basis": "x"}, token=bo_t, expect=409)   # analyze first
        cl.call("POST", f"/v1/investigations/{iid}/analyze", {"findings": "session from unknown ASN"}, token=cy_t, expect=409)  # lead only
        cl.call("POST", f"/v1/investigations/{iid}/analyze", {"findings": "session from unknown ASN"}, token=bo_t, expect=200)
        cl.call("POST", f"/v1/investigations/{iid}/referral", {"to": "Landeskriminalamt", "legal_basis": "StPO §161"}, token=bo_t, expect=200)
        cl.call("POST", f"/v1/investigations/{iid}/approve-referral", {}, token=bo_t, expect=409)
        _, appr = self.cl.call("POST", f"/v1/investigations/{iid}/approve-referral", {}, token=cy_t, expect=200)
        self.assertEqual(appr["state"], "REFERRED")
        _, bundle = cl.call("POST", f"/v1/investigations/{iid}/export", {}, token=cy_t, expect=200)
        ok = verify_bundle(bundle, ed25519.verify)
        self.assertTrue(ok["valid"], ok)
        self.assertEqual(len(bundle["items"]), 4)
        bad = {**bundle, "items": [dict(i) for i in bundle["items"]]}
        bad["items"][2] = {**bad["items"][2], "content": {**bad["items"][2]["content"], "content_b64": base64.b64encode(b"From: someone").decode()}}
        self.assertEqual(verify_bundle(bad, ed25519.verify)["contents"], False)
        self.assertEqual(verify_bundle({**bundle, "custody": bundle["custody"][:-1]}, ed25519.verify)["custody"], False)
        self.assertEqual(verify_bundle({**bundle, "manifest": {**bundle["manifest"], "basis": "edited"}}, ed25519.verify)["signature"], False)
        # the hold blocks erasure while the investigation runs
        with self.assertRaises(GuardFailed):
            c.privacy.erase_subject(self.sc(), leo)

        # ---- succession: a signed plan, multi-party evidence, proof of life, contest, memorialization ----
        for a_, b_ in ((mia, leo), (pim, leo), (zoe, leo), (ola, kai)):
            c.relationships.add(self.sc(), "FAMILY_OF", a_, b_, verified_by="hr")
        aal1 = Client(self.api, self.t["tenant"]).call("POST", "/v1/auth/login", {"username": "leo@acme.test", "password": self.secrets["leo"]["password"]},
                                                       expect=200)[1]["token"]
        plan_body = {"nominees": [{"principal": mia, "roles": ["EXECUTOR", "BENEFICIARY"]}, {"principal": pim, "roles": ["STEWARD"]}],
                     "dispositions": [{"asset": "personal_data", "action": "DELIVER_COPY", "to": mia}, {"asset": "account", "action": "MEMORIALIZE"},
                                      {"asset": "activity_history", "action": "DELETE"}]}
        cl.call("POST", "/v1/me/succession-plan", plan_body, token=aal1, expect=409)                               # two-factor needed
        cl.call("POST", "/v1/me/succession-plan", {**plan_body, "waiting_days": 7}, token=tok["Leo"], expect=400)  # EU floor is 14
        cl.call("POST", "/v1/me/succession-plan", {**plan_body, "dispositions": [{"asset": "personal_data", "action": "DELIVER_COPY", "to": pim}]},
                token=tok["Leo"], expect=400)                                                                    # a steward gets no copy
        cl.call("POST", "/v1/me/succession-plan", {**plan_body, "nominees": [{"principal": leo, "roles": ["EXECUTOR"]}]}, token=tok["Leo"], expect=400)
        _, sp = cl.call("POST", "/v1/me/succession-plan", plan_body, token=tok["Leo"], expect=201)
        self.assertTrue(c.succession.verify_receipt(self.sc(), sp["receipt"]))
        self.assertFalse(c.succession.verify_receipt(self.sc(), {**sp["receipt"], "body": {**sp["receipt"]["body"], "waiting_days": 1}}))
        self.assertEqual(cl.call("GET", "/v1/me/succession-plan", token=tok["Leo"])[1]["plan"]["uid"], sp["uid"])
        cl.call("POST", "/v1/life-event-claims", {"subject": leo, "kind": "DEATH"}, token=tok["Leo"], expect=409)  # not about yourself
        _, cl1 = cl.call("POST", "/v1/life-event-claims", {"subject": leo, "kind": "DEATH", "statement": "car accident"}, token=tok["Zoe"], expect=201)
        cl.call("POST", "/v1/life-event-claims", {"subject": leo, "kind": "DEATH"}, token=tok["Kai"], expect=409)  # one open claim
        cl.call("POST", f"/v1/life-event-claims/{cl1['uid']}/attest", {"statement": "x"}, token=tok["Zoe"], expect=409)   # claimant
        cl.call("POST", f"/v1/life-event-claims/{cl1['uid']}/attest", {"statement": "x"}, token=tok["Kai"], expect=409)   # unrelated
        cl.call("POST", f"/v1/life-event-claims/{cl1['uid']}/attest", {"statement": "x"}, token=tok["Leo"], expect=409)    # the holder
        _, one = cl.call("POST", f"/v1/life-event-claims/{cl1['uid']}/attest", {"statement": "I am his sister"}, token=tok["Mia"], expect=200)
        self.assertEqual(one["state"], "VERIFYING")                                                             # one attester is not enough
        cl.call("POST", f"/v1/life-event-claims/{cl1['uid']}/attest", {"statement": "again"}, token=tok["Mia"], expect=409)
        _, w = cl.call("POST", f"/v1/life-event-claims/{cl1['uid']}/attest", {"statement": "his brother"}, token=tok["Pim"], expect=200)
        self.assertEqual(w["state"], "WAITING_PERIOD")
        self.assertIn("sign in before", self.mail.last_to("leo@acme.test")["body"])                              # told on his own address
        self.login("leo", "leo@acme.test")                                                                      # proof of life (AAL2)
        self.assertEqual(c.succession.get_claim(self.sc(), cl1["uid"])["state"], "REJECTED")
        _, cl2 = cl.call("POST", "/v1/life-event-claims", {"subject": leo, "kind": "DEATH"}, token=tok["Zoe"], expect=201)
        for who in ("Mia", "Pim"):
            cl.call("POST", f"/v1/life-event-claims/{cl2['uid']}/attest", {"statement": "s"}, token=tok[who], expect=200)
        Client(self.api, self.t["tenant"]).call("POST", "/v1/auth/login", {"username": "leo@acme.test", "password": self.secrets["leo"]["password"]},
                                                expect=200)                                                      # one factor: pause
        self.clock.advance(15 * DAY // 10**9)
        ada_t, bo_t, cy_t = (self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test"),
                             self.admin_session("cy", "cy@acme.test"))
        tok = {k: self.login(k.lower(), f"{k.lower()}@acme.test") for k in people if k != "Leo"}
        self.assertEqual(cl.call("POST", "/v1/succession/confirm-due", {}, token=ada_t, expect=200)[1]["confirmed"], [])
        cl.call("POST", f"/v1/life-event-claims/{cl2['uid']}/adjudicate", {"decision": "UPHOLD", "reason": "login was by family"}, token=tok["Mia"],
                expect=403)
        cl.call("POST", f"/v1/life-event-claims/{cl2['uid']}/adjudicate", {"decision": "UPHOLD", "reason": "login was by family, confirmed by call"},
                token=ada_t, expect=200)
        cl.call("POST", f"/v1/life-event-claims/{cl2['uid']}/contest", {"grounds": "x"}, token=tok["Zoe"], expect=409)    # claimant
        cl.call("POST", f"/v1/life-event-claims/{cl2['uid']}/contest", {"grounds": "x"}, token=tok["Ola"], expect=409)    # no standing
        cl.call("POST", f"/v1/life-event-claims/{cl2['uid']}/contest", {"grounds": "wrong person"}, token=tok["Pim"], expect=200)
        cl.call("POST", f"/v1/life-event-claims/{cl2['uid']}/adjudicate", {"decision": "UPHOLD", "reason": "same person"}, token=tok["Pim"], expect=403)
        with self.assertRaises(GuardFailed):
            c.succession.adjudicate(Call(ctx=self.ctx, actor=pim), cl2["uid"], "UPHOLD", "party")
        cl.call("POST", f"/v1/life-event-claims/{cl2['uid']}/adjudicate", {"decision": "UPHOLD", "reason": "identity confirmed"}, token=bo_t, expect=200)
        self.clock.advance(15 * DAY // 10**9)
        ada_t = self.admin_session("ada", "ada@acme.test")
        tok = {k: self.login(k.lower(), f"{k.lower()}@acme.test") for k in people if k != "Leo"}
        self.assertEqual(cl.call("POST", "/v1/succession/confirm-due", {}, token=ada_t, expect=200)[1]["confirmed"], [cl2["uid"]])
        done = c.succession.get_claim(self.sc(), cl2["uid"])
        self.assertEqual(done["state"], "COMPLETED")
        res = {r["asset"]: (r["action"], r["status"]) for r in done["results"]}
        self.assertEqual(res, {"personal_data": ("DELIVER_COPY", "DONE"), "account": ("MEMORIALIZE", "DONE"),
                               "activity_history": ("DELETE", "EXEMPT")})                                       # investigation hold
        p = c.identity.get(self.sc(), leo)
        self.assertEqual((p["state"], "MEMORIALIZED" in p["flags"]), ("DEACTIVATED", True))
        Client(self.api, self.t["tenant"]).call("POST", "/v1/auth/login", {"username": "leo@acme.test", "password": self.secrets["leo"]["password"]},
                                                expect=401)
        _, inherited = cl.call("GET", f"/v1/life-event-claims/{cl2['uid']}/copy", token=tok["Mia"], expect=200)
        self.assertEqual(inherited["profile"]["display_name"], "Leo")
        cl.call("GET", f"/v1/life-event-claims/{cl2['uid']}/copy", token=tok["Zoe"], expect=409)
        self.assertEqual(c.succession.plans.get(self.sc(), sp["uid"])[0]["state"], "EXECUTED")
        bo_t = self.admin_session("bo", "bo@acme.test")
        cl.call("POST", f"/v1/investigations/{iid}/close", {"outcome": "REFERRED_OUT"}, token=bo_t, expect=200)
        self.assertEqual(c.privacy.holds_for(self.sc(), leo), [])

        # ---- authoritative evidence: a civil-registry record from an accredited issuer; incapacity is reversible ----
        reg = ExternalIssuer("https://registry.example.gov")
        c.credentials.status_resolver = lambda uri: reg.status_jwt(uri, self.clock.now() // 10**9)
        cl.call("POST", "/v1/trusted-issuers", {"iss": reg.iss, "jwks": reg.jwks(), "vcts": [DEATH_VCT, INCAPACITY_VCT], "assurance": "HIGH"},
                token=ada_t, expect=201)
        c.identity.set_attributes(self.sc(), kai, {"family_name": "Kale", "given_name": "Kai", "birth_date": "1970-02-03"}, "PROOFING")
        _, cl3 = cl.call("POST", "/v1/life-event-claims", {"subject": kai, "kind": "INCAPACITY"}, token=tok["Ola"], expect=201)

        def present(claims):
            w = ReferenceWallet()
            reg.issue(w, INCAPACITY_VCT, claims, self.clock.now() // 10**9)
            _, rq = cl.call("POST", "/v1/presentation-requests", {"vct": INCAPACITY_VCT, "claims": ["family_name", "given_name", "birth_date"],
                                                                  "purpose": "life event"}, token=tok["Ola"], expect=201)
            s, out = self.api.handle("POST", f"/verify/{self.t['tenant']}/presentations/{rq['uid']}", {"Authorization": f"Bearer {tok['Ola']}"},
                                     json.dumps({"vp_token": w.present(rq, self.clock.now() // 10**9)}).encode())
            self.assertEqual(s, 200, out)
            return rq["uid"]
        rid = present({"family_name": "Kale", "given_name": "Kim", "birth_date": "1970-02-03"})
        cl.call("POST", f"/v1/life-event-claims/{cl3['uid']}/record", {"presentation_request": rid}, token=tok["Ola"], expect=409)   # mismatch
        rid = present({"family_name": "KALE", "given_name": "Kai", "birth_date": "1970-02-03"})
        cl.call("POST", f"/v1/life-event-claims/{cl3['uid']}/record", {"presentation_request": rid}, token=tok["Zoe"], expect=409)   # not claimant
        _, w3 = cl.call("POST", f"/v1/life-event-claims/{cl3['uid']}/record", {"presentation_request": rid}, token=tok["Ola"], expect=200)
        self.assertEqual(w3["state"], "WAITING_PERIOD")
        self.clock.advance(15 * DAY // 10**9)
        ada_t, bo_t = self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test")
        cl.call("POST", "/v1/succession/confirm-due", {}, token=ada_t, expect=200)
        self.assertEqual(c.identity.get(self.sc(), kai)["state"], "SUSPENDED")                                  # no plan: suspend, transfer nothing
        cl.call("POST", f"/v1/life-event-claims/{cl3['uid']}/reverse", {"reason": "recovered"}, token=bo_t, expect=200)
        self.assertEqual(c.identity.get(self.sc(), kai)["state"], "ACTIVE")
        with self.assertRaises(GuardFailed):
            c.succession.reverse(Call(ctx=self.ctx, actor=bo["principal"]), cl2["uid"], "death is not reversible")

        # ---- erasure removes contact endpoints and preferences ----
        self.assertTrue(c.notifications.endpoints_of(self.sc(), mia))
        c.privacy.erase_subject(self.sc(), mia)
        self.assertEqual(c.notifications.endpoints_of(self.sc(), mia), [])
        with self.assertRaises(NotFound):
            c.notifications.prefs.get(self.sc(), mia)
        # every event of this flow is in the verifiable evidence chain
        self.assertTrue(c.evidence.verify(self.ctx)["ok"])



if __name__ == "__main__":
    unittest.main()
