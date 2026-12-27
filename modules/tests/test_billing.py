"""Billing configured entirely on screen: services and keys, plans, rules, checkout, webhooks and unpaid accounts. The payment
provider is a local stand-in that speaks the documented API of each shipped template."""
import base64
import copy
import hashlib
import hmac
import json
import os
import re
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qsl

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app import jobs  # noqa: E402
from ucp.billing import engine  # noqa: E402
from ucp.core.errors import InvalidRequest  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402

from tests.harness import ORIGIN, Client, Harness, fresh_container  # noqa: E402

PW, KEY, HOOK = "correct horse battery staple", "sk_live_topsecret", "whsec_topsecret"
VALUES = {"stripe": {"api_key": KEY, "webhook_secret": HOOK}, "razorpay": {"key_id": "rzp_1", "key_secret": KEY, "webhook_secret": HOOK, "cycles": "120"},
          "paddle": {"api_key": KEY, "webhook_secret": HOOK}, "custom": {"api_key": KEY, "webhook_secret": HOOK}}
CREATE = {"/v1/checkout/sessions": "stripe", "/v1/subscriptions": "razorpay", "/transactions": "paddle", "/checkouts": "custom"}


class FakeProvider(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _Pay)
        self.url, self.calls, self.subs, self.down, self.page = f"http://127.0.0.1:{self.server_address[1]}", [], {}, False, "https://pay.example/p"
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def pay(self, kind, status, sid="sub_1", **kw):
        """The customer completes the last checkout: the subscription now exists with what we attached to it."""
        body = next(b for m, p, b, _ in reversed(self.calls) if m == "POST" and CREATE.get(p) == kind)
        meta = {"stripe": lambda: {"tenant": body["subscription_data[metadata][tenant]"], "plan": body["subscription_data[metadata][plan]"]}, "razorpay": lambda: body["notes"],
                "paddle": lambda: body["custom_data"], "custom": lambda: body["metadata"]}[kind]()
        self.subs[sid] = {"kind": kind, "status": status, "meta": meta, "end": int(time.time()) + 30 * 86400, **kw}

    def show(self, sid):
        s = self.subs[sid]
        k, end = s["kind"], s["end"]
        if k == "stripe":
            return {"id": sid, "status": s["status"], "customer": "cus_1", "metadata": s["meta"],
                    "items": {"data": [{"id": "si_base", "price": {"id": "price_base"}, "current_period_end": end}, {"id": "si_seat", "price": {"id": "price_seat"}, "current_period_end": end}]}}
        if k == "paddle":
            iso = time.strftime("%Y-%m-%dT%H:%M:%S.123456Z", time.gmtime(end))
            return {"data": {"id": sid, "status": s["status"], "customer_id": "ctm_1", "custom_data": s["meta"], "current_billing_period": {"ends_at": iso} if s["status"] == "active" else None}}
        return {"id": sid, "status": s["status"], "customer_id": "cust_1", "customer": "c", "current_end": end, "current_period_end": end, "notes": s["meta"], "metadata": s["meta"]}


class _Pay(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _do(self):
        f, raw = self.server, self.rfile.read(int(self.headers.get("Content-Length") or 0))
        path = self.path.split("?")[0]
        body = dict(parse_qsl(raw.decode())) if "form" in (self.headers.get("Content-Type") or "") else json.loads(raw or b"{}")
        f.calls.append((self.command, path, body, dict(self.headers)))
        sid = next((x for x in f.subs if x in path), None)
        if f.down:
            code, out = 500, {"error": "down"}
        elif KEY not in self.headers.get("Authorization", "") and KEY not in base64.b64decode((self.headers.get("Authorization") or "Basic ").split(" ", 1)[1] + "==").decode("latin1"):
            code, out = 401, {"error": "bad key"}
        elif path in CREATE:
            code, out = 200, {"url": f.page, "short_url": f.page, "data": {"checkout": {"url": f.page}}}
        elif "portal" in path:
            code, out = 200, {"url": "https://pay.example/portal", "data": {"urls": {"general": {"overview": "https://pay.example/portal"}}}}
        elif sid:
            code, out = 200, f.show(sid)
        elif "/subscriptions/" in path:
            code, out = 404, {"error": "none"}
        else:
            code, out = 200, {"data": []}
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    do_GET = do_POST = do_PATCH = _do


class Base(Harness, unittest.TestCase):
    def setUp(self):
        self.clock = ManualClock()
        with mock.patch.dict(os.environ, {"UCP_DEV_LOOPBACK_TARGETS": "1"}):
            self.c = fresh_container(self.clock)
        self.api, self.mail, self.secrets, self.pay = Api(self.c), self.c.channel, {}, FakeProvider()
        self.addCleanup(self.pay.server_close)
        self.addCleanup(self.pay.shutdown)
        for b in ("signup", "signup_mail", "signup_create"):
            self.c.rate_limits[b] = (1000, 1000)

    def op(self, method, path, body=None, expect=200, key="pk", name="sam"):
        s, out = self.api.handle(method, path, {"X-Platform-Key": key, "X-Operator": name}, json.dumps(body).encode() if body is not None else b"")
        self.assertEqual(s, expect, out)
        return out

    def console(self):
        return self.op("GET", "/v1/platform/console")

    def add_provider(self, kind="stripe", enable=True, **values):
        t = next(p for p in self.console()["templates"]["providers"] if p["preset"] == kind)
        d = copy.deepcopy(t["definition"])
        vals = {**VALUES[kind], **values}
        if kind == "paddle":
            vals["api_url"] = self.pay.url
        else:
            d["base_url"] = self.pay.url
        doc = self.op("POST", "/v1/platform/integrations", {"kind": "PAYMENT", "name": t["name"], "definition": d, "values": vals})
        if enable:
            self.op("POST", f"/v1/platform/integrations/{doc['uid']}/enable", {})
        return doc

    def plan(self, code="team", **kw):
        p = {"code": code, "name": code.title(), "currency": "EUR", "interval": "month", "public": True, "max_people": None, "free": False,
             "items": [{"label": "Per person", "amount": "4.50", "price_ref": "price_seat", "per_user": True}], **kw}
        return self.op("PUT", "/v1/platform/plans", p)

    def rules(self, provider=None, expect=200, **kw):
        return self.op("PUT", "/v1/platform/billing-rules", {"enabled": True, "provider": provider, "trial": "NO_CARD", "trial_days": 14, "grace_days": 3, "cut_off_days": 10, "start_plan": None, "seat_sync": True,
                       "check_every_hours": 24, "reminder_days": [7, 1], "restricted_routes": self.console()["templates"]["rules"]["restricted_routes"], **kw}, expect=expect)

    def company(self):
        self.op("PUT", "/v1/platform/signup", {"enabled": True, "terms_url": "https://x.example/terms"}) if self.c.mail.ready else None
        web = Client(self.api)
        web.call("POST", "/v1/signups", {"company": "Kite Ltd", "name": "Kim", "email": "kim@kite.test", "region": "eu", "colleague_name": "Lee", "colleague_email": "lee@kite.test",
                                         "accept_terms": True}, expect=202)
        code = re.search(r"code=(\S+)", self.mail.last_to("kim@kite.test")["body"]).group(1)
        _, out = web.call("POST", "/v1/signups/confirm", {"code": code}, expect=201)
        self.cl, self.tenant = Client(self.api, out["tenant"]), out["tenant"]
        self.enroll("kim", out["enrollment_code"], PW)
        return self.session()

    def session(self):
        return self.admin_session("kim", "kim@kite.test")

    def billing(self, tok=None):
        return self.cl.call("GET", "/v1/billing", token=tok or self.session(), expect=200)[1]

    def hook(self, doc, sid="sub_1", kind="stripe", expect=200, secret=HOOK, age=0, event=None, tamper=False):
        ts = str(int(time.time()) - age)
        ev = event or {"stripe": {"type": "customer.subscription.updated", "data": {"object": {"id": sid}}}, "paddle": {"event_type": "subscription.updated", "data": {"id": sid}},
                       "razorpay": {"event": "subscription.charged", "payload": {"subscription": {"entity": {"id": sid, "notes": []}}}}, "custom": {"type": "subscription.x", "data": {"id": sid}}}[kind]
        body = json.dumps(ev).encode()
        mac = lambda m: hmac.new(secret.encode(), m, hashlib.sha256).hexdigest()                       # noqa: E731
        h = {"stripe": {"Stripe-Signature": f"t={ts},v1={'0' * 64},v1={mac(ts.encode() + b'.' + body)},v0=x"}, "paddle": {"Paddle-Signature": f"ts={ts};h1={mac(ts.encode() + b':' + body)}"},
             "razorpay": {"X-Razorpay-Signature": mac(body)}, "custom": {"X-Signature": mac(body)}}[kind]
        s, out = self.api.handle("POST", f"/v1/billing/webhooks/{doc['uid']}", h, body + (b" " if tamper else b""))
        self.assertEqual(s, expect, out)
        return out


class Settings(Base):
    def test_secrets_are_sealed_and_never_come_back(self):
        doc = self.add_provider(enable=False)
        self.assertEqual((doc["secrets"], doc["missing"], doc["webhook_url"]), ({"api_key": True, "webhook_secret": True}, [], f"{ORIGIN}/v1/billing/webhooks/{doc['uid']}"))
        stored = self.c.settings.raw(doc["uid"])
        for text in (json.dumps(self.console()), json.dumps(stored), str(self.c.evidence.records(self.c.tenancy.platform_call("eu").ctx))):
            self.assertNotIn("topsecret", text)
        self.assertIn("operator:sam", str(self.c.evidence.records(self.c.tenancy.platform_call("eu").ctx)))
        # leaving a secret empty keeps it; a new address drops it, so it cannot be sent somewhere else
        same = self.op("POST", "/v1/platform/integrations", {"uid": doc["uid"], "kind": "PAYMENT", "name": "Pay", "definition": doc["definition"], "values": {"api_key": ""}})
        self.assertTrue(same["secrets"]["api_key"])
        self.op("POST", f"/v1/platform/integrations/{doc['uid']}/enable", {})
        moved = self.op("POST", "/v1/platform/integrations", {"uid": doc["uid"], "kind": "PAYMENT", "name": "Pay", "definition": {**doc["definition"], "base_url": "https://evil.example"}, "values": {}})
        self.assertEqual((moved["secrets"], moved["state"]), ({"api_key": False, "webhook_secret": False}, "DISABLED"))
        self.op("POST", f"/v1/platform/integrations/{doc['uid']}/enable", {}, expect=409)
        self.op("POST", f"/v1/platform/integrations/{doc['uid']}/remove", {})
        self.assertEqual(self.console()["integrations"], [])

    def test_operator_only_and_named(self):
        self.op("GET", "/v1/platform/console", key="wrong", expect=401)
        self.op("PUT", "/v1/platform/signup", {"enabled": False}, name="", expect=400)

    def test_credentials_can_be_tested(self):
        good, bad = self.add_provider(), self.add_provider(api_key="sk_wrong")
        self.assertTrue(self.op("POST", f"/v1/platform/integrations/{good['uid']}/test", {})["ok"])
        self.assertEqual(self.op("POST", f"/v1/platform/integrations/{bad['uid']}/test", {}), {"ok": False, "message": "the payment provider refused the request (401)"})

    def test_descriptions_that_cannot_work_are_refused(self):
        d = next(p for p in self.console()["templates"]["providers"] if p["preset"] == "custom")["definition"]
        def broken(fn):
            x = copy.deepcopy(d)
            fn(x)
            return x
        for fn in (lambda x: x["requests"].pop("fetch"), lambda x: x["webhook"]["signature"].update(payload="{timestamp}"), lambda x: x["webhook"]["signature"].update(algorithm="md5"),
                   lambda x: x["webhook"]["signature"].update(secret="fixed"), lambda x: x["requests"]["checkout"].update(body={"a": "{nope}"}), lambda x: x["statuses"].update(active="YES"),
                   lambda x: x["subscription"].pop("tenant"), lambda x: x.update(fields="x"), lambda x: x["requests"]["test"].update(path="https://evil.example/"),
                   lambda x: x["requests"].update(checkout=[]), lambda x: x.update(webhook=7), lambda x: x["webhook"]["signature"].update(format="pairs")):
            with self.assertRaises(InvalidRequest):
                engine.check(broken(fn))
        self.op("POST", "/v1/platform/integrations", {"kind": "PAYMENT", "name": "x", "definition": {}, "values": {}}, expect=400)
        plain = self.op("POST", "/v1/platform/integrations", {"kind": "PAYMENT", "name": "x", "definition": {**d, "base_url": "http://pay.example"}, "values": VALUES["custom"]})
        self.op("POST", f"/v1/platform/integrations/{plain['uid']}/test", {}, expect=200)
        self.assertFalse(self.op("POST", f"/v1/platform/integrations/{plain['uid']}/test", {})["ok"])        # keys are never sent without encryption

    def test_email_is_set_on_screen_and_wins(self):
        v = {"host": "smtp.example", "security": "starttls", "from": "Acme <a@acme.example>", "username": "u", "password": "topsecret"}
        for bad in ({"from": "nobody"}, {"port": "x"}, {"security": "none"}):
            self.op("POST", "/v1/platform/integrations", {"kind": "EMAIL", "name": "Mail", "values": {**v, **bad}}, expect=400)
        doc = self.op("POST", "/v1/platform/integrations", {"kind": "EMAIL", "name": "Mail", "values": v})
        self.assertIs(self.c.mail.current(), self.mail)
        self.op("POST", f"/v1/platform/integrations/{doc['uid']}/enable", {})
        ch = self.c.mail.current()
        self.assertEqual((ch.host, ch.port, ch.username, ch.password, ch.sender), ("smtp.example", 587, "u", "topsecret", v["from"]))
        two = self.op("POST", "/v1/platform/integrations", {"kind": "EMAIL", "name": "Mail 2", "values": {**v, "host": "two.example"}})
        self.op("POST", f"/v1/platform/integrations/{two['uid']}/enable", {})
        self.assertEqual((self.c.mail.current().host, [i["state"] for i in self.console()["integrations"]]), ("two.example", ["DISABLED", "ENABLED"]))


class Paying(Base):
    def test_nobody_is_billed_until_it_is_switched_on(self):
        tok = self.company()
        self.assertEqual(self.billing(tok), {"enabled": False})
        self.rules(enabled=False)
        self.rules(expect=409)                                                                # no plan
        self.plan()
        self.rules(expect=409)                                                                # no provider
        self.rules(provider=self.add_provider(enable=False)["uid"], expect=409)               # it is off
        self.rules(provider=self.add_provider()["uid"])
        self.assertEqual(self.billing()["access"], "FULL")                                    # companies from before are not billed by surprise

    def _whole_way(self, kind, active, past_due, ended):
        doc = self.add_provider(kind)
        self.plan()
        self.rules(provider=doc["uid"])
        tok = self.company()
        b = self.billing(tok)
        self.assertEqual((b["account"]["state"], b["access"], b["plans"][0]["items"]), ("TRIAL", "FULL", [{"label": "Per person", "amount": "4.50", "per_user": True}]))
        self.assertEqual(self.cl.call("POST", "/v1/billing/checkout", {"plan": "team"}, token=tok, expect=200)[1]["url"], "https://pay.example/p")
        self.pay.pay(kind, active)
        self.hook(doc, kind=kind, secret="wrong", expect=401)
        self.hook(doc, kind=kind, tamper=True, expect=401)
        self.assertEqual(self.billing(tok)["account"]["state"], "TRIAL")
        self.hook(doc, kind=kind)
        self.hook(doc, kind=kind)                                                             # delivered twice
        b = self.billing(tok)
        self.assertEqual((b["account"]["state"], b["plan"]["code"], b["can_choose"]), ("ACTIVE", "team", False))
        self.assertAlmostEqual(b["account"]["period_end"] / 1e9, self.pay.subs["sub_1"]["end"], delta=1)
        self.cl.call("POST", "/v1/billing/checkout", {"plan": "team"}, token=tok, expect=409)
        # a missed payment: a mail, days of grace, then growth stops, then everything but signing in and paying
        self.pay.subs["sub_1"]["status"] = past_due
        self.hook(doc, kind=kind)
        self.assertEqual((self.billing(tok)["account"]["state"], self.billing(tok)["access"]), ("PAST_DUE", "FULL"))
        self.assertIn("did not go through", self.mail.last_to("kim@kite.test")["body"])
        person = {"name": "Max", "email": "max@kite.test", "department": "Ops"}
        _, p = self.cl.call("POST", "/v1/people", person, token=tok, expect=201)
        self.clock.advance(3 * 86400 + 1)
        tok = self.session()
        _, err = self.cl.call("POST", "/v1/people", {**person, "email": "zoe@kite.test"}, token=tok, expect=402)
        self.assertEqual(err["error"]["code"], "PAYMENT_REQUIRED")
        self.cl.call("GET", "/v1/directory", token=tok, expect=200)
        self.cl.call("POST", f"/v1/people/{p['principal']}/remove", {"reason": "left"}, token=tok, expect=200)        # taking access away always works
        self.clock.advance(10 * 86400)
        tok = self.session()
        for method, path in (("GET", "/v1/directory"), ("GET", f"/oidc/{self.tenant}/jwks")):
            self.cl.call(method, path, token=tok, expect=402)
        self.assertEqual(self.billing(tok)["access"], "CUT_OFF")
        self.pay.subs["sub_1"]["status"] = active                                             # paid: everything is back at once
        self.hook(doc, kind=kind)
        self.cl.call("GET", "/v1/directory", token=tok, expect=200)
        self.pay.subs["sub_1"]["status"] = ended
        self.hook(doc, kind=kind)
        self.assertEqual((self.billing(tok)["account"]["state"], self.billing(tok)["can_choose"]), ("ENDED", True))
        return doc

    def test_stripe(self):
        self._whole_way("stripe", "active", "past_due", "canceled")
        method, path, body, headers = next(c for c in self.pay.calls if c[1] == "/v1/checkout/sessions")
        self.assertEqual((body["mode"], body["line_items[0][price]"], body["line_items[0][quantity]"], body["customer_email"]), ("subscription", "price_seat", "2", "kim@kite.test"))
        self.assertNotIn("subscription_data[trial_period_days]", body)
        self.assertEqual(base64.b64decode(headers["Authorization"][6:]).decode(), f"{KEY}:")

    def test_razorpay(self):
        self._whole_way("razorpay", "active", "halted", "cancelled")
        body = next(c for c in self.pay.calls if c[1] == "/v1/subscriptions")[2]
        self.assertEqual((body["plan_id"], body["quantity"], body["total_count"], "start_at" in body), ("price_seat", 2, "120", False))

    def test_paddle(self):
        self._whole_way("paddle", "active", "past_due", "canceled")
        _, _, body, headers = next(c for c in self.pay.calls if c[1] == "/transactions")
        self.assertEqual((body["items"], headers["Authorization"], headers["Paddle-Version"]), ([{"price_id": "price_seat", "quantity": 2}], f"Bearer {KEY}", "1"))

    def test_a_provider_nobody_wrote_code_for(self):
        self._whole_way("custom", "active", "past_due", "canceled")

    def ready(self, **rules):
        doc = self.add_provider()
        self.plan(items=[{"label": "Base", "amount": "20", "price_ref": "price_base"}, {"label": "Per person", "amount": "4", "price_ref": "price_seat", "per_user": True}])
        self.rules(provider=doc["uid"], **rules)
        return doc, self.company()

    def subscribe(self, doc, tok, plan="team"):
        self.cl.call("POST", "/v1/billing/checkout", {"plan": plan}, token=tok, expect=200)
        self.pay.pay("stripe", "active")
        self.hook(doc)

    def test_people_cancel_and_portal(self):
        doc, tok = self.ready()
        self.subscribe(doc, tok)
        self.cl.call("POST", "/v1/people", {"name": "Max", "email": "max@kite.test", "department": "Ops"}, token=tok, expect=201)
        self.clock.advance(86400)
        self.assertNotIn("platform", jobs.run_once(self.c))
        self.assertEqual([(p, b) for m, p, b, _ in self.pay.calls if "subscription_items" in p], [("/v1/subscription_items/si_seat", {"quantity": "3"})])
        tok = self.session()
        self.assertEqual(self.cl.call("POST", "/v1/billing/portal", {}, token=tok, expect=200)[1]["url"], "https://pay.example/portal")
        _, b = self.cl.call("POST", "/v1/billing/cancel", {}, token=tok, expect=200)
        self.assertEqual((b["account"]["state"], b["account"]["cancel_requested"], b["can_cancel"]), ("ACTIVE", True, False))
        self.assertIn({"cancel_at_period_end": "true"}, [c[2] for c in self.pay.calls])
        self.cl.call("POST", "/v1/billing/cancel", {}, token=tok, expect=409)
        self.op("POST", f"/v1/platform/integrations/{doc['uid']}/disable", {}, expect=409)      # customers still pay through it

    def test_lost_and_late_messages(self):
        doc, tok = self.ready()
        self.subscribe(doc, tok)
        self.pay.subs["sub_1"]["status"] = "canceled"                                         # and the message about it is lost
        self.clock.advance(86400)
        jobs.run_once(self.c)
        self.assertEqual(self.c.billing.account(self.tenant)["state"], "ENDED")
        self.pay.subs["sub_1"]["status"] = "active"
        self.hook(doc, age=600, expect=401)                                                   # an old recording
        self.pay.down = True
        self.hook(doc, expect=502)                                                            # not accepted, so the provider sends it again
        self.pay.down = False
        self.hook(doc)
        self.assertEqual(self.c.billing.account(self.tenant)["state"], "ACTIVE")
        n = len(self.pay.calls)
        self.hook(doc, event={"type": "invoice.created", "data": {"object": {"id": "in_1"}}})     # nothing we act on
        self.assertEqual(len(self.pay.calls), n)
        self.pay.subs["sub_1"]["status"] = "brand_new_status"
        self.hook(doc)
        acc = self.c.billing.account(self.tenant)
        self.assertEqual((acc["state"], "brand_new_status" in acc["problem"]), ("ACTIVE", True))     # reported, not guessed

    def test_paying_twice_is_noticed(self):
        doc, tok = self.ready()
        self.subscribe(doc, tok)
        self.pay.pay("stripe", "active", sid="sub_2")
        self.hook(doc, "sub_2")
        acc = self.c.billing.account(self.tenant)
        self.assertEqual((acc["subscription_id"], "sub_2" in acc["problem"]), ("sub_1", True))
        self.pay.subs["sub_2"]["status"] = "canceled"
        self.hook(doc, "sub_2")
        self.assertEqual(self.c.billing.account(self.tenant)["state"], "ACTIVE")

    def test_a_subscription_of_someone_else_is_ignored(self):
        doc, tok = self.ready()
        self.cl.call("POST", "/v1/billing/checkout", {"plan": "team"}, token=tok, expect=200)
        self.pay.pay("stripe", "active")
        self.pay.subs["sub_1"]["meta"] = {"tenant": "other"}
        self.hook(doc)
        self.assertEqual(self.billing(tok)["account"]["state"], "TRIAL")

    def test_the_payment_page_must_be_https(self):
        _, tok = self.ready()
        self.pay.page = "javascript:alert(1)"
        self.cl.call("POST", "/v1/billing/checkout", {"plan": "team"}, token=tok, expect=502)

    def test_trial_reminders_and_end(self):
        _, tok = self.ready()
        n = lambda: sum("ends on" in m["subject"] and m["to"] == "kim@kite.test" for m in self.mail.sent)                    # noqa: E731
        for days, mails in ((6, 0), (1.5, 1), (0.5, 1), (5.2, 2), (0.1, 2)):
            self.clock.advance(int(days * 86400))
            jobs.run_once(self.c)
            self.assertEqual(n(), mails)
        self.clock.advance(4 * 86400)
        self.assertEqual(self.c.billing.access(self.tenant), "RESTRICTED")

    def test_card_first(self):
        doc, tok = self.ready(trial="WITH_CARD", trial_days=30)
        self.assertEqual((self.billing(tok)["account"]["state"], self.billing(tok)["access"]), ("AWAITING_PAYMENT", "RESTRICTED"))
        self.subscribe(doc, tok)
        self.assertEqual(next(c for c in self.pay.calls if c[1] == "/v1/checkout/sessions")[2]["subscription_data[trial_period_days]"], "30")
        self.assertEqual(self.billing(tok)["access"], "FULL")

    def test_free_plan_and_its_limit(self):
        doc = self.add_provider()
        self.plan("free", free=True, items=[], currency=None, interval=None, max_people=3)
        self.plan()
        self.rules(provider=doc["uid"], trial="NONE", start_plan="free")
        tok = self.company()
        self.assertEqual((self.billing(tok)["account"]["state"], self.billing(tok)["plan"]["free"]), ("FREE", True))
        add = lambda n, e: self.cl.call("POST", "/v1/people", {"name": "Nn", "email": f"{n}@kite.test", "department": "Ops"}, token=tok, expect=e)      # noqa: E731
        add("a", 201), add("b", 402)
        hr = self.c.system(self.c.ctx_for(self.tenant))                              # and not through the HR connection either
        from ucp.core.store import Call
        from ucp.billing.service import PaymentRequired
        with self.assertRaises(PaymentRequired):
            self.c.governance.hr_event(Call(ctx=self.c.ctx_for(self.tenant), actor=hr["hr_principal"]), {"type": "JOINER", "employee_no": "9", "email": "h@kite.test", "display_name": "H",
                                                                                                     "department": "Ops"})
        self.subscribe(doc, tok)
        add("b", 201)

    def test_the_operator_can_make_exceptions(self):
        _, tok = self.ready(trial="WITH_CARD")
        self.op("POST", f"/v1/platform/tenants/{self.tenant}/billing", {"action": "MANUAL", "plan": "team"})
        self.assertEqual(self.billing(tok)["access"], "FULL")
        self.op("POST", f"/v1/platform/tenants/{self.tenant}/billing", {"action": "TRIAL", "days": 5})
        self.assertEqual(self.billing(tok)["account"]["state"], "TRIAL")
        self.op("POST", f"/v1/platform/tenants/{self.tenant}/billing", {"action": "FREE"}, expect=400)

    def test_ordinary_people_cannot_touch_billing(self):
        _, tok = self.ready()
        self.cl.call("POST", "/v1/people", {"name": "Max", "email": "max@kite.test", "department": "Ops"}, token=tok, expect=201)
        self.enroll("max", re.search(r"code=(\S+)", self.mail.last_to("max@kite.test")["body"]).group(1), PW)
        max_t = self.login("max", "max@kite.test")
        for method, path in (("GET", "/v1/billing"), ("POST", "/v1/billing/checkout"), ("POST", "/v1/billing/cancel")):
            self.cl.call(method, path, {"plan": "team"} if method == "POST" else None, token=max_t, expect=403)

    def test_plans_and_rules_are_checked(self):
        rz = self.add_provider("razorpay")
        two = [{"label": "A", "amount": "1", "price_ref": "a"}, {"label": "B", "amount": "1", "price_ref": "b"}]
        for bad in ({"code": "Bad Code"}, {"items": []}, {"free": True}, {"currency": "euro"}, {"items": [{"label": "x", "amount": "-1", "price_ref": "p"}]}, {"max_people": 0}, {"interval": ""},
                    {"items": [{**i, "per_user": True} for i in two]}):
            self.op("PUT", "/v1/platform/plans", {"code": "p", "name": "P", "currency": "EUR", "interval": "month", "public": True, "free": False, "max_people": None, "items": two, **bad}, expect=400)
        self.plan("big", items=two)
        self.rules(provider=rz["uid"], expect=409)                                            # this provider takes one price per plan
        self.plan("big", items=two[:1])
        for bad in ({"trial": "MAYBE"}, {"trial_days": 0}, {"grace_days": None}, {"grace_days": "3"}, {"start_plan": "nope"}, {"restricted_routes": ["GET everything"]}, {"check_every_hours": 0}):
            self.rules(provider=rz["uid"], expect=400, **bad)


if __name__ == "__main__":
    unittest.main()
