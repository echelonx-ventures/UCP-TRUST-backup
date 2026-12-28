"""Services set up on screen: signing in with another service, identity checks, screening, monitoring, and the operator's texts,
name and limits. Stand-ins speak the documented protocols; most tests are about what must be refused."""
import base64
import copy
import hashlib
import hmac
import json
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qs, parse_qsl, urlsplit

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ucp  # noqa: E402,F401
from ucp_kernel.crypto import rsa  # noqa: E402
from ucp.api.http import Api  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402

from tests.harness import ORIGIN, Client, Harness, totp_now, fresh_container  # noqa: E402

PW, DIRECTORY = "correct horse battery staple", "11111111-2222-3333-4444-555555555555"
b64u = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()                         # noqa: E731
KEY, OTHER_KEY = rsa.generate(2048), rsa.generate(2048)


class Service(ThreadingHTTPServer):
    """One stand-in for everything: an OpenID Connect provider, an identity service, a screening service and a SIEM."""
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.url, self.calls, self.clock = f"http://127.0.0.1:{self.server_address[1]}", [], None
        self.issuer_shown = self.url
        self.user, self.token, self.key = {"sub": "g-1", "email": "ada@acme.test", "email_verified": True}, {}, KEY
        self.codes, self.header, self.checks, self.found, self.events, self.status = {}, {"alg": "RS256", "kid": "k1"}, {}, [], [], 200
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def id_token(self, client_id, nonce):
        now = self.clock.now() // 10**9
        claims = {"iss": self.url, "aud": client_id, "iat": now, "exp": now + 300, "nonce": nonce, **self.user, **self.token}
        head = f"{b64u(json.dumps(self.header).encode())}.{b64u(json.dumps({k: v for k, v in claims.items() if v is not None}).encode())}"
        k = self.key
        return f"{head}.{b64u(rsa.sign(k, head.encode()))}"


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _do(self):
        s, raw = self.server, self.rfile.read(int(self.headers.get("Content-Length") or 0))
        u, form = urlsplit(self.path), dict(parse_qsl(raw.decode())) if b"=" in raw and raw[:1] not in b"{[" else {}
        s.calls.append((self.command, self.path, form or (json.loads(raw) if raw else {}), dict(self.headers)))
        code, out = s.status, {}
        if u.path.endswith("/.well-known/openid-configuration"):
            out = {"issuer": s.issuer_shown, "authorization_endpoint": f"{s.url}/authorize", "token_endpoint": f"{s.url}/token", "jwks_uri": f"{s.url}/keys"}
        elif u.path == "/keys":
            out = {"keys": [{"kty": "RSA", "kid": "k1", "use": "sig", "n": b64u(KEY["n"].to_bytes(256, "big")), "e": "AQAB"}]}
        elif u.path == "/authorize":                                         # the person agrees at once
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            c = f"code-{len(s.codes)}"
            s.codes[c] = q
            self.send_response(302)
            self.send_header("Location", f"{q['redirect_uri']}?state={q['state']}&code={c}")
            self.send_header("Content-Length", "0")
            return self.end_headers()
        elif u.path == "/token":
            q = s.codes.pop(form.get("code"), None)
            if q and form["client_secret"] == "shh" and b64u(hashlib.sha256(form["code_verifier"].encode()).digest()) == q["code_challenge"] and form["redirect_uri"] == q["redirect_uri"]:
                out = {"id_token": s.id_token(q["client_id"], q["nonce"])}
            else:
                code, out = 400, {"error": "invalid_grant"}
        elif "verification_sessions" in u.path or u.path.startswith("/checks"):
            if self.command == "POST":
                sid = f"vs_{len(s.checks)}"
                s.checks[sid] = {"id": sid, "status": "requires_input", "client_reference_id": form.get("client_reference_id"), "url": f"https://check.example/{sid}"}
            else:
                sid = u.path.rsplit("/", 1)[1]
            out = s.checks.get(sid, {})
        elif u.path == "/match/default":
            out = {"responses": {"q": {"results": s.found}}} if s.found is not None else {"message": "changed"}
        elif u.path.endswith("/v1/security-events"):
            s.events += json.loads(raw)["events"]
            out = {"accepted": len(json.loads(raw)["events"])}
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    do_GET = do_POST = _do


class Base(Harness, unittest.TestCase):
    reference = True

    def setUp(self):
        self.clock = ManualClock()
        with mock.patch.dict(os.environ, {"UCP_DEV_LOOPBACK_TARGETS": "1"}):
            self.c = fresh_container(self.clock, reference_checks=self.reference)
        self.api, self.mail, self.secrets, self.svc = Api(self.c), self.c.channel, {}, Service()
        self.svc.clock = self.clock
        self.addCleanup(self.svc.server_close)
        self.addCleanup(self.svc.shutdown)
        _, self.t = Client(self.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        self.tenant, self.cl = self.t["tenant"], Client(self.api, self.t["tenant"])
        self.enroll("ada", self.t["admins"][0]["enrollment_code"], PW)
        self.sc = system_call(self.c.ctx_for(self.tenant), "test")

    def op(self, method, path, body=None, expect=200):
        s, out = self.api.handle(method, path, {"X-Platform-Key": "pk", "X-Operator": "sam"}, json.dumps(body).encode() if body is not None else b"")
        self.assertEqual(s, expect, out)
        return out

    def add(self, preset, values, change=None, **definition):
        p = next(p for p in self.op("GET", "/v1/platform/console")["templates"]["providers"] if p["preset"] == preset)
        d = {**copy.deepcopy(p["definition"]), **definition}
        doc = self.op("POST", "/v1/platform/integrations", {"kind": p["kind"], "name": p["name"], "definition": d, "values": values})
        self.op("POST", f"/v1/platform/integrations/{doc['uid']}/enable", {})
        return doc

    def ada(self):
        return self.admin_session("ada", "ada@acme.test")


class OtherSignIn(Base):
    def service(self, match=True, allow=True, issuer=None):
        doc = self.add("oidc", {"issuer_url": issuer or self.svc.url, "client_id": "c1", "client_secret": "shh"}, match_verified_email=match)
        self.assertEqual(doc["return_url"], f"{ORIGIN}/v1/auth/external/callback")
        if allow:
            self.cl.call("PUT", "/v1/sign-in-options", {"allowed": [doc["uid"]]}, token=self.ada(), expect=200)
        return doc["uid"]

    def get(self, url, cookie=""):
        s, _, h = self.api.handle_ex("GET", url, {"Cookie": cookie, "X-Device-Id": "d"})
        self.assertEqual(s, 302)
        return h["Location"], h.get("Set-Cookie", "").split(";")[0]

    def there_and_back(self, uid, start=None, cookie_of=None):
        """The browser's trip; returns what the console is told and the cookie."""
        where, cookie = start or self.get(f"/v1/auth/external/start?tenant={self.tenant}&provider={uid}")
        import urllib.request

        class Stop(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        try:
            urllib.request.build_opener(Stop).open(where)
        except urllib.error.HTTPError as e:
            back = e.headers["Location"]
        self.last = back[len(ORIGIN):]
        to, _ = self.get(self.last, cookie if cookie_of is None else cookie_of)
        return {k: v[0] for k, v in parse_qs(to.split("?", 1)[1]).items()}, cookie

    def finish(self, got, cookie, expect=200):
        s, out = self.api.handle("POST", "/v1/auth/external/finish", {"X-Tenant": self.tenant, "Cookie": cookie}, json.dumps({"code": got.get("code", "x")}).encode())
        self.assertEqual(s, expect, out)
        return out

    def test_a_verified_address_signs_in_with_one_factor(self):
        got, cookie = self.there_and_back(self.service())
        s = self.finish(got, cookie)
        self.assertEqual(s["aal"], "AAL1")
        _, me = self.cl.call("GET", "/v1/me", token=s["token"], expect=200)
        self.assertEqual((me["display_name"], [a.get("label") for a in me["authenticators"] if a["method"] == "EXTERNAL"]), ("Ada", ["Another sign-in service"]))
        self.assertNotIn("external_key", str(me))
        self.cl.call("GET", "/v1/directory", token=s["token"], expect=401)                        # administration still asks for more
        self.assertIn("connected to", self.mail.last_to("ada@acme.test")["body"])
        self.finish(got, cookie, expect=401)                                                      # the handover works once
        self.svc.user = {"sub": "g-1", "email": "changed@else.test", "email_verified": True}      # connected now: the address no longer matters
        self.assertIn("code", self.there_and_back(self.last_uid())[0])

    def last_uid(self):
        return self.c.external.available()[0]["uid"]

    def test_who_is_not_let_in(self):
        uid = self.service()
        for user in ({"sub": "x", "email": "ada@acme.test", "email_verified": False}, {"sub": "x", "email": "ada@acme.test"}, {"sub": "x", "email": "nobody@acme.test", "email_verified": True},
                     {"sub": "x", "email_verified": True}, {"sub": None, "email": "ada@acme.test", "email_verified": True}):
            self.svc.user = user
            got, cookie = self.there_and_back(uid)
            self.assertTrue("code" not in got and got["problem"], user)
        self.svc.user = {"sub": "x", "email": "bo@acme.test", "email_verified": True}
        self.c.identity.suspend(self.sc, self.t["admins"][1]["principal"], "TEST")
        self.assertNotIn("code", self.there_and_back(uid)[0])

    def test_tokens_that_must_be_refused(self):
        uid = self.service()
        now = lambda: self.clock.now() // 10**9                                                  # noqa: E731
        for token in ({"iss": "https://evil.example"}, {"aud": "other"}, {"aud": ["c1", "other"]}, {"exp": now() - 600}, {"iat": now() + 900}, {"nonce": "x"}, {"nonce": None}, {"exp": None}):
            self.svc.token = token
            self.assertIn("is not valid", self.there_and_back(uid)[0]["problem"], token)
        self.svc.token = {}
        for header in ({"alg": "none"}, {"alg": "HS256", "kid": "k1"}, {"alg": "RS256", "kid": "k9"}):
            self.svc.header = header
            self.assertIn("is not valid", self.there_and_back(uid)[0]["problem"], header)
        self.svc.header, self.svc.key = {"alg": "RS256", "kid": "k1"}, OTHER_KEY
        self.assertIn("is not valid", self.there_and_back(uid)[0]["problem"])
        self.svc.key = KEY
        self.assertIn("code", self.there_and_back(uid)[0])

    def test_another_browser_cannot_take_part(self):
        uid = self.service()
        for wrong in ("", "ucp_external=guess"):
            self.assertIn("another browser", self.there_and_back(uid, cookie_of=wrong)[0]["problem"])
        got, cookie = self.there_and_back(uid)
        self.assertIn("expired", {k: v[0] for k, v in parse_qs(self.get(self.last, cookie)[0].split("?", 1)[1]).items()}["problem"])     # the same answer again
        self.finish(got, "ucp_external=guess", expect=401)
        got, cookie = self.there_and_back(uid)
        self.clock.advance(61)
        self.finish(got, cookie, expect=401)
        start = self.get(f"/v1/auth/external/start?tenant={self.tenant}&provider={uid}")
        self.clock.advance(601)
        self.assertIn("expired", self.there_and_back(uid, start)[0]["problem"])

    def test_the_organization_decides(self):
        uid = self.service(allow=False)
        self.assertEqual(self.cl.call("GET", "/v1/auth/options", expect=200)[1], {"external": []})
        to, _ = self.get(f"/v1/auth/external/start?tenant={self.tenant}&provider={uid}")
        self.assertIn("problem=", to)
        self.cl.call("PUT", "/v1/sign-in-options", {"allowed": ["nope"]}, token=self.ada(), expect=400)
        self.cl.call("PUT", "/v1/sign-in-options", {"allowed": [uid]}, expect=401)
        self.cl.call("PUT", "/v1/sign-in-options", {"allowed": [uid]}, token=self.ada(), expect=200)
        self.assertEqual(len(self.cl.call("GET", "/v1/auth/options", expect=200)[1]["external"]), 1)
        self.op("POST", f"/v1/platform/integrations/{uid}/disable", {})
        self.assertEqual(self.cl.call("GET", "/v1/auth/options", expect=200)[1], {"external": []})

    def test_a_service_that_does_not_vouch_for_addresses(self):
        """Microsoft's way: a shared address, one issuer per directory, and an email anyone's administrator can set."""
        self.svc.issuer_shown = self.svc.url + "/{tenantid}/v2.0"
        self.svc.user = {"sub": "m-1", "tid": DIRECTORY, "iss": f"{self.svc.url}/{DIRECTORY}/v2.0", "email": "ada@acme.test", "email_verified": True}
        uid = self.service(match=False)
        self.assertIn("not connected", self.there_and_back(uid)[0]["problem"])
        # connecting needs the second factor the account already has
        weak = self.login("ada", "ada@acme.test", otp=False)
        self.cl.call("POST", "/v1/auth/external/link", {"provider": uid}, token=weak, expect=401)
        s, out, h = self.api.handle_ex("POST", "/v1/auth/external/link", {"X-Tenant": self.tenant, "Authorization": f"Bearer {self.ada()}"}, json.dumps({"provider": uid}).encode())
        self.assertEqual(s, 200, out)
        got, _ = self.there_and_back(uid, (out["url"], h["Set-Cookie"].split(";")[0]))
        self.assertIn("linked", got)
        self.assertIn("code", self.there_and_back(uid)[0])
        for wrong in ({"iss": f"{self.svc.url}/99999999-2222-3333-4444-555555555555/v2.0"}, {"tid": None}, {"tid": "../evil"}, {"iss": self.svc.issuer_shown}):
            self.svc.token = wrong
            self.assertNotIn("code", self.there_and_back(uid)[0], wrong)
        self.svc.token = {}
        # a sign-in reset ends the connection like every other way in
        self.c.recovery._issue(self.sc, self.c.identity.get(self.sc, self.t["admins"][0]["principal"]))
        self.assertIn("not connected", self.there_and_back(uid)[0]["problem"])

    def test_removing_a_connection(self):
        uid = self.service()
        got, cookie = self.there_and_back(uid)
        tok = self.finish(got, cookie)["token"]
        _, me = self.cl.call("GET", "/v1/me", token=tok, expect=200)
        a = next(a for a in me["authenticators"] if a["method"] == "EXTERNAL")["uid"]
        other = next(a for a in me["authenticators"] if a["method"] == "PASSWORD")["uid"]
        self.cl.call("POST", f"/v1/me/external/{other}/remove", {}, token=tok, expect=404)          # only connections
        self.cl.call("POST", f"/v1/me/external/{a}/remove", {}, token=tok, expect=200)

    def test_services_are_checked_when_saved(self):
        for values, more in (({"issuer_url": "http://sign.example"}, {}), ({"issuer_url": "https://sign.example/?x=1"}, {}), ({}, {"scopes": "email"}), ({}, {"match_verified_email": "yes"})):
            p = next(p for p in self.op("GET", "/v1/platform/console")["templates"]["providers"] if p["preset"] == "oidc")
            self.op("POST", "/v1/platform/integrations", {"kind": "SIGN_IN", "name": "x", "definition": {**p["definition"], **more}, "values": {"client_id": "c", **values}}, expect=400)
        good = self.add("oidc", {"issuer_url": self.svc.url, "client_id": "c", "client_secret": "s"})
        self.assertTrue(self.op("POST", f"/v1/platform/integrations/{good['uid']}/test", {})["ok"])


class Checks(Base):
    reference = False                                                                             # as a live server runs

    def customer(self):
        self.c.consent.publish_template(self.sc, "n", "1", [{"code": "identity_verification", "description": "check your ID"}], ["BIOMETRIC"], {"en": "We check your identity."}, ["EU-GDPR"],
                                        self.c.system(self.sc.ctx)["org"])
        self.c.registration.configure(self.sc, enabled=True, consent_template="n")
        r = self.c.registration.start(self.sc, "eve@mail.test", PW, "Eve", consents={"identity_verification": True})
        import re
        self.eve = self.c.registration.verify_email(self.sc, r["registration"], re.search(r"\d{6}", self.mail.last_to("eve@mail.test")["body"]).group(0))["principal"]
        return self.cl.call("POST", "/v1/auth/login", {"username": "eve@mail.test", "password": PW}, expect=200)[1]["token"]

    def test_a_live_server_never_uses_the_reference_checks(self):
        tok = self.customer()
        self.cl.call("POST", "/v1/me/identity-check", {}, token=tok, expect=409)
        _, case = self.cl.call("POST", "/v1/me/proofing", {}, token=tok, expect=201)
        for kind, payload in (("DOCUMENT", {"type": "PASSPORT", "mrz": []}), ("LIVENESS", {"liveness_score": 1, "face_match_score": 1})):
            self.cl.call("POST", f"/v1/me/proofing/{case['uid']}/evidence", {"type": kind, "payload": payload}, token=tok, expect=409)
        self.cl.call("POST", "/v1/screening", {"subject": self.eve}, token=self.ada(), expect=409)
        self.assertEqual(self.c.proofing.screenings.find(self.sc, "state", "CLEAR"), [])

    def identity(self):
        return self.add("stripe-identity", {"api_key": "rk", "webhook_secret": "wh"}, base_url=self.svc.url)

    def hook(self, doc, sid, secret="wh", expect=200):
        ts, body = str(int(time.time())), json.dumps({"type": "identity.verification_session.verified", "data": {"object": {"id": sid}}}).encode()
        sig = hmac.new(secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
        s, out = self.api.handle("POST", f"/v1/identity/webhooks/{doc['uid']}", {"Stripe-Signature": f"t={ts},v1={sig}"}, body)
        self.assertEqual(s, expect, out)

    def test_identity_check_on_the_service_page(self):
        doc, tok = self.identity(), self.customer()
        _, out = self.cl.call("POST", "/v1/me/identity-check", {}, token=tok, expect=201)
        self.assertEqual(out["url"], "https://check.example/vs_0")
        form = next(c[2] for c in self.svc.calls if c[0] == "POST")
        self.assertEqual((form["type"], form["options[document][require_matching_selfie]"], form["client_reference_id"]), ("document", "true", out["case"]))
        look = lambda: self.cl.call("GET", "/v1/me/identity-check", token=tok, expect=200)[1]      # noqa: E731
        self.assertEqual((look()["state"], look()["url"]), ("COLLECTING", "https://check.example/vs_0"))
        self.hook(doc, "vs_0", secret="wrong", expect=401)
        self.hook(doc, "vs_0")                                                                    # says "verified", but the service does not
        self.assertEqual(look()["state"], "COLLECTING")
        self.svc.checks["vs_0"].update(status="verified", verified_outputs={"first_name": "Eve", "last_name": "Stone", "dob": {"year": 1990, "month": 2, "day": 3}},
                                       last_verification_report={"document": {"issuing_country": "DE"}})
        self.hook(doc, "vs_0")
        self.hook(doc, "vs_0")
        p = self.c.identity.get(self.sc, self.eve)
        self.assertEqual([self.c.identity.attr(p, k) for k in ("identity_assurance", "legal_name", "birth_date", "nationality")], ["IAL2", "Eve Stone", "1990-02-03", "DE"])
        self.assertEqual(look()["state"], "DETERMINED")
        self.hook(doc, "vs_unknown")

    def test_an_identity_result_of_someone_else_or_without_a_name_does_not_count(self):
        doc, tok = self.identity(), self.customer()
        self.cl.call("POST", "/v1/me/identity-check", {}, token=tok, expect=201)
        self.svc.checks["vs_0"].update(status="verified", verified_outputs={"first_name": "M"}, client_reference_id="someone-else")
        self.hook(doc, "vs_0", expect=502)
        _, out = self.cl.call("POST", "/v1/me/identity-check", {}, token=tok, expect=201)
        self.svc.checks["vs_1"].update(status="verified")
        self.hook(doc, "vs_1")
        self.assertEqual(self.c.proofing.get(self.sc, out["case"])["state"], "FAILED")
        self.assertEqual(self.c.identity.attr(self.c.identity.get(self.sc, self.eve), "identity_assurance"), "IAL1")

    def screen(self, expect=201):
        return self.cl.call("POST", "/v1/screening", {"subject": self.eve}, token=self.ada(), expect=expect)[1]

    def test_screening(self):
        self.customer()
        self.add("opensanctions", {"api_key": "k", "threshold": "0.7"}, base_url=self.svc.url)
        self.assertEqual(self.screen()["state"], "CLEAR")
        _, path, body, headers = next(c for c in self.svc.calls if "/match/" in c[1])
        self.assertEqual((body["queries"]["q"]["properties"], headers["Authorization"], "threshold=0.7" in path), ({"name": ["Eve"]}, "ApiKey k", True))
        self.svc.found = [{"id": "NK-1", "caption": "Eve X", "score": 0.91, "match": True, "properties": {"topics": ["role.pep"]}}, {"id": "NK-2", "caption": "Eve Y", "score": 0.8, "match": True,
                          "properties": {"topics": ["role.pep", "sanction"]}}, {"id": "NK-3", "caption": "No", "score": 0.2, "match": False}]
        out = self.screen()
        self.assertEqual((out["state"], [(h["hit_ref"], h["list_type"]) for h in out["hits"]]), ("POTENTIAL_HIT", [("NK-1", "PEP"), ("NK-2", "SANCTIONS")]))
        n = len(self.c.proofing.screenings.find(self.sc, "state", "CLEAR"))
        self.svc.found = None                                                                     # the service changed its answer
        self.screen(expect=502)
        self.svc.found, self.svc.status = [], 500
        self.screen(expect=502)
        self.assertEqual(len(self.c.proofing.screenings.find(self.sc, "state", "CLEAR")), n)       # a failure is never "nobody found"


class Operator(Base):
    def test_monitoring(self):
        doc = self.op("POST", "/v1/platform/integrations", {"kind": "MONITORING", "name": "SIEM", "values": {"endpoint": self.svc.url, "token": "Bearer t", "min_severity": "MEDIUM"}})
        self.assertTrue(self.op("POST", f"/v1/platform/integrations/{doc['uid']}/test", {})["ok"])
        self.op("POST", f"/v1/platform/integrations/{doc['uid']}/enable", {})
        self.svc.events.clear()
        self.c.siem._on_authn_failure(self.sc.ctx, None, "x")                                     # LOW
        self.c.siem.record_rate_limit(self.sc.ctx, "ip_auth", True)                               # MEDIUM
        n = self.c.siem.pending()
        self.assertEqual(self.c.siem.flush(), n)
        self.assertEqual({e["severity"] for e in self.svc.events}, {"MEDIUM"})
        self.assertEqual(self.svc.calls[-1][3]["Authorization"], "Bearer t")
        for bad in ({"endpoint": "http://siem.example"}, {"min_severity": "ALL"}):
            self.op("POST", "/v1/platform/integrations", {"kind": "MONITORING", "name": "x", "values": {"endpoint": self.svc.url, "min_severity": "LOW", **bad}}, expect=400)

    def test_texts(self):
        put = lambda texts, expect=200: self.op("PUT", "/v1/platform/texts", texts, expect=expect)      # noqa: E731
        put({"password_reset": {"en": {"subject": "New password at Acme", "body": "Click: {link}"}, "nl": {"subject": "Nieuw wachtwoord", "body": "Klik: {link}"}}})
        self.c.recovery.start(self.sc, "ada@acme.test")
        m = self.mail.last_to("ada@acme.test")
        self.assertEqual((m["subject"], m["body"].startswith("Click: https://")), ("New password at Acme", True))
        self.assertEqual(self.c.notifications.render(self.sc, "password_reset", {"link": "L"}, ["nl"])[1:], ("Nieuw wachtwoord", "Klik: L"))
        for bad in ({"nope": {}}, {"password_reset": {"en": {"subject": "x", "body": "no link"}}}, {"password_reset": {"en": {"subject": "{link}", "body": "{link}"}}},
                    {"password_reset": {"en": {"subject": "x", "body": "{link.__class__.__init__.__globals__}"}}}, {"password_reset": {"en": {"subject": "x", "body": "{link} {code}"}}},
                    {"password_reset": {"en": {"subject": "x", "body": "{link} {"}}}, {"password_reset": {"en": {"subject": "a\nBcc: b", "body": "{link}"}}}, {"password_reset": {"en": {"subject": "", "body": "{link}"}}}):
            put(bad, 400)
        put({})
        self.assertEqual(self.c.notifications.render(self.sc, "password_reset", {"link": "L"}, ["en"])[1], "Reset your password")

    def test_name_and_limits(self):
        self.op("PUT", "/v1/platform/brand", {"name": "Kite ID", "support_url": "https://kite.example/help", "bot_check": None})
        self.assertEqual(self.api.handle("GET", "/v1/branding", {})[1], {"name": "Kite ID", "support_url": "https://kite.example/help", "bot_check": None})
        self.assertEqual(self.c.webauthn.product(), "Kite ID")
        for bad in ({"name": ""}, {"name": "<b>"}, {"name": "x", "support_url": "javascript:alert(1)"}):
            self.op("PUT", "/v1/platform/brand", bad, expect=400)
        self.op("PUT", "/v1/platform/rate-limits", {"ip_auth": {"per_minute": 1, "at_once": 12}})
        codes = [self.cl.call("POST", "/v1/auth/login", {"username": f"u{i}@x.test", "password": "wrong wrong"}, ip="198.51.100.7")[0] for i in range(14)]
        self.assertEqual(codes, [401] * 12 + [429] * 2)
        for bad in ({"ip_auth": {"per_minute": 1, "at_once": 1}}, {"ip_auth": {"per_minute": 0, "at_once": 100}}, {"x": {"per_minute": 1, "at_once": 100}}, {"ip_auth": 7}):
            self.op("PUT", "/v1/platform/rate-limits", bad, expect=400)

    def test_every_template_is_valid(self):
        for p in self.op("GET", "/v1/platform/console")["templates"]["providers"]:
            self.op("POST", "/v1/platform/integrations", {"kind": p["kind"], "name": p["name"], "definition": p["definition"], "values": {}})


if __name__ == "__main__":
    unittest.main()
