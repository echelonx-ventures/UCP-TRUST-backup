"""Guessing at passwords and codes is stopped without shutting the owner out, new passwords are checked against known leaks, and
public forms carry a bot check: the last two by services set up on screen."""
import hashlib
import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import parse_qsl

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402

from tests.harness import Client, Harness, totp_now, fresh_container  # noqa: E402

PW, LEAKED = "correct horse battery staple", "summer holiday 2019"


class Services(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.url, self.seen, self.down, self.garbage, self.used = f"http://127.0.0.1:{self.server_address[1]}", [], False, False, set()
        threading.Thread(target=self.serve_forever, daemon=True).start()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _do(self):
        s, raw = self.server, self.rfile.read(int(self.headers.get("Content-Length") or 0))
        s.seen.append((self.path, dict(parse_qsl(raw.decode()))))
        code, out = (503, b"down") if s.down else (200, b"")
        if code == 200 and self.path.startswith("/range/"):
            rows = ["0" * 34 + "A:3"]
            for pw in (LEAKED, "password"):
                x = hashlib.sha1(pw.encode()).hexdigest().upper()
                if x[:5] == self.path[-5:]:
                    rows.append(f"{x[5:]}:12")
            x = hashlib.sha1(b"a padded passphrase").hexdigest().upper()
            rows += [f"{x[5:]}:0"] if x[:5] == self.path[-5:] else []
            out = b"<html>login</html>" if s.garbage else "\r\n".join(rows).encode()
        elif code == 200 and "/api.js" in self.path:                       # the widget: a button that stands for solving it
            out = b"""window.turnstile = { n: 0, render(box, o) { const b = document.createElement('button'); b.type = 'button'; b.textContent = 'I am human';
              b.onclick = () => o.callback('human-' + Math.random()); box.append(b); return ++this.n; }, reset() {} };"""
        elif code == 200:
            form = s.seen[-1][1]
            ok = form.get("secret") == "sk" and form.get("response", "").startswith("human") and form["response"] not in s.used
            s.used.add(form.get("response"))
            out = json.dumps({"success": ok, "error-codes": [] if ok else ["invalid-input-response" if form.get("secret") == "sk" else "invalid-input-secret"]}).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)
    do_GET = do_POST = _do


class Base(Harness, unittest.TestCase):
    def setUp(self):
        self.clock = ManualClock()
        with mock.patch.dict(os.environ, {"UCP_DEV_LOOPBACK_TARGETS": "1", "UCP_RATE_LIMITS": json.dumps({"user_auth": [100, 1000], "ip_auth": [100, 1000]})}):
            self.c = fresh_container(self.clock)
        self.api, self.secrets, self.svc = Api(self.c), {}, Services()
        self.addCleanup(self.svc.server_close)
        self.addCleanup(self.svc.shutdown)
        _, self.t = Client(self.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        self.cl = Client(self.api, self.t["tenant"])
        self.sc = system_call(self.c.ctx_for(self.t["tenant"]), "test")

    def post(self, path, body, expect, device=None, token=None):
        h = {"X-Tenant": self.t["tenant"], **({"X-Device-Id": device} if device else {}), **({"Authorization": f"Bearer {token}"} if token else {})}
        s, out = self.api.handle("POST", path, h, json.dumps(body).encode())
        self.assertEqual(s, expect, out)
        return out

    def op(self, method, path, body=None, expect=200):
        s, out = self.api.handle(method, path, {"X-Platform-Key": "pk", "X-Operator": "sam"}, json.dumps(body).encode() if body is not None else b"")
        self.assertEqual(s, expect, out)
        return out

    def add(self, preset, values=None, change=lambda d: None, on=True):
        p = next(p for p in self.op("GET", "/v1/platform/console")["templates"]["providers"] if p["preset"] == preset)
        p["definition"]["base_url"] = self.svc.url
        change(p["definition"])
        doc = self.op("POST", "/v1/platform/integrations", {"kind": p["kind"], "name": p["name"], "definition": p["definition"], "values": values or {}})
        if on:
            self.op("POST", f"/v1/platform/integrations/{doc['uid']}/enable", {})
        return doc["uid"]

    def try_service(self, uid):
        return self.op("POST", f"/v1/platform/integrations/{uid}/test", {})


class Guessing(Base):
    def setUp(self):
        super().setUp()
        self.enroll("ada", self.t["admins"][0]["enrollment_code"], PW)

    def login(self, expect=200, password=PW, device=None, **more):
        return self.post("/v1/auth/login", {"username": "ada@acme.test", "password": password, **more}, expect, device)

    def totp(self):
        self.clock.advance(30)
        return totp_now(self.secrets["ada"]["totp"], self.clock)

    def attack(self, n=8, **kw):
        for _ in range(n):
            self.login(401, password="guess guess guess", **kw)

    def test_a_stranger_cannot_shut_the_owner_out(self):
        s = self.login(device="web-mine")
        self.attack(device="web-other")
        self.assertIn("temporarily locked", self.login(401)["error"]["message"])                       # guessing is stopped, right password or not
        self.login(401, device="web-other")
        self.cl.call("GET", "/v1/me", token=s["token"], expect=200)                                    # work goes on
        self.login(device="web-mine")
        self.cl.call("GET", "/v1/me", token=s["token"], expect=200)

    def test_a_known_browser_is_limited_too_and_the_others_are_not(self):
        self.login(device="web-1"), self.login(device="web-2")
        self.attack(5, device="web-1")
        self.login(401, device="web-1")
        self.login(device="web-2")

    def test_the_stop_ends_by_itself_and_with_a_password_reset(self):
        self.attack(5)
        self.login(401)
        self.clock.advance(15 * 60 + 1)
        self.login()
        self.attack(5)
        self.c.authn.reopen(self.sc, self.t["admins"][0]["principal"])
        self.login()

    def test_the_password_alone_never_buys_more_guesses_at_the_code(self):
        for _ in range(5):                                                                             # signs in again after every guess
            self.post("/v1/auth/step-up/totp", {"code": "000000"}, 401, token=self.login()["token"])
        s = self.login()                                                                               # the password still works
        self.assertIn("temporarily locked", self.post("/v1/auth/step-up/totp", {"code": self.totp()}, 401, token=s["token"])["error"]["message"])
        self.login(401, totp=self.totp())
        self.clock.advance(15 * 60)
        self.assertEqual(self.login(totp=self.totp())["aal"], "AAL2")

    def test_a_correct_code_forgets_the_wrong_ones(self):
        for _ in range(3):
            tok = self.login()["token"]
            for _ in range(4):
                self.post("/v1/auth/step-up/totp", {"code": "000000"}, 401, token=tok)
            self.post("/v1/auth/step-up/totp", {"code": self.totp()}, 200, token=tok)

    def test_an_account_locked_by_the_previous_release_opens(self):
        uid = self.t["admins"][0]["principal"]
        d, v = self.c.identity.principals.get(self.sc, uid)
        self.c.identity.principals.update(self.sc, uid, v, {**d, "state": "LOCKED", "lockout_until": self.clock.now() + 10**12}, "test", {})
        self.login()
        self.assertEqual(self.c.identity.get(self.sc, uid)["state"], "ACTIVE")

    def test_strangers_do_not_use_up_the_owners_attempts_per_username(self):
        self.login(device="web-mine")
        self.c.rate_limits["user_auth"] = (0.001, 10)
        got = [self.api.handle("POST", "/v1/auth/login", {"X-Tenant": self.t["tenant"], "X-Device-Id": f"web-{i}"},
                               json.dumps({"username": "ada@acme.test", "password": "guess guess guess"}).encode())[0] for i in range(12)]
        self.assertEqual(got[-1], 429)
        self.login(device="web-mine")


class LeakedPasswords(Base):
    def choose(self, password, expect):
        return self.post("/v1/auth/enroll/password", {"enrollment_code": self.t["admins"][0]["enrollment_code"], "password": password}, expect)

    def test_a_leaked_password_is_refused_and_never_sent(self):
        self.add("pwned-passwords")
        self.assertIn("data leak", self.choose(LEAKED, 400)["error"]["message"])
        self.assertEqual([len(p) for p, _ in self.svc.seen], [len("/range/") + 5])
        self.choose(PW, 201)                                                                           # the code was not used up

    def test_padding_is_not_a_leak(self):
        self.add("pwned-passwords")
        self.choose("a padded passphrase", 201)

    def test_an_invalid_code_causes_no_calls(self):
        self.add("pwned-passwords")
        self.post("/v1/auth/enroll/password", {"enrollment_code": "nonsense", "password": LEAKED}, 401)
        self.assertEqual(self.svc.seen, [])

    def test_an_outage_does_not_stop_people(self):
        uid = self.add("pwned-passwords")
        self.svc.down = True
        self.assertFalse(self.try_service(uid)["ok"])
        self.choose(LEAKED, 201)
        self.assertIn('ucp_leaked_password_checks_total{result="unavailable"}', self.c.metrics.render())

    def test_the_test_button(self):
        uid = self.add("pwned-passwords")
        self.assertTrue(self.try_service(uid)["ok"])
        self.svc.garbage = True
        self.assertFalse(self.try_service(uid)["ok"])

    def test_a_description_that_would_send_the_whole_hash_is_refused(self):
        for bad in (40, 3, True, "5"):
            with self.assertRaises(AssertionError) as e:
                self.add("pwned-passwords", change=lambda d, bad=bad: d.update(prefix_length=bad))
            self.assertIn("prefix_length", str(e.exception))


class BotCheck(Base):
    KEYS = {"site_key": "pk-1", "secret_key": "sk", "registration": "yes"}

    def reset(self, token, expect):
        return self.post("/v1/auth/password-reset", {"email": "ada@acme.test", **({"bot_token": token} if token else {})}, expect)

    def test_forms_need_a_token_that_works_once(self):
        self.reset(None, 202)                                                                          # nothing set up: nothing asked
        self.add("turnstile", self.KEYS)
        self.assertIn("not a robot", self.reset(None, 400)["error"]["message"])
        self.reset("bot", 400)
        self.reset("human-1", 202)
        self.reset("human-1", 400)
        self.post("/v1/auth/find-organization", {"email": "ada@acme.test"}, 400)
        self.post("/v1/auth/find-organization", {"email": "ada@acme.test", "bot_token": "human-2"}, 202)
        self.c.registration.configure(self.sc, enabled=True)
        person = {"email": "eve@mail.test", "password": PW, "display_name": "Eve"}
        self.post("/v1/registrations", person, 400)
        self.post("/v1/registrations", {**person, "bot_token": "human-3"}, 202)

    def test_registration_can_be_left_out(self):
        self.add("hcaptcha", {**self.KEYS, "registration": "no"})
        self.c.registration.configure(self.sc, enabled=True)
        self.post("/v1/registrations", {"email": "eve@mail.test", "password": PW, "display_name": "Eve"}, 202)
        self.reset(None, 400)

    def test_an_outage_is_not_a_way_in(self):
        self.add("turnstile", self.KEYS)
        self.svc.down = True
        self.reset("human-1", 503)

    def test_the_test_button_finds_a_wrong_secret(self):
        uid = self.add("recaptcha", self.KEYS)
        self.assertTrue(self.try_service(uid)["ok"])
        uid = self.add("recaptcha", {**self.KEYS, "secret_key": "other"})
        self.assertIn("secret", self.try_service(uid)["message"])

    def test_only_the_page_may_load_it_and_the_secret_stays_here(self):
        plain = self.api.handle_ex("GET", "/ui/", {})[2]["Content-Security-Policy"]
        self.assertNotIn("frame-src", plain)
        self.add("turnstile", self.KEYS)
        csp = self.api.handle_ex("GET", "/ui/", {})[2]["Content-Security-Policy"]
        self.assertIn("script-src 'self' https://challenges.cloudflare.com;", csp)
        self.assertIn("frame-src https://challenges.cloudflare.com", csp)
        self.assertEqual(self.api.handle_ex("GET", "/ui/app.js", {})[2]["Content-Security-Policy"], plain)
        b = self.api.handle("GET", "/v1/branding", {})[1]["bot_check"]
        self.assertEqual((b["site_key"], b["global"]), ("pk-1", "turnstile"))
        self.assertNotIn("sk", json.dumps(b).replace("robot", ""))

    def test_a_description_cannot_loosen_the_page(self):
        for change in (lambda d: d["widget"].update(sources=["https://x.example; script-src *"]), lambda d: d["widget"].update(sources=["*"]),
                       lambda d: d["widget"].update(script="http://x.example/a.js"), lambda d: d["widget"].update(site_key="{secret_key}"),
                       lambda d: d["widget"].update(**{"global": "alert(1)"})):
            with self.assertRaises(AssertionError):
                self.add("turnstile", self.KEYS, change=change)


if __name__ == "__main__":
    unittest.main()
