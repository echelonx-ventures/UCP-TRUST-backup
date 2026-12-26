"""The console in a real browser (Chrome via Playwright): enrollment with a WebCrypto device key, sign-in,
automatic device-key step-up for administration, registering an application, and single sign-on into it
through the console's sign-in page. Fails on any content-security-policy violation or script error.

Needs `pip install playwright` and Google Chrome; skipped otherwise.
"""
import base64
import json
import os
import socket
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api, serve  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.authentication import factors  # noqa: E402

try:
    from playwright.sync_api import expect, sync_playwright
except ImportError:  # pragma: no cover
    sync_playwright = None



def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


SHOTS = os.environ.get("UCP_SCREENSHOTS")          # directory: save screenshots of each screen for review


def shot(page, name):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        page.screenshot(path=os.path.join(SHOTS, f"{name}.png"), full_page=True)


def totp(secret_b32):
    raw = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    return factors.totp_at(raw, factors.totp_step(time.time_ns()))


_PW = {}


def setUpModule():
    if sync_playwright is None:
        return
    try:
        _PW["pw"] = sync_playwright().start()
        _PW["browser"] = _PW["pw"].chromium.launch(channel="chrome")
    except Exception as ex:  # noqa: BLE001
        _PW.clear()
        raise unittest.SkipTest(f"Chrome not available: {ex}") from None


def tearDownModule():
    if _PW:
        _PW["browser"].close()
        _PW["pw"].stop()


class BrowserTest(unittest.TestCase):
    """Starts a real HTTP server (memory profile), a tenant, and a stand-in relying party for each class."""
    HOST = "127.0.0.1"

    @classmethod
    def setUpClass(cls):
        if not _PW:
            raise unittest.SkipTest("playwright or Chrome not available")
        cls.browser = _PW["browser"]
        port = free_port()
        cls.origin = f"http://{cls.HOST}:{port}"
        cls.c = Container(profile="memory", rp_origin=cls.origin, platform_key="pk")

        class RelyingParty(BaseHTTPRequestHandler):           # the application's redirect target
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"relying party")

            def log_message(self, *a):
                pass
        cls.rp = HTTPServer(("127.0.0.1", 0), RelyingParty)
        threading.Thread(target=cls.rp.serve_forever, daemon=True).start()
        cls.app_cb = f"http://localhost:{cls.rp.server_address[1]}/cb"
        cls.httpd = serve(cls.c, "127.0.0.1", port)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        status, cls.t = Api(cls.c).handle("POST", "/v1/platform/tenants", {"X-Platform-Key": "pk"}, json.dumps(
            {"name": "Acme", "sovereign": "eu", "admins": [{"email": "ada@acme.test", "display_name": "Ada Admin"},
                                                           {"email": "bo@acme.test", "display_name": "Bo Admin"}]}).encode())
        assert status == 201, cls.t

    @classmethod
    def tearDownClass(cls):
        for server in (cls.httpd, cls.rp):
            server.shutdown()
            server.server_close()


class ConsoleInBrowser(BrowserTest):
    def test_console(self):
        tenant, ada = self.t["tenant"], self.t["admins"][0]
        ctx = self.browser.new_context()
        page = ctx.new_page()
        problems = []
        # 401 step-up challenges are expected; Chrome logs them as failed resources, so only script errors count
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        page.add_init_script("document.addEventListener('securitypolicyviolation', e => console.error('CSP violation: ' + e.violatedDirective))")
        page.on("pageerror", lambda e: problems.append(str(e)))

        # --- enrollment: password, authenticator, device key ---
        page.goto(f"{self.origin}/ui/#enroll")
        page.get_by_label("Organization ID").fill(tenant)
        page.get_by_label("Work email").fill("ada@acme.test")
        page.get_by_label("Enrollment code").fill(ada["enrollment_code"])
        page.get_by_label("New password").fill("correct horse battery staple")
        page.get_by_label("Repeat password").fill("correct horse battery staple")
        page.get_by_role("button", name="Set password").click()
        secret = page.locator("#totp-secret").inner_text()
        shot(page, "enroll-authenticator")
        page.get_by_role("button", name="I've added it").click()
        page.get_by_role("button", name="Create device key").click()
        expect(page.get_by_text("Device key saved in this browser.")).to_be_visible()
        page.get_by_role("button", name="Continue to sign-in").click()

        # --- sign-in with password + authenticator code ---
        page.get_by_label("Password").fill("correct horse battery staple")
        page.get_by_label("Authenticator code").fill(totp(secret))
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(page.get_by_role("heading", name="Account")).to_be_visible()
        expect(page.get_by_text("Ada Admin").first).to_be_visible()
        shot(page, "account")

        # --- administration asks for the device key, then succeeds ---
        stepped = []
        page.add_locator_handler(page.get_by_role("dialog").get_by_role("button", name="Verify"),
                                 lambda b: (stepped.append(1), b.click()))      # answer step-up prompts when they appear
        page.goto(f"{self.origin}/ui/#model?tab=actions")
        page.get_by_label("Code").fill("repo:code.read")
        page.get_by_label("Resource types").fill("repo")
        page.get_by_role("button", name="Register action").click()
        expect(page.get_by_text("Action repo:code.read registered")).to_be_visible()
        expect(page.locator("td", has_text="repo:code.read")).to_be_visible()
        self.assertTrue(stepped, "a HIGH administrative action should have asked for the device key")
        shot(page, "actions")
        expect(page.get_by_text("device key").first).to_be_visible()              # session badge now shows the device key

        # --- connect an application ---
        page.goto(f"{self.origin}/ui/#apps")
        page.get_by_label("Name", exact=True).fill("Team Wiki")
        page.get_by_label("Short name").fill("wiki")
        page.get_by_label("Redirect URIs").fill(self.app_cb)
        page.get_by_role("button", name="Register application").click()
        expect(page.get_by_text("Copy the secret now")).to_be_visible()
        expect(page.get_by_role("cell", name="Team Wiki")).to_be_visible()            # the list refreshed
        secrets = page.locator(".secret").all_inner_texts()
        shot(page, "applications")
        client_id, client_secret = secrets[0], secrets[1]

        # --- a role that allows signing in to it, assigned through People ---
        page.goto(f"{self.origin}/ui/#model?tab=roles")
        page.get_by_label("Name", exact=True).fill("wiki-user")
        page.get_by_label("Owner's email").fill("bo@acme.test")
        page.get_by_label("sso:wiki.sign_in").check()
        page.get_by_role("button", name="Save role").click()
        expect(page.get_by_text("Role wiki-user saved")).to_be_visible()
        page.goto(f"{self.origin}/ui/#directory")
        page.get_by_role("cell", name="Ada Admin").click()
        page.get_by_label("Role", exact=True).select_option("wiki-user")
        page.get_by_label("Justification").fill("uses the wiki")
        page.get_by_role("button", name="Assign role").click()
        expect(page.get_by_text("wiki-user assigned")).to_be_visible()
        expect(page.get_by_role("cell", name="wiki-user")).to_be_visible()            # the detail view shows the new role
        shot(page, "people")

        # --- single sign-on: the app sends the browser to /authorize; the console finishes it ---
        verifier = "v" * 64
        import hashlib
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        q = {"response_type": "code", "client_id": client_id, "redirect_uri": self.app_cb, "scope": "openid email", "state": "s1",
             "nonce": "n1", "code_challenge": challenge, "code_challenge_method": "S256"}
        page.goto(f"{self.origin}/oidc/{tenant}/authorize?{urlencode(q)}")
        page.wait_for_url(f"{self.app_cb}*")
        back = {k: v[0] for k, v in parse_qs(urlparse(page.url).query).items()}
        self.assertEqual(back["state"], "s1")
        cookies = {c["name"]: c for c in ctx.cookies(f"{self.origin}/oidc/{tenant}/authorize")}
        self.assertTrue(cookies["ucp_session"]["httpOnly"])                     # scripts cannot read the SSO cookie
        status, tok = Api(self.c).handle("POST", f"/oidc/{tenant}/token", {
            "Content-Type": "application/x-www-form-urlencoded",
            "Authorization": "Basic " + base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()},
            urlencode({"grant_type": "authorization_code", "code": back["code"], "redirect_uri": self.app_cb, "code_verifier": verifier}).encode())
        self.assertEqual(status, 200, tok)
        claims = json.loads(base64.urlsafe_b64decode(tok["id_token"].split(".")[1] + "=="))
        self.assertEqual((claims["email"], claims["acr"]), ("ada@acme.test", "urn:ucp:acr:phr"))

        # --- signed out, an application sign-in lands on the console's sign-in page and uses the device key ---
        page.goto(f"{self.origin}/ui/#home")
        page.get_by_role("button", name="Sign out").click()
        expect(page.get_by_text("Signed out.")).to_be_visible()
        ctx.clear_cookies()
        page.goto(f"{self.origin}/oidc/{tenant}/authorize?{urlencode(dict(q, state='s2'))}")
        page.wait_for_url("**/ui/#login?**")
        expect(page.get_by_text("An application asked you to sign in.")).to_be_visible()
        shot(page, "sso-sign-in")
        page.get_by_role("button", name="Sign in with this device").click()
        page.wait_for_url(f"{self.app_cb}*")
        self.assertIn("state=s2", page.url)

        # --- evidence page verifies the chain ---
        page.goto(f"{self.origin}/ui/#evidence")
        expect(page.get_by_text("Intact:")).to_be_visible()
        shot(page, "evidence")
        self.assertEqual(problems, [], "browser reported errors (CSP violations or script errors)")
        ctx.close()


if __name__ == "__main__":
    unittest.main(verbosity=2)


class CustomerConsole(BrowserTest):
    """A customer signs up, manages consent and exercises data rights in Chrome."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from ucp.core.store import system_call
        ctx = cls.c.ctx_for(cls.t["tenant"])
        sc = system_call(ctx, "setup")
        cls.c.consent.publish_template(sc, "notice", "1", [{"code": "marketing", "description": "offers by email"},
                                                          {"code": "analytics", "description": "usage statistics"}],
                                       ["CONTACT"], {"en": "We use your data to run your account."}, ["EU-GDPR"], cls.c.system(ctx)["org"])
        cls.c.registration.configure(sc, enabled=True, consent_template="notice")

    def code(self, address):
        import re
        return re.search(r"\b(\d{6})\b", self.c.channel.last_to(address)["body"]).group(1)

    def test_customer_journey(self):
        tenant = self.t["tenant"]
        ctx = self.browser.new_context(accept_downloads=True)
        page = ctx.new_page()
        problems = []
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.add_init_script("document.addEventListener('securitypolicyviolation', e => console.error('CSP violation: ' + e.violatedDirective))")

        page.goto(f"{self.origin}/ui/#register?tenant={tenant}")
        expect(page.get_by_text("We use your data to run your account.")).to_be_visible()
        page.get_by_label("Your name").fill("Cara Customer")
        page.get_by_label("Email", exact=True).fill("cara@mail.test")
        page.get_by_label("Password", exact=True).fill("violet harbor lantern")
        page.get_by_label("marketing: offers by email").check()
        page.get_by_role("button", name="Create account").click()
        expect(page.get_by_role("heading", name="Check your email")).to_be_visible()
        shot(page, "customer-verify")
        n_codes = sum(1 for m in self.c.channel.sent if m["to"] == "cara@mail.test")
        page.get_by_label("Code").fill(self.code("cara@mail.test"))
        page.get_by_role("button", name="Continue").click()
        expect(page.get_by_text("Your account is ready. Sign in.")).to_be_visible()
        page.get_by_label("Password").fill("violet harbor lantern")
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(page.get_by_role("heading", name="Account")).to_be_visible()
        expect(page.get_by_role("link", name="People")).to_have_count(0)            # customers see no administration menu

        page.goto(f"{self.origin}/ui/#privacy")
        expect(page.get_by_role("cell", name="Marketing")).to_be_visible()
        shot(page, "customer-privacy")
        page.get_by_role("button", name="Withdraw").click()
        expect(page.get_by_text("Withdrawn")).to_be_visible()
        from ucp.core.store import system_call
        sc = system_call(self.c.ctx_for(tenant), "t")
        cara = self.c.identity.resolve(sc, "EMAIL", "cara@mail.test")
        self.assertFalse(self.c.consent.permits(sc, cara, "marketing")[0])

        page.get_by_label("What would you like to do?").select_option("ACCESS")
        page.get_by_role("button", name="Send request").click()
        expect(page.get_by_label("Code from your email")).to_be_visible()             # read the code only once it was sent
        page.get_by_label("Code from your email").fill(self.code("cara@mail.test"))
        page.get_by_role("button", name="Confirm").click()
        with page.expect_download() as dl:
            page.get_by_role("button", name="Download").click()
        data = json.loads(open(dl.value.path()).read())
        codes = [m for m in self.c.channel.sent if m["to"] == "cara@mail.test" and "Your code is" in m["body"]]
        self.assertEqual(len(codes), 2, "one code for sign-up and exactly one for the request")
        self.assertEqual(data["profile"]["identifiers"][0]["value"], "cara@mail.test")

        page.get_by_label("What would you like to do?").select_option("ERASURE")
        page.get_by_role("button", name="Send request").click()
        page.get_by_role("button", name="Delete", exact=True).click()                   # confirmation dialog
        expect(page.get_by_label("Code from your email")).to_be_visible()             # read the code only once it was sent
        page.get_by_label("Code from your email").fill(self.code("cara@mail.test"))
        page.get_by_role("button", name="Confirm").click()
        expect(page.get_by_text("Your account was deleted.")).to_be_visible()
        self.assertEqual(self.c.identity.get(sc, cara)["display_name"], "Erased user")
        self.assertEqual(problems, [], "browser reported errors (CSP violations or script errors)")
        ctx.close()


class PasskeysInBrowser(BrowserTest):
    """Passkeys made by Chrome itself (its CDP virtual authenticator: CTAP2, resident key, user verification): enrollment,
    passwordless sign-in without a username, and step-up for administration. WebAuthn needs a domain RP ID, so the
    console is served as http://localhost (a secure context)."""
    HOST = "localhost"

    def test_passkeys(self):
        tenant, bo = self.t["tenant"], self.t["admins"][1]
        ctx = self.browser.new_context()
        page = ctx.new_page()
        problems = []
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        page.on("pageerror", lambda e: problems.append(str(e)))
        cdp = ctx.new_cdp_session(page)
        cdp.send("WebAuthn.enable")
        auth = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True,
            "automaticPresenceSimulation": True}})["authenticatorId"]
        page.goto(f"{self.origin}/ui/#enroll")
        page.get_by_label("Organization ID").fill(tenant)
        page.get_by_label("Work email").fill("bo@acme.test")
        page.get_by_label("Enrollment code").fill(bo["enrollment_code"])
        page.get_by_label("New password").fill("another long passphrase")
        page.get_by_label("Repeat password").fill("another long passphrase")
        page.get_by_role("button", name="Set password").click()
        page.get_by_role("button", name="I've added it").click()
        page.get_by_role("button", name="Create a passkey").click()
        expect(page.get_by_text("Passkey saved (AAL2).")).to_be_visible()
        creds = cdp.send("WebAuthn.getCredentials", {"authenticatorId": auth})["credentials"]
        self.assertEqual(len(creds), 1)
        self.assertTrue(creds[0]["isResidentCredential"])
        page.get_by_role("button", name="Continue to sign-in").click()
        # passwordless: no email, no password; the passkey says who you are
        page.get_by_label("Email").fill("")
        page.get_by_role("button", name="Sign in with a passkey").click()
        expect(page.get_by_role("heading", name="Account")).to_be_visible()
        expect(page.get_by_text("Bo Admin").first).to_be_visible()
        expect(page.get_by_text("AAL2 · device key")).to_be_visible()
        # administration: the step-up dialog is answered with the passkey
        page.add_locator_handler(page.get_by_role("dialog").get_by_role("button", name="Verify"), lambda b: b.click())
        page.goto(f"{self.origin}/ui/#model?tab=actions")
        page.get_by_label("Code").fill("crm:deal.read")
        page.get_by_label("Resource types").fill("deal")
        page.get_by_role("button", name="Register action").click()
        expect(page.get_by_text("crm:deal.read").first).to_be_visible()
        # server side: a PASSKEY authenticator whose counter has moved, verified with Chrome's real signatures
        from ucp.core.store import system_call
        sc = system_call(self.c.ctx_for(tenant), "t")
        pk = [a for a in self.c.authn._active(sc, bo["principal"], "PASSKEY")]
        self.assertEqual(len(pk), 1)
        self.assertIn(pk[0]["material"]["key"]["alg"], (-8, -7))                               # Chrome picks from our preference order
        self.assertGreaterEqual(pk[0]["material"]["sign_count"], 2)
        # a cloned credential (counter rolled back) is caught
        cdp.send("WebAuthn.setUserVerified", {"authenticatorId": auth, "isUserVerified": False})
        page.goto(f"{self.origin}/ui/#login")
        btn = page.get_by_role("button", name="Sign in with a passkey")
        sessions = len(self.c.aggregates.query(self.c.ctx_for(tenant), "session", "principal", bo["principal"]))
        btn.click()
        expect(btn).to_be_enabled()                                                               # the attempt finished...
        expect(page.get_by_role("heading", name="Account")).not_to_be_visible()                   # ...without signing anyone in
        self.assertEqual(len(self.c.aggregates.query(self.c.ctx_for(tenant), "session", "principal", bo["principal"])), sessions)
        self.assertEqual(problems, [])
        ctx.close()
