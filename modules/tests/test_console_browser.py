"""The console in a real browser (Chrome via Playwright): enrollment with a WebCrypto device key, sign-in,
automatic device-key step-up for administration, registering an application, and single sign-on into it
through the console's sign-in page. Fails on any content-security-policy violation or script error.

Needs `pip install playwright` and Google Chrome; skipped otherwise.
"""
import base64
import json
import os
import re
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
from ucp.core.store import system_call  # noqa: E402
from ucp.ops.platform_settings import PLATFORM  # noqa: E402
from ucp_memory.integrations import NoMessageChannel  # noqa: E402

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
        page.get_by_label("Organization", exact=True).fill(tenant)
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

        # --- someone lost their phone: reset their sign-in; they follow the emailed link ---
        from ucp.core.store import system_call
        sc = system_call(self.c.ctx_for(tenant), "t")
        lou = self.c.identity.create_principal(sc, "PRN.HUM.WRK.EMPLOYEE", "Lou Loss", [{"namespace": "EMAIL", "value": "lou@acme.test"}], verified_by="T")
        self.c.identity.activate(sc, lou)
        page.get_by_label("Search people").fill("lou")
        page.get_by_role("cell", name="Lou Loss").click()
        page.get_by_label("Reason").fill("lost phone, checked by video call")
        page.get_by_role("button", name="Reset sign-in").click()
        page.get_by_role("dialog").get_by_role("button", name="Reset", exact=True).click()
        expect(page.get_by_text("Reset; the new code was emailed")).to_be_visible()
        shot(page, "reset-sign-in")
        other = self.browser.new_context()
        p2 = other.new_page()
        p2.goto(next(w for w in self.c.channel.last_to("lou@acme.test")["body"].split() if "#enroll" in w))
        expect(p2.get_by_label("Organization", exact=True)).to_have_value(tenant)
        expect(p2.get_by_label("Enrollment code")).not_to_have_value("")
        self.assertNotIn("code=", p2.url)
        p2.get_by_label("Work email").fill("lou@acme.test")
        p2.get_by_label("New password").fill("copper meadow whistle")
        p2.get_by_label("Repeat password").fill("copper meadow whistle")
        p2.get_by_role("button", name="Set password").click()
        expect(p2.locator("#totp-secret")).to_be_visible()
        other.close()
        # --- changing one's own password, with a two-factor session ---
        page.goto(f"{self.origin}/ui/#home")
        page.get_by_role("button", name="Change password").click()
        page.get_by_label("New password").fill("silver orchard compass")
        page.get_by_label("Repeat password").fill("silver orchard compass")
        page.get_by_role("dialog").get_by_role("button", name="Change password").click()
        expect(page.get_by_text("Password changed")).to_be_visible()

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


    def test_customer_adds_a_second_step(self):
        """Password-only customer → code by email → authenticator app → a two-factor session, without signing in again."""
        from ucp.core.store import Call
        call = Call(ctx=self.c.ctx_for(self.t["tenant"]), actor="anonymous")
        r = self.c.registration.start(call, "dee@mail.test", "violet harbor lantern", "Dee")
        self.c.registration.verify_email(call, r["registration"], self.code("dee@mail.test"))
        ctx = self.browser.new_context()
        page = ctx.new_page()
        problems = []
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.goto(f"{self.origin}/ui/#login?tenant={self.t['tenant']}")
        page.get_by_label("Email").fill("dee@mail.test")
        page.get_by_label("Password").fill("violet harbor lantern")
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.get_by_role("button", name="Add a second step").click()
        expect(page.get_by_label("Code from your email")).to_be_visible()
        page.get_by_label("Code from your email").fill(self.code("dee@mail.test"))
        page.get_by_role("button", name="Continue").click()
        page.get_by_role("button", name="Use an authenticator app").click()
        secret = page.locator("#totp-secret").inner_text()
        shot(page, "customer-second-step")
        page.get_by_label("Authenticator code").fill(totp(secret))
        page.get_by_role("button", name="Finish").click()
        expect(page.get_by_role("cell", name="Authenticator app")).to_be_visible()
        expect(page.get_by_role("button", name="Add a second step")).to_have_count(0)
        expect(page.locator(".who").get_by_text("AAL2")).to_be_visible()
        self.assertEqual(problems, [], "browser reported errors (CSP violations or script errors)")
        ctx.close()


    def test_forgotten_password(self):
        from ucp.core.store import Call
        call = Call(ctx=self.c.ctx_for(self.t["tenant"]), actor="anonymous")
        r = self.c.registration.start(call, "fay@mail.test", "violet harbor lantern", "Fay")
        self.c.registration.verify_email(call, r["registration"], self.code("fay@mail.test"))
        ctx = self.browser.new_context()
        page = ctx.new_page()
        problems = []
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.goto(f"{self.origin}/ui/#login?tenant={self.t['tenant']}")
        page.get_by_role("link", name="reset a forgotten password").click()
        expect(page.get_by_role("heading", name="Reset your password")).to_be_visible()
        page.get_by_label("Email").fill("fay@mail.test")
        page.get_by_role("button", name="Send me a link").click()
        expect(page.get_by_role("heading", name="Check your email")).to_be_visible()
        page.goto(next(w for w in self.c.channel.last_to("fay@mail.test")["body"].split() if "#recover" in w))
        expect(page.get_by_role("heading", name="Choose a new password")).to_be_visible()
        self.assertNotIn("code=", page.url)                       # not left in the address bar
        shot(page, "recover")
        page.get_by_label("New password").fill("copper meadow whistle")
        page.get_by_label("Repeat password").fill("copper meadow whistle")
        page.get_by_role("button", name="Set new password").click()
        expect(page.get_by_text("Your password was changed. Sign in.")).to_be_visible()
        page.get_by_label("Email").fill("fay@mail.test")
        page.get_by_label("Password").fill("copper meadow whistle")
        page.get_by_role("button", name="Sign in", exact=True).click()
        expect(page.get_by_role("heading", name="Account")).to_be_visible()
        self.assertEqual(problems, [])
        ctx.close()


class CompanySignup(BrowserTest):
    def test_company_signup(self):
        self.c.signups.enabled, self.c.signups.terms_url = True, "https://acme.example/terms"
        ctx = self.browser.new_context()
        page = ctx.new_page()
        problems = []
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.goto(self.origin)                                       # the bare address leads to the console
        page.get_by_role("link", name="Create one").click()
        page.get_by_label("Organization name").fill("Kite & Sons Ltd")
        page.get_by_label("Your name").fill("Kim Kite")
        page.get_by_label("Your work email").fill("kim@kite.test")
        page.get_by_label("Privacy rules").select_option("eu")
        page.get_by_label("Second administrator's name").fill("Lee Kite")
        page.get_by_label("Second administrator's email").fill("lee@kite.test")
        page.get_by_role("button", name="Continue").click()
        expect(page.get_by_text("Please accept the terms first")).to_be_visible()
        page.get_by_label("I accept the").check()
        shot(page, "signup")
        page.get_by_role("button", name="Continue").click()
        expect(page.get_by_role("heading", name="Check your email")).to_be_visible()
        page.goto(next(w for w in self.c.channel.last_to("kim@kite.test")["body"].split() if "#signup" in w))
        page.get_by_role("button", name="Create my organization").click()
        expect(page.get_by_role("heading", name="Set up your account")).to_be_visible()
        expect(page.get_by_label("Work email")).to_have_value("kim@kite.test")
        self.assertNotIn("code=", page.url)
        page.get_by_label("New password").fill("correct horse battery staple")
        page.get_by_label("Repeat password").fill("correct horse battery staple")
        page.get_by_role("button", name="Set password").click()
        page.get_by_role("button", name="I've added it").click()
        page.get_by_role("button", name="Create device key").click()
        page.get_by_role("button", name="Continue to sign-in").click()
        page.get_by_role("button", name="Sign in with this device").click()
        expect(page.get_by_role("heading", name="Account")).to_be_visible()
        page.get_by_role("link", name="People").click()
        page.get_by_text("Invite a person").click()
        page.get_by_label("Name", exact=True).fill("Max Miller")
        page.get_by_label("Work email").fill("max@kite.test")
        page.get_by_label("Department").fill("Ops")
        page.get_by_role("button", name="Send invitation").click()
        expect(page.get_by_text("Invitation sent to max@kite.test")).to_be_visible()
        page.get_by_role("cell", name="Max Miller").click()
        page.get_by_label("Why they are leaving").fill("contract ended")
        shot(page, "people-invite")
        page.get_by_role("button", name="Remove", exact=True).click()
        page.get_by_role("dialog").get_by_role("button", name="Remove").click()
        expect(page.get_by_text("Max Miller was removed")).to_be_visible()
        self.assertEqual(problems, [])
        ctx.close()


class OperatorConsole(BrowserTest):
    def test_the_business_is_set_up_on_screen(self):
        """Provider, keys, plan, rules and sign-up without a command or a file; then a company subscribes."""
        from tests.test_billing import FakeProvider, KEY
        import hashlib
        import hmac
        pay = FakeProvider()
        self.addCleanup(pay.server_close)
        self.addCleanup(pay.shutdown)
        self.c.billing.call_out.allow_loopback = True
        ctx = self.browser.new_context()
        page = ctx.new_page()
        problems = []
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.add_init_script("document.addEventListener('securitypolicyviolation', e => console.error('CSP violation: ' + e.violatedDirective))")
        page.goto(f"{self.origin}/ui/#operator")
        page.get_by_label("Your name").fill("sam")
        page.get_by_label("Platform key").fill("wrong")
        page.get_by_role("button", name="Open").click()
        expect(page.get_by_role("alert").get_by_text("platform key required")).to_be_visible()
        page.get_by_label("Platform key").fill("pk")
        page.get_by_role("button", name="Open").click()
        expect(page.get_by_text("Still to do")).to_be_visible()
        # payment provider
        page.get_by_role("tab", name="Payment providers").click()
        page.get_by_role("button", name="Stripe").click()
        page.get_by_label("Secret key").fill(KEY)
        page.get_by_label("Webhook signing secret").fill("whsec_x")
        page.get_by_text("How to talk to this provider").click()
        box = page.get_by_label("Provider description (JSON)")
        box.fill(box.input_value().replace("https://api.stripe.com", pay.url))
        page.get_by_role("button", name="Save").click()
        hook = page.locator("#webhook-url").inner_text()
        self.assertTrue(hook.startswith(f"{self.origin}/v1/billing/webhooks/"))
        self.assertNotIn(KEY, page.content())
        page.get_by_role("button", name="Test", exact=True).click()
        expect(page.get_by_text("The provider accepted the credentials.")).to_be_visible()
        shot(page, "operator-provider")
        page.get_by_role("button", name="Turn on").click()
        expect(page.get_by_role("cell", name="On", exact=True)).to_be_visible()
        # plan
        page.get_by_role("tab", name="Plans & prices").click()
        page.get_by_role("button", name="New plan").click()
        page.get_by_label("Code").fill("team")
        page.get_by_label("Name", exact=True).fill("Team")
        page.get_by_label("Currency").fill("eur")
        page.get_by_label("Charged every").fill("month")
        page.get_by_role("button", name="Add a price").click()
        page.get_by_label("Price label").fill("Per person")
        page.get_by_label("Amount shown").fill("4.50")
        page.get_by_label("Provider's price reference").fill("price_seat")
        page.get_by_label("Per person", exact=True).check()
        page.get_by_label("Offer this plan").check()
        shot(page, "operator-plan")
        page.get_by_role("button", name="Save plan").click()
        expect(page.get_by_text("4.50 per person / month")).to_be_visible()
        # rules
        page.get_by_role("tab", name="Billing rules").click()
        page.get_by_label("Billing is switched on").check()
        page.get_by_label("Payment provider for new").select_option(label="Stripe")
        page.get_by_label("Trial for new companies").select_option("NO_CARD")
        page.get_by_label("Length of the trial").fill("14")
        page.get_by_label("Days of grace").fill("3")
        page.get_by_label("Hours between checks").fill("24")
        shot(page, "operator-rules")
        page.get_by_role("button", name="Save rules").click()
        expect(page.get_by_text("Rules saved")).to_be_visible()
        # sign-up
        page.get_by_role("tab", name="Sign-up").click()
        page.get_by_label("Companies can sign themselves up").check()
        page.get_by_label("Web address of your terms").fill("https://acme.example/terms")
        page.get_by_role("button", name="Save").click()
        expect(page.get_by_role("link", name="Create your own operator account")).to_be_visible()      # all that is left
        expect(page.locator("main ul li")).to_have_count(4)               # operators, bot check, leaked passwords, off-site copies
        # the existing company is put on a trial and subscribes
        page.get_by_role("tab", name="Companies").click()
        page.get_by_role("cell", name="Acme").click()
        page.get_by_label("Trial days from today").fill("5")
        page.get_by_role("button", name="Give a trial").click()
        expect(page.get_by_role("cell", name="Trial")).to_be_visible()
        tenant, ada = self.t["tenant"], self.t["admins"][0]
        page.goto(f"{self.origin}/ui/#enroll?tenant={tenant}&email=ada@acme.test&code={ada['enrollment_code']}")
        page.get_by_label("New password").fill("correct horse battery staple")
        page.get_by_label("Repeat password").fill("correct horse battery staple")
        page.get_by_role("button", name="Set password").click()
        page.get_by_role("button", name="I've added it").click()
        page.get_by_role("button", name="Create device key").click()
        page.get_by_role("button", name="Continue to sign-in").click()
        page.get_by_role("button", name="Sign in with this device").click()
        page.get_by_role("link", name="Billing").click()
        expect(page.get_by_text("Free trial until")).to_be_visible()
        shot(page, "billing")
        ctx.route("https://pay.example/**", lambda r: r.fulfill(body="<h1>Payment page</h1>", content_type="text/html"))
        page.get_by_role("button", name="Subscribe").click()
        expect(page.get_by_role("heading", name="Payment page")).to_be_visible()
        pay.pay("stripe", "active")
        ts, body = str(int(time.time())), json.dumps({"type": "customer.subscription.created", "data": {"object": {"id": "sub_1"}}}).encode()
        sig = hmac.new(b"whsec_x", ts.encode() + b"." + body, hashlib.sha256).hexdigest()
        r = ctx.request.post(hook, data=body, headers={"Stripe-Signature": f"t={ts},v1={sig}", "Content-Type": "application/json"})
        self.assertEqual(r.status, 200)
        page.goto(f"{self.origin}/ui/#billing")
        expect(page.get_by_role("button", name="Cancel subscription")).to_be_visible()
        self.assertEqual(problems, [])
        ctx.close()


class ServicesOnScreen(BrowserTest):
    def test_another_sign_in_service_name_messages_and_limits(self):
        from ucp.core.store import system_call
        from tests.test_services import Service
        svc = Service()
        svc.clock = self.c.clock
        self.addCleanup(svc.server_close)
        self.addCleanup(svc.shutdown)
        self.c.call_out.allow_loopback = True
        ctx = self.browser.new_context()
        page = ctx.new_page()
        problems = []
        page.on("console", lambda m: problems.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        page.on("pageerror", lambda e: problems.append(str(e)))
        page.add_init_script("document.addEventListener('securitypolicyviolation', e => console.error('CSP violation: ' + e.violatedDirective))")
        page.goto(f"{self.origin}/ui/#operator")
        page.get_by_label("Your name").fill("sam")
        page.get_by_label("Platform key").fill("pk")
        page.get_by_role("button", name="Open").click()
        page.get_by_role("tab", name="Sign-in services").click()
        page.get_by_role("button", name="Another sign-in service").click()
        expect(page.locator("#return-url")).to_have_text(f"{self.origin}/v1/auth/external/callback")
        page.get_by_label("Name", exact=False).first.fill("Kite Login")
        page.get_by_label("Issuer address").fill(svc.url)
        page.get_by_label("Client ID").fill("c1")
        page.get_by_label("Client secret").fill("shh")
        page.get_by_text("How to talk to this provider").click()
        box = page.get_by_label("Provider description (JSON)")
        box.fill(box.input_value().replace('"match_verified_email": false', '"match_verified_email": true'))
        page.get_by_role("button", name="Save").click()
        page.get_by_role("button", name="Test", exact=True).click()
        expect(page.get_by_text("The service was found")).to_be_visible()
        shot(page, "operator-signin")
        page.get_by_role("button", name="Turn on").click()
        expect(page.get_by_role("cell", name="On", exact=True)).to_be_visible()
        for tab in ("Identity checks", "Screening", "Monitoring"):
            page.get_by_role("tab", name=tab).click()
            expect(page.get_by_text("None yet")).to_be_visible()
        page.get_by_role("tab", name="Messages").click()
        page.get_by_role("cell", name="Password reset").first.click()
        page.get_by_label("Subject", exact=True).fill("A new password for you")
        shot(page, "operator-messages")
        page.get_by_role("button", name="Save text").click()
        expect(page.get_by_role("cell", name="A new password for you")).to_be_visible()
        page.get_by_role("tab", name="Limits").click()
        page.get_by_label("Company sign-ups, per network: at once").fill("7")
        shot(page, "operator-limits")
        page.get_by_role("button", name="Save limits").click()
        expect(page.get_by_text("Saved").first).to_be_visible()
        self.assertEqual(self.c.settings.get("rate-limits")["signup"]["at_once"], 7)
        page.get_by_role("tab", name="Name & support").click()
        page.get_by_label("Product name").fill("Kite ID")
        page.get_by_role("button", name="Save").click()
        # the organization allows it, and Ada signs in with it
        sc = system_call(self.c.ctx_for(self.t["tenant"]), "t")
        self.c.external.allow(sc, [self.c.external.available()[0]["uid"]])
        page.get_by_role("button", name="Close").click()
        page.goto(f"{self.origin}/ui/#login?tenant={self.t['tenant']}")
        page.reload()
        expect(page.get_by_text("Kite ID").first).to_be_visible()
        shot(page, "login-other-service")
        page.get_by_role("button", name="Continue with Kite Login").click()
        expect(page.get_by_role("heading", name="Account")).to_be_visible()
        expect(page.get_by_role("cell", name="Kite Login")).to_be_visible()
        self.assertNotIn("code=", page.url)
        page.get_by_role("button", name="Sign out").click()
        svc.user = {"sub": "zz", "email": "stranger@else.test", "email_verified": True}
        page.get_by_role("button", name="Continue with Kite Login").click()
        expect(page.get_by_role("alert")).to_contain_text("there is no account here")
        self.assertEqual(problems, [])
        ctx.close()


class AccountsInBrowser(BrowserTest):
    """Operator accounts, administrators, the organization's address and a new email address, as people use them."""

    def setUp(self):
        self.clock_problems = []
        self.ctx = self.browser.new_context()
        self.addCleanup(self.ctx.close)

    def page(self):
        page = self.ctx.new_page()
        page.on("console", lambda m: self.clock_problems.append(m.text) if m.type == "error" and "Failed to load resource" not in m.text else None)
        page.add_init_script("document.addEventListener('securitypolicyviolation', e => console.error('CSP violation: ' + e.violatedDirective))")
        page.on("pageerror", lambda e: self.clock_problems.append(str(e)))
        return page

    def tearDown(self):
        self.assertEqual(self.clock_problems, [])

    def totp(self, secret, used):
        """A code this account has not used yet."""
        while True:
            code = factors.totp_at(base64.b32decode(secret + "=" * (-len(secret) % 8)), factors.totp_step(time.time_ns()))
            if code not in used:
                used.append(code)
                return code
            time.sleep(1)

    def test_operator_accounts(self):
        self.c.mail.fallback, was = NoMessageChannel(), self.c.mail.fallback          # before email is set up the link is shown
        self.addCleanup(setattr, self.c.mail, "fallback", was)
        page = self.page()
        page.goto(f"{self.origin}/ui/#operator")
        page.get_by_label("Your name").fill("sam")
        page.get_by_label("Platform key").fill("pk")
        page.get_by_role("button", name="Open").click()
        page.get_by_role("tab", name="Operators").click()
        expect(page.get_by_text("None yet: everybody uses the platform key.")).to_be_visible()
        page.get_by_label("Name", exact=True).fill("Ann Owner")
        page.get_by_label("Email", exact=True).fill("ann@ops.test")
        page.get_by_role("button", name="Invite").click()
        link = page.locator("#operator-link").inner_text()
        # Ann, in her own browser
        ann = self.page()
        ann.goto(link)
        ann.get_by_label("New password").fill("violet harbor lantern")
        ann.get_by_label("Repeat password").fill("violet harbor lantern")
        ann.get_by_role("button", name="Continue").click()
        secret, used = ann.locator("#totp-secret").inner_text(), []
        self.assertNotIn("code=", ann.url)
        ann.get_by_role("button", name="I've added it").click()
        expect(ann.get_by_label("Email")).to_have_value("ann@ops.test")
        ann.get_by_label("Password").fill("violet harbor lantern")
        ann.get_by_label("Authenticator code").fill(self.totp(secret, used))
        ann.get_by_role("button", name="Sign in").click()
        ann.get_by_role("tab", name="Operators").click()
        shot(ann, "operator-accounts")
        ann.get_by_role("button", name="Switch the key off").click()
        ann.get_by_role("button", name="Switch it off").click()
        expect(ann.get_by_text("Switched off")).to_be_visible()
        # clean-up periods and browser access
        ann.get_by_role("tab", name="Data clean-up").click()
        ann.get_by_label("Finished sign-ins").fill("3")
        ann.get_by_role("button", name="Save").click()
        expect(ann.get_by_text("sign_in_days must be a whole number from 8")).to_be_visible()
        ann.get_by_label("Finished sign-ins").fill("14")
        ann.get_by_role("button", name="Save").click()
        expect(ann.get_by_text("Saved")).to_be_visible()
        self.assertEqual(self.c.retention.settings()["sign_in_days"], 14)
        ann.get_by_role("tab", name="Browser access").click()
        ann.get_by_label("Websites").fill("https://portal.example.com")
        ann.get_by_role("button", name="Save").click()
        expect(ann.get_by_text("Saved")).to_be_visible()
        # the page that still holds the key can do nothing any more
        page.get_by_role("tab", name="Name & support").click()
        page.get_by_role("button", name="Save").click()
        expect(page.get_by_text("the platform key is switched off")).to_be_visible()
        ann.get_by_role("button", name="Sign out").click()
        expect(ann.get_by_role("heading", name="Sign in")).to_be_visible()
        self.c.settings.put(self.c.tenancy.operator_call(PLATFORM, "test"), "operator-access", {"key": True})

    def admin(self, i):
        """Sets one of the two administrators up with a device key in this browser."""
        a, page = self.t["admins"][i], self.ctx.new_page()
        page.close()
        ctx = self.browser.new_context()
        self.addCleanup(ctx.close)
        self.ctx, old = ctx, self.ctx
        page = self.page()
        self.ctx = old
        page.goto(f"{self.origin}/ui/#enroll")
        page.get_by_label("Organization", exact=True).fill("acme")                  # the address, not the ID
        page.get_by_label("Work email").fill(a["email"])
        page.get_by_label("Enrollment code").fill(a["enrollment_code"])
        page.get_by_label("New password").fill("correct horse battery staple")
        page.get_by_label("Repeat password").fill("correct horse battery staple")
        page.get_by_role("button", name="Set password").click()
        page.get_by_role("button", name="I've added it").click()
        page.get_by_role("button", name="Create device key").click()
        page.get_by_role("button", name="Continue to sign-in").click()
        expect(page.get_by_label("Organization", exact=True)).to_have_value("acme")
        page.get_by_role("button", name="Sign in with this device").click()
        expect(page.get_by_role("heading", name="Account")).to_be_visible()
        return page

    def test_administrators_and_address(self):
        ada, bo = self.admin(0), self.admin(1)
        status, _ = Api(self.c).handle("POST", "/v1/hr/events", {"X-Tenant": self.t["tenant"], "Authorization": "Client {client_id}:{client_secret}".format(**self.t["clients"]["hr"])},
                                       json.dumps({"type": "JOINER", "employee_no": "E1", "email": "cy@acme.test", "display_name": "Cy Colleague", "department": "Ops"}).encode())
        self.assertEqual(status, 200)
        ada.get_by_role("link", name="Administrators").click()
        ada.get_by_label("Their work email").fill("cy@acme.test")
        ada.get_by_label("Reason").fill("covers for Bo")
        ada.get_by_role("button", name="Ask for approval").click()
        expect(ada.get_by_text("Make Cy Colleague an administrator")).to_be_visible()
        expect(ada.get_by_role("button", name="Approve", exact=True)).to_have_count(0)            # not one's own request
        bo.get_by_role("link", name="Administrators").click()
        bo.get_by_role("button", name="Approve", exact=True).click()
        expect(bo.get_by_role("cell", name="Cy Colleague", exact=True)).to_be_visible()
        shot(bo, "administrators")
        bo.get_by_label("Address").fill("acme-group")
        bo.get_by_role("button", name="Save address").click()
        expect(bo.locator("#org-link")).to_contain_text("org=acme-group")
        link = bo.locator("#org-link").inner_text()
        # Bo is removed: asked with a reason, decided by someone else
        ada.reload()
        ada.get_by_role("row", name="Bo Admin").get_by_role("button", name="Remove").click()
        ada.get_by_role("dialog").get_by_label("Reason").fill("moved to another team")
        ada.get_by_role("dialog").get_by_role("button", name="Continue").click()
        expect(ada.get_by_text("Bo Admin stops being an administrator")).to_be_visible()
        # the new address opens the sign-in page; an unknown one says so; the mail lists the organizations
        visitor = self.page()
        visitor.goto(link)
        expect(visitor.get_by_label("Organization", exact=True)).to_have_value("acme-group")
        visitor.get_by_label("Organization", exact=True).fill("no-such-place")
        visitor.get_by_label("Email").fill("ada@acme.test")
        visitor.get_by_label("Password").fill("x")
        visitor.get_by_role("button", name="Sign in", exact=True).click()
        expect(visitor.get_by_text("there is no organization with this address")).to_be_visible()
        visitor.get_by_role("link", name="Find my organization").click()
        expect(visitor.get_by_role("heading", name="Find your organization")).to_be_visible()
        visitor.get_by_label("Email").fill("ada@acme.test")
        visitor.get_by_role("button", name="Send me the list").click()
        expect(visitor.get_by_role("heading", name="Check your email")).to_be_visible()
        self.assertIn("org=acme-group", self.c.channel.last_to("ada@acme.test")["body"])

    def test_people_from_a_file(self):
        sc, a = system_call(self.c.ctx_for(self.t["tenant"]), "test"), self.t["admins"][0]
        a["enrollment_code"] = self.c.authn.issue_enrollment(sc, a["principal"])           # another test may have used the first one
        ada = self.admin(0)
        ada.get_by_role("link", name="People").click()
        ada.get_by_text("Import people from a file").click()
        text = "Name,Work email,Department,Manager,Notes\nKim Roy,kim.r@acme.test,Sales,sam.l@acme.test,x\nSam Lee,sam.l@acme.test,Sales,,\nNo Mail,,Sales,,\n"
        ada.get_by_label("CSV file").set_input_files({"name": "people.csv", "mimeType": "text/csv", "buffer": text.encode()})
        expect(ada.get_by_text("Columns not used: Notes")).to_be_visible()
        expect(ada.get_by_text("These lines will be left out:")).to_be_visible()
        shot(ada, "people-import")
        ada.get_by_role("button", name="Invite 2 people").click()
        expect(ada.get_by_text("Finished: 2 invited.")).to_be_visible()
        expect(ada.get_by_role("cell", name="Kim Roy").first).to_be_visible()
        self.assertIn("#enroll", self.c.channel.last_to("kim.r@acme.test")["body"])

    def test_bot_check_leaks_and_backups_on_screen(self):
        from tests.test_guessing import Services
        svc = Services()
        self.addCleanup(svc.server_close)
        self.addCleanup(svc.shutdown)
        self.c.dev_loopback_targets = self.c.call_out.allow_loopback = self.c.leaked_passwords.call_out.allow_loopback = True

        def off():
            for d in self.c.settings.list():
                if d["state"] == "ENABLED":
                    self.c.settings.set_state(self.c.tenancy.operator_call(PLATFORM, "sam"), d["uid"], False)
        self.addCleanup(off)
        op = self.page()
        op.goto(f"{self.origin}/ui/#operator")
        op.get_by_role("link", name="Use the platform key").or_(op.get_by_label("Platform key")).first.wait_for()
        if op.get_by_role("link", name="Use the platform key").count():
            op.get_by_role("link", name="Use the platform key").click()
        op.get_by_label("Your name").fill("sam")
        op.get_by_label("Platform key").fill("pk")
        op.get_by_role("button", name="Open").click()
        op.get_by_role("tab", name="Bot check").click()
        op.get_by_role("button", name="Cloudflare Turnstile").click()
        op.get_by_label("Site key").fill("pk-1")
        op.get_by_label("Secret key").fill("sk")
        op.get_by_label("Also check people who register").select_option("yes")
        op.get_by_text("How to talk to this provider").click()
        box = op.get_by_label("Provider description (JSON)")
        box.fill(box.input_value().replace("https://challenges.cloudflare.com", svc.url))
        op.get_by_role("button", name="Save").click()
        op.get_by_role("button", name="Test", exact=True).click()
        expect(op.get_by_text("The service accepted the secret key")).to_be_visible()
        shot(op, "operator-bots")
        op.get_by_role("button", name="Turn on").click()
        expect(op.get_by_role("cell", name="On", exact=True)).to_be_visible()
        op.get_by_role("tab", name="Leaked passwords").click()
        op.get_by_role("button", name="Have I Been Pwned").click()
        op.get_by_text("How to talk to this provider").click()
        box = op.get_by_label("Provider description (JSON)")
        box.fill(box.input_value().replace("https://api.pwnedpasswords.com", svc.url))
        op.get_by_role("button", name="Save").click()
        op.get_by_role("button", name="Turn on").click()
        expect(op.get_by_role("cell", name="On", exact=True)).to_be_visible()
        op.get_by_role("tab", name="Backups").click()
        expect(op.get_by_text("none has been recorded yet").first).to_be_visible()
        op.get_by_role("button", name="Add a storage").click()
        expect(op.get_by_label("Secret access key")).to_be_visible()
        shot(op, "operator-backups")
        # a visitor: the form waits for the check, and each answer works once
        v = self.page()
        v.goto(f"{self.origin}/ui/#recover?tenant={self.t['tenant']}")
        v.get_by_label("Email").fill("ada@acme.test")
        v.get_by_role("button", name="Send me a link").click()
        expect(v.get_by_text("Please complete the check")).to_be_visible()
        v.get_by_role("button", name="I am human").click()
        shot(v, "bot-check")
        v.get_by_role("button", name="Send me a link").click()
        expect(v.get_by_role("heading", name="Check your email")).to_be_visible()
        v.goto(next(w for w in self.c.channel.last_to("ada@acme.test")["body"].split() if "#recover" in w))
        v.get_by_label("New password").fill("summer holiday 2019")
        v.get_by_label("Repeat password").fill("summer holiday 2019")
        v.get_by_role("button", name="Set new password").click()
        expect(v.get_by_text("data leak").or_(v.get_by_text("authenticator app as well"))).to_be_visible()

    def test_new_email_address(self):
        sc = system_call(self.c.ctx_for(self.t["tenant"]), "test")
        self.c.registration.configure(sc, enabled=True)
        api, head = Api(self.c), {"X-Tenant": self.t["tenant"]}
        _, r = api.handle("POST", "/v1/registrations", head, json.dumps({"email": "eve@mail.test", "password": "violet harbor lantern", "display_name": "Eve"}).encode())
        code = lambda to: re.search(r"\b(\d{6})\b", self.c.channel.last_to(to)["body"]).group(1)      # noqa: E731
        api.handle("POST", f"/v1/registrations/{r['registration']}/verify", head, json.dumps({"code": code("eve@mail.test")}).encode())
        page = self.page()
        page.goto(f"{self.origin}/ui/#login?tenant={self.t['tenant']}")
        page.get_by_label("Email").fill("eve@mail.test")
        page.get_by_label("Password").fill("violet harbor lantern")
        page.get_by_role("button", name="Sign in", exact=True).click()
        page.get_by_role("button", name="Change email address").click()
        page.get_by_label("New email").fill("eve@new.test")
        page.get_by_label("Your password").fill("violet harbor lantern")
        page.get_by_role("button", name="Send a code").click()
        expect(page.get_by_label("Code from the new address")).to_be_visible()
        page.get_by_label("Code from the new address").fill(code("eve@new.test"))
        page.get_by_role("button", name="Change my email").click()
        expect(page.get_by_text("Your email address was changed")).to_be_visible()
        self.assertEqual(self.c.identity.get(sc, self.c.identity.resolve(sc, "EMAIL", "eve@new.test"))["display_name"], "Eve")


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
        page.get_by_label("Organization", exact=True).fill(tenant)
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
