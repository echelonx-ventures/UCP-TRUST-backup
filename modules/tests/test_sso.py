"""Single sign-on end to end: the test plays the relying party and checks every token with its own JWS
verifier against the published JWKS (it does not use ucp.federation.jose)."""
import base64
import hashlib
import json
import os
import secrets
import sys
import unittest
from urllib.parse import parse_qs, urlencode, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402
from ucp_kernel.crypto import rsa  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402

WIKI_CB, WIKI_BYE = "https://wiki.acme.test/callback", "https://wiki.acme.test/bye"
PAY_CB = "https://payroll.acme.test/cb"
CLI_CB = "http://localhost:8765/cb"


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def rp_verify(token, jwks, typ="JWT"):
    """Independent relying-party check: RS256 (what every library supports), kid must be in the JWKS, signature over header.payload."""
    h, p, s = token.split(".")
    header = json.loads(b64d(h))
    assert header["alg"] == "RS256" and header["typ"] == typ, header
    key = next(k for k in jwks["keys"] if k["kid"] == header["kid"])
    num = lambda x: int.from_bytes(b64d(x), "big")  # noqa: E731
    assert key["kty"] == "RSA" and rsa.verify(num(key["n"]), num(key["e"]), f"{h}.{p}".encode(), b64d(s)), "signature invalid"
    return json.loads(b64d(p))


def pkce():
    v = secrets.token_urlsafe(48)
    return v, base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()


class SsoE2E(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock()
        cls.c = Container(profile=os.environ.get("UCP_PROFILE", "memory"), data_dir=os.environ.get("UCP_DATA_DIR"), clock=cls.clock,
                          rp_origin=ORIGIN, platform_key="pk", master_key=bytes(range(32)))
        cls.api = Api(cls.c)
        _, cls.t = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.pep, cls.hr, cls.secrets = cls.t["clients"]["pep"], cls.t["clients"]["hr"], {}
        cls.iss = f"{ORIGIN}/oidc/{cls.t['tenant']}"
        cls.base = f"/oidc/{cls.t['tenant']}"

    # ---- relying-party helpers ----
    def http(self, method, path, query=None, form=None, headers=None):
        h = dict(headers or {})
        body = b""
        if form is not None:
            h["Content-Type"] = "application/x-www-form-urlencoded"
            body = urlencode(form).encode()
        return self.api.handle_ex(method, self.base + path + ("?" + urlencode(query) if query else ""), h, body, "10.1.2.3")

    def authorize(self, session, client_id, redirect, scope="openid profile email", **extra):
        verifier, challenge = pkce()
        q = {"response_type": "code", "client_id": client_id, "redirect_uri": redirect, "scope": scope, "state": "st-1",
             "nonce": "n-1", "code_challenge": challenge, "code_challenge_method": "S256", **extra}
        status, body, headers = self.http("GET", "/authorize", q, headers={"Cookie": f"ucp_session={session}", "X-Device-Id": "laptop-1"})
        if status != 302:
            return status, body, None
        loc = urlparse(headers["Location"])
        self.assertEqual(f"{loc.scheme}://{loc.netloc}{loc.path}", redirect)
        return status, {k: v[0] for k, v in parse_qs(loc.query).items()}, verifier

    def token(self, app, **form):
        auth = {"Authorization": "Basic " + base64.b64encode(f"{app['client_id']}:{app['secret']}".encode()).decode()} if app.get("secret") else {}
        if not app.get("secret"):
            form["client_id"] = app["client_id"]
        return self.http("POST", "/token", form=form, headers=auth)

    def sign_in(self, session, app, redirect, scope="openid profile email"):
        s, r, verifier = self.authorize(session, app["client_id"], redirect, scope)
        self.assertEqual((s, r.get("state"), r.get("iss")), (302, "st-1", self.iss), r)
        s, tok, _ = self.token(app, grant_type="authorization_code", code=r["code"], redirect_uri=redirect, code_verifier=verifier)
        self.assertEqual(s, 200, tok)
        return tok, r["code"], verifier

    def active(self, app, token):
        auth = {"Authorization": "Basic " + base64.b64encode(f"{app['client_id']}:{app['secret']}".encode()).decode()}
        return self.http("POST", "/introspect", form={"token": token}, headers=auth)[1]["active"]

    def register(self, admin, **body):
        _, out = self.cl.call("POST", "/v1/federation/partners", body, token=admin, expect=201)
        return {"client_id": out["application"]["client_id"], "secret": out["client_secret"], "doc": out["application"]}

    # ---- the scenario ----
    def test_sso(self):
        cl = self.cl
        ada, bo = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        ada_t = self.admin_session("ada", "ada@acme.test")

        # metadata
        s, disc, _ = self.http("GET", "/.well-known/openid-configuration")
        self.assertEqual((s, disc["issuer"], disc["code_challenge_methods_supported"]), (200, self.iss, ["S256"]))
        _, jwks, _ = self.http("GET", "/jwks")
        self.assertEqual(jwks["keys"][0]["crv"], "Ed25519")

        # applications: registering one creates its sign-in action
        wiki = self.register(ada_t, name="Team Wiki", slug="wiki", redirect_uris=[WIKI_CB], post_logout_redirect_uris=[WIKI_BYE],
                             allowed_scopes=["openid", "profile", "email", "roles"], released_roles=["wiki-editor"])
        pay = self.register(ada_t, name="Payroll", slug="payroll", redirect_uris=[PAY_CB], criticality="MEDIUM",
                            min_acr="urn:ucp:acr:phr", subject_type="PUBLIC")
        cli = self.register(ada_t, name="Dev CLI", slug="devcli", redirect_uris=[CLI_CB], client_type="PUBLIC",
                            allowed_scopes=["openid", "offline_access"])
        self.assertIsNone(cli["secret"])
        cl.call("POST", "/v1/federation/partners", {"name": "Bad", "slug": "bad", "redirect_uris": ["http://evil.test/cb"]},
                token=ada_t, expect=400)                                                       # http only for localhost
        perm = lambda acts: [{"effect": "ALLOW", "actions": acts, "resource_types": ["application"]}]  # noqa: E731
        cl.call("POST", "/v1/roles", {"name": "wiki-editor", "permissions": perm(["sso:wiki.sign_in", "sso:devcli.sign_in"]),
                                      "risk_rating": "LOW", "owner": bo["principal"]}, token=ada_t, expect=201)
        cl.call("POST", "/v1/roles", {"name": "payroll-user", "permissions": perm(["sso:payroll.sign_in"]), "risk_rating": "MEDIUM",
                                      "owner": bo["principal"]}, token=ada_t, expect=201)
        cl.call("PUT", "/v1/birthright/Engineering", {"roles": [{"role": "wiki-editor"}, {"role": "payroll-user"}]}, token=ada_t, expect=200)

        _, leo = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "E-2", "email": "leo@acme.test", "display_name": "Leo",
                                                   "department": "Engineering"}, client=self.hr, expect=200)
        _, mia = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "E-3", "email": "mia@acme.test", "display_name": "Mia",
                                                   "department": "Sales"}, client=self.hr, expect=200)
        self.enroll("leo", leo["enrollment_code"], "granite meadow ninety")
        self.enroll("mia", mia["enrollment_code"], "orchid lantern seventeen")
        leo_t, mia_t = self.login("leo", "leo@acme.test"), self.login("mia", "mia@acme.test")

        # --- authorization code + PKCE; the RP verifies everything itself ---
        tok, code, verifier = self.sign_in(leo_t, wiki, WIKI_CB, "openid profile email roles")
        idt = rp_verify(tok["id_token"], jwks)
        self.assertEqual((idt["iss"], idt["aud"], idt["nonce"], idt["acr"]), (self.iss, wiki["client_id"], "n-1", "urn:ucp:acr:aal2"))
        self.assertEqual((idt["email"], idt["name"], idt["roles"]), ("leo@acme.test", "Leo", ["wiki-editor"]))   # payroll-user withheld
        self.assertNotIn(leo["principal"], json.dumps(idt))                                     # pairwise subject, no internal id
        self.assertGreater(idt["exp"], self.clock._t // 1_000_000_000)
        at = rp_verify(tok["access_token"], jwks, typ="at+jwt")
        self.assertEqual((at["client_id"], at["sub"]), (wiki["client_id"], idt["sub"]))
        s, ui, _ = self.http("GET", "/userinfo", headers={"Authorization": "Bearer " + tok["access_token"]})
        self.assertEqual((s, ui["sub"], ui["email"]), (200, idt["sub"], "leo@acme.test"))
        self.assertTrue(self.active(wiki, tok["access_token"]))
        self.assertFalse(self.active(pay, tok["access_token"]))                                 # other clients learn nothing
        # forged token: payload changed, signature kept
        h, p, sg = tok["access_token"].split(".")
        forged = json.loads(b64d(p))
        forged["scope"] = "openid admin"
        forged_tok = ".".join([h, base64.urlsafe_b64encode(json.dumps(forged).encode()).rstrip(b"=").decode(), sg])
        self.assertEqual(self.http("GET", "/userinfo", headers={"Authorization": "Bearer " + forged_tok})[0], 401)

        # code replay revokes what the code produced
        s, err, _ = self.token(wiki, grant_type="authorization_code", code=code, redirect_uri=WIKI_CB, code_verifier=verifier)
        self.assertEqual((s, err["error"]), (400, "invalid_grant"))
        self.assertFalse(self.active(wiki, tok["access_token"]))

        # --- protocol defences ---
        s, body, _ = self.authorize(leo_t, wiki["client_id"], "https://evil.test/cb")
        self.assertEqual((s, body["error"]), (400, "invalid_request"))                          # unregistered target: no redirect
        s, r, _ = self.authorize(leo_t, wiki["client_id"], WIKI_CB, code_challenge_method="plain")
        self.assertEqual(r["error"], "invalid_request")                                         # PKCE S256 is mandatory
        s, r, _ = self.authorize(leo_t, wiki["client_id"], WIKI_CB, scope="openid admin")
        self.assertEqual(r["error"], "invalid_scope")
        s, r, v = self.authorize(leo_t, wiki["client_id"], WIKI_CB)
        s, err, _ = self.token(wiki, grant_type="authorization_code", code=r["code"], redirect_uri=WIKI_CB, code_verifier="x" * 50)
        self.assertEqual(err["error"], "invalid_grant")                                          # wrong PKCE verifier
        s, err, hdr = self.token({"client_id": wiki["client_id"], "secret": "wrong"}, grant_type="refresh_token", refresh_token="x")
        self.assertEqual((s, err["error"], "WWW-Authenticate" in hdr), (401, "invalid_client", True))
        s, r, _ = self.authorize(None, wiki["client_id"], WIKI_CB, prompt="none")
        self.assertEqual(r["error"], "login_required")
        # without prompt=none the browser goes to the console's sign-in page, which resumes this exact request
        s, body, hdr = self.http("GET", "/authorize", {"response_type": "code", "client_id": wiki["client_id"], "redirect_uri": WIKI_CB,
                                                       "scope": "openid", "code_challenge": "c" * 43, "code_challenge_method": "S256"})
        login = urlparse(hdr["Location"])
        back = parse_qs(login.fragment.split("?", 1)[1])
        self.assertEqual((s, login.path, back["tenant"][0]), (302, "/ui/", self.t["tenant"]))
        self.assertTrue(back["next"][0].startswith(f"{self.base}/authorize?"))
        # the console hands the session to /oidc as an HttpOnly cookie scoped to this tenant
        s, _, hdr = self.api.handle_ex("POST", "/v1/auth/sso-cookie", {"X-Tenant": self.t["tenant"], "Authorization": f"Bearer {leo_t}"}, b"{}")
        self.assertEqual(s, 200)
        self.assertIn("HttpOnly", hdr["Set-Cookie"])
        self.assertIn("Path=/;", hdr["Set-Cookie"])
        # catalog views: people see requestable roles; the directory needs administrative rights
        _, cat = cl.call("GET", "/v1/catalog/requestable-roles", token=leo_t, expect=200)
        self.assertIn("wiki-editor", [r["name"] for r in cat["roles"]])
        cl.call("GET", "/v1/directory?q=leo", token=leo_t, expect=403)
        _, d = cl.call("GET", "/v1/directory?q=leo", token=ada_t, expect=200)
        self.assertEqual([p["display_name"] for p in d["principals"]], ["Leo"])
        # path parameters are percent-decoded, so encoded and plain UIDs address the same principal
        from urllib.parse import quote
        _, plain = cl.call("GET", f"/v1/principals/{leo['principal']}/roles", token=ada_t, expect=200)
        _, encoded = cl.call("GET", f"/v1/principals/{quote(leo['principal'], safe='')}/roles", token=ada_t, expect=200)
        self.assertEqual(encoded, plain)
        self.assertTrue(plain["roles"])

        # --- access is decided by the policy decision point ---
        s, r, _ = self.authorize(mia_t, wiki["client_id"], WIKI_CB)
        self.assertEqual(r["error"], "access_denied")                                            # Sales has no wiki role
        s, r, _ = self.authorize(leo_t, pay["client_id"], PAY_CB)
        self.assertEqual(r["error"], "interaction_required")                                     # payroll needs phishing-resistant
        cl.call("POST", "/v1/auth/step-up/device", self.device_sign("leo", "leo@acme.test"), token=leo_t, expect=200)
        tok_pay, _, _ = self.sign_in(leo_t, pay, PAY_CB)
        idp = rp_verify(tok_pay["id_token"], jwks)
        self.assertEqual((idp["acr"], idp["sub"]), ("urn:ucp:acr:phr", leo["principal"]))       # PUBLIC subject type
        self.assertNotIn("roles", idp)

        # --- public client: PKCE only, refresh with rotation and reuse detection ---
        tok_cli, _, _ = self.sign_in(leo_t, cli, CLI_CB, "openid offline_access")
        s, t2, _ = self.token(cli, grant_type="refresh_token", refresh_token=tok_cli["refresh_token"])
        self.assertEqual(s, 200, t2)
        self.assertNotIn("id_token", t2)
        s, err, _ = self.token(cli, grant_type="refresh_token", refresh_token=tok_cli["refresh_token"])   # replay of rotated token
        self.assertEqual(err["error"], "invalid_grant")
        s, err, _ = self.token(cli, grant_type="refresh_token", refresh_token=t2["refresh_token"])        # whole grant revoked
        self.assertEqual(err["error"], "invalid_grant")

        # --- continuous access: a mover loses the wiki at the next refresh ---
        tok_w, _, _ = self.sign_in(leo_t, wiki, WIKI_CB)
        s, t3, _ = self.token(wiki, grant_type="refresh_token", refresh_token=tok_w["refresh_token"])
        self.assertEqual(s, 200)
        cl.call("POST", "/v1/hr/events", {"type": "MOVER", "employee_no": "E-2", "department": "Sales"}, client=self.hr, expect=200)
        s, err, _ = self.token(wiki, grant_type="refresh_token", refresh_token=t3["refresh_token"])
        self.assertEqual((s, err["error"]), (400, "invalid_grant"))
        self.assertIn("no longer permitted", err["error_description"])
        cl.call("POST", "/v1/hr/events", {"type": "MOVER", "employee_no": "E-2", "department": "Engineering"}, client=self.hr, expect=200)

        # --- kill switch: suspending an application stops its tokens immediately ---
        tok_w, _, _ = self.sign_in(leo_t, wiki, WIKI_CB)
        cl.call("POST", f"/v1/federation/partners/{wiki['client_id']}/suspend", token=ada_t, expect=200)
        s, _, _ = self.http("GET", "/userinfo", headers={"Authorization": "Bearer " + tok_w["access_token"]})
        self.assertEqual(s, 401)
        self.assertEqual(self.token(wiki, grant_type="refresh_token", refresh_token=tok_w["refresh_token"])[1]["error"], "invalid_client")
        cl.call("POST", f"/v1/federation/partners/{wiki['client_id']}/activate", token=ada_t, expect=200)
        s, rot = cl.call("POST", f"/v1/federation/partners/{wiki['client_id']}/rotate-secret", token=ada_t, expect=200)
        self.assertEqual(self.token(wiki, grant_type="refresh_token", refresh_token="x")[1]["error"], "invalid_client")  # old secret
        wiki["secret"] = rot["client_secret"]

        # --- RP-initiated single logout ends the platform session and every app sign-in from it ---
        tok_w, _, _ = self.sign_in(leo_t, wiki, WIKI_CB)
        tok_c, _, _ = self.sign_in(leo_t, cli, CLI_CB, "openid offline_access")
        s, _, hdr = self.http("GET", "/logout", {"id_token_hint": tok_w["id_token"], "post_logout_redirect_uri": WIKI_BYE, "state": "bye"})
        self.assertEqual((s, hdr["Location"]), (302, WIKI_BYE + "?state=bye"))
        cl.call("GET", "/v1/me", token=leo_t, expect=401)
        self.assertFalse(self.active(wiki, tok_w["access_token"]))
        self.assertEqual(self.token(cli, grant_type="refresh_token", refresh_token=tok_c["refresh_token"])[1]["error"], "invalid_grant")
        s, _, _ = self.http("GET", "/logout", {"id_token_hint": tok_w["id_token"], "post_logout_redirect_uri": "https://evil.test/"})
        self.assertEqual(s, 400)                                                                 # open-redirect guard

        # --- leaver: all application access ends with the HR event ---
        leo_t = self.login("leo", "leo@acme.test")
        tok_c, _, _ = self.sign_in(leo_t, cli, CLI_CB, "openid offline_access")
        cl.call("POST", "/v1/hr/events", {"type": "LEAVER", "employee_no": "E-2"}, client=self.hr, expect=200)
        self.assertEqual(self.token(cli, grant_type="refresh_token", refresh_token=tok_c["refresh_token"])[1]["error"], "invalid_grant")

        # --- evidence: every sign-in decision and assertion is in the verifiable log ---
        _, ver = cl.call("GET", "/v1/evidence/verify", token=ada_t, expect=200)
        self.assertTrue(ver["ok"], ver)
        _, ev = cl.call("GET", f"/v1/evidence?subject={leo['principal']}", token=ada_t, expect=200)
        acts = {r["action"] for r in ev["records"]}
        self.assertIn("federation.assertion.issued", acts)
        self.assertIn("sso:wiki.sign_in", acts)                                                  # the decision records


if __name__ == "__main__":
    unittest.main(verbosity=2)
