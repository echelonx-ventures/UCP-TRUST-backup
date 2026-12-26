"""SAML 2.0 IdP end to end: metadata with an X.509 certificate, SP-initiated Redirect binding, signed assertions
over HTTP-POST verified independently (signxml + the metadata certificate, when installed), replay, ACS and issuer
checks, XXE refusal, access decisions, assurance requirements, tamper detection and leaver cut-off."""
import base64
import html
import os
import re
import sys
import time
import unittest
import xml.etree.ElementTree as ET
import zlib
from urllib.parse import parse_qs, urlencode, urlparse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402

try:
    from signxml import XMLVerifier                                   # independent XML-DSig implementation
except ImportError:  # pragma: no cover
    XMLVerifier = None

NS = {"samlp": "urn:oasis:names:tc:SAML:2.0:protocol", "saml": "urn:oasis:names:tc:SAML:2.0:assertion", "md": "urn:oasis:names:tc:SAML:2.0:metadata",
      "ds": "http://www.w3.org/2000/09/xmldsig#"}
SP, ACS = "https://sp.example.test/saml", "https://sp.example.test/acs"


class Saml(Harness, unittest.TestCase):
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

    def authn_request(self, issuer=SP, acs=ACS, instant_ns=None, extra=""):
        rid = "_" + os.urandom(10).hex()
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime((instant_ns or self.clock.now()) // 10**9))
        xml = (f'<samlp:AuthnRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="{rid}" Version="2.0" IssueInstant="{ts}" '
               f'AssertionConsumerServiceURL="{acs}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">{extra}'
               f'<saml:Issuer>{issuer}</saml:Issuer></samlp:AuthnRequest>')
        comp = zlib.compressobj(9, zlib.DEFLATED, -15)
        return rid, base64.b64encode(comp.compress(xml.encode()) + comp.flush()).decode()

    def sso(self, saml_request, token=None, relay="r-123"):
        h = {"Authorization": f"Bearer {token}"} if token else {}
        return self.api.handle_ex("GET", f"/saml/{self.t['tenant']}/sso?" + urlencode({"SAMLRequest": saml_request, "RelayState": relay}), h)

    def response_from(self, page: bytes):
        form = page.decode()
        fields = dict(re.findall(r'name="(SAMLResponse|RelayState)" value="([^"]*)"', form))
        return base64.b64decode(html.unescape(fields["SAMLResponse"])).decode(), html.unescape(fields.get("RelayState", ""))

    def test_saml(self):
        cl = self.cl
        ada, bo = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        ada_t = self.admin_session("ada", "ada@acme.test")
        people = {}
        for emp, name in (("E-1", "leo"), ("E-2", "mia")):
            _, j = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": emp, "email": f"{name}@acme.test", "display_name": name.title(),
                                                     "department": "Eng"}, client=self.hr, expect=200)
            self.enroll(name, j["enrollment_code"], {"leo": "granite meadow ninety", "mia": "orchid lantern seventeen"}[name])
            people[name] = j["principal"]
        leo_t, mia_t = self.login("leo", "leo@acme.test"), self.login("mia", "mia@acme.test")

        _, sp = cl.call("POST", "/v1/federation/saml-sps", {"name": "Wiki", "slug": "samlwiki", "entity_id": SP, "acs_urls": [ACS],
                                                             "released_roles": ["samlwiki-user"]}, token=ada_t, expect=201)
        cl.call("POST", "/v1/federation/saml-sps", {"name": "Strict", "slug": "strict", "entity_id": "https://strict.example.test/saml",
                                                    "acs_urls": ["https://strict.example.test/acs"], "min_acr": "urn:ucp:acr:phr"}, token=ada_t, expect=201)
        cl.call("POST", "/v1/roles", {"name": "samlwiki-user", "permissions": [{"effect": "ALLOW", "actions": ["sso:samlwiki.sign_in", "sso:strict.sign_in"],
                                      "resource_types": ["application"]}], "risk_rating": "LOW", "owner": ada["principal"], "requestable": False},
                token=ada_t, expect=201)
        cl.call("POST", "/v1/role-assignments", {"principal": people["leo"], "role": "samlwiki-user", "scope": self.t["root_scope"], "justification": "wiki"},
                token=ada_t, expect=201)

        # ---- metadata and certificate ----
        s, meta, hdr = self.api.handle_ex("GET", f"/saml/{self.t['tenant']}/metadata", {})
        self.assertEqual((s, hdr["Content-Type"]), (200, "application/samlmetadata+xml"))
        root = ET.fromstring(meta)
        cert_b64 = root.find(".//ds:X509Certificate", NS).text
        pem = "-----BEGIN CERTIFICATE-----\n" + cert_b64 + "\n-----END CERTIFICATE-----\n"
        self.assertTrue(root.find(".//md:SingleSignOnService", NS).get("Location").endswith("/sso"))

        # ---- SP-initiated SSO ----
        rid, req = self.authn_request()
        s, out, hdr = self.sso(req)
        self.assertEqual(s, 302)
        self.assertIn("/ui/#login?", hdr["Location"])                                                 # sign in first, then resume
        s, page, hdr = self.sso(req, leo_t)
        self.assertEqual(s, 200, page)
        self.assertIn("form-action https://sp.example.test", hdr["Content-Security-Policy"])
        xml, relay = self.response_from(page)
        self.assertEqual(relay, "r-123")
        resp = ET.fromstring(xml)
        self.assertEqual((resp.get("InResponseTo"), resp.get("Destination")), (rid, ACS))
        a = resp.find("saml:Assertion", NS)
        self.assertEqual(a.find("saml:Conditions/saml:AudienceRestriction/saml:Audience", NS).text, SP)
        self.assertEqual(a.find(".//saml:SubjectConfirmationData", NS).get("Recipient"), ACS)
        name_id = a.find("saml:Subject/saml:NameID", NS).text
        self.assertNotIn(people["leo"], xml)                                                          # pairwise NameID, never the platform UID
        attrs = {x.get("Name"): [v.text for v in x.findall("saml:AttributeValue", NS)] for x in a.findall(".//saml:Attribute", NS)}
        self.assertEqual((attrs["email"], attrs["roles"]), (["leo@acme.test"], ["samlwiki-user"]))
        self.assertEqual(a.find(".//saml:AuthnContextClassRef", NS).text, "https://refeds.org/profile/mfa")
        if XMLVerifier is not None:
            verified = XMLVerifier().verify(xml.encode(), x509_cert=pem).signed_xml
            self.assertEqual(verified.find(f"{{{NS['saml']}}}Subject/{{{NS['saml']}}}NameID").text, name_id)
            forged = xml.replace(name_id, "attacker")
            with self.assertRaises(Exception):
                XMLVerifier().verify(forged.encode(), x509_cert=pem)                                  # tampering breaks the signature
        else:
            print("signxml not installed: independent XML-DSig verification skipped")

        # ---- protocol defences ----
        self.assertEqual(self.sso(req, leo_t)[0], 400)                                                 # replayed AuthnRequest
        self.assertEqual(self.sso(self.authn_request(acs="https://evil.example/acs")[1], leo_t)[0], 400)
        self.assertEqual(self.sso(self.authn_request(issuer="https://unknown.example/saml")[1], leo_t)[0], 400)
        self.assertEqual(self.sso(self.authn_request(instant_ns=self.clock.now() - 3600 * 10**9)[1], leo_t)[0], 400)
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(self.clock.now() // 10**9))
        ent = (f'<!DOCTYPE r [<!ENTITY sp "{SP}">]><samlp:AuthnRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="_ent1" '
               f'Version="2.0" IssueInstant="{ts}" AssertionConsumerServiceURL="{ACS}"><saml:Issuer>&sp;</saml:Issuer></samlp:AuthnRequest>')
        comp = zlib.compressobj(9, zlib.DEFLATED, -15)
        self.assertEqual(self.sso(base64.b64encode(comp.compress(ent.encode()) + comp.flush()).decode(), leo_t)[0], 400)   # entities refused

        # ---- the same access decision as every other application ----
        s, out, _ = self.sso(self.authn_request()[1], mia_t)
        self.assertEqual((s, out["error"]), (403, "access_denied"))
        s, out, _ = self.sso(self.authn_request(issuer="https://strict.example.test/saml", acs="https://strict.example.test/acs")[1], leo_t)
        self.assertEqual((s, out["error"]), (401, "interaction_required"))                            # needs a device-key sign-in

        # ---- leavers lose SAML applications with everything else ----
        cl.call("POST", "/v1/hr/events", {"type": "LEAVER", "employee_no": "E-1"}, client=self.hr, expect=200)
        self.assertEqual(self.sso(self.authn_request()[1], leo_t)[0], 302)
        _, ver = cl.call("GET", "/v1/evidence/verify", token=ada_t, expect=200)
        self.assertTrue(ver["ok"], ver)


if __name__ == "__main__":
    unittest.main(verbosity=2)
