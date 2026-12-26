"""SAML 2.0 identity provider adapter (architecture §05.4, §17.8; RGY-PROTO code "SAML").

Web Browser SSO profile: SP-initiated AuthnRequest over HTTP-Redirect (deflate + base64), Response over HTTP-POST
with an enveloped XML signature on the Assertion (RSA-SHA256, exclusive canonicalization), IdP metadata with an
X.509 signing certificate. Access is the same decision as for OpenID Connect applications (`sso:<slug>.sign_in`),
so roles, birthright, leavers, trust, risk and policy govern SAML applications too.

XML is written directly in exclusive-canonical form (namespace declarations where exc-c14n renders them, sorted
attributes, explicit end tags, canonical escaping), so the bytes that are digested and signed are exactly what a
verifier reconstructs. Inbound XML is parsed only after refusing DOCTYPE/ENTITY declarations (no XXE, no entity
expansion).
"""
from __future__ import annotations

import base64
import calendar
import hashlib
import html
import os
import time
import xml.etree.ElementTree as ET
import zlib
from urllib.parse import urlparse

from ucp_kernel import der

from .service import ACR_AAL1, ACR_AAL2, ACR_PHR, FederationError

NS = {"samlp": "urn:oasis:names:tc:SAML:2.0:protocol", "saml": "urn:oasis:names:tc:SAML:2.0:assertion", "ds": "http://www.w3.org/2000/09/xmldsig#",
      "md": "urn:oasis:names:tc:SAML:2.0:metadata"}
EXC_C14N, ENVELOPED = "http://www.w3.org/2001/10/xml-exc-c14n#", "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
RSA_SHA256, SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", "http://www.w3.org/2001/04/xmlenc#sha256"
BINDING_REDIRECT, BINDING_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
NAMEID_PERSISTENT, NAMEID_EMAIL = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent", "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
AC_PASSWORD = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
AC_MFA = "https://refeds.org/profile/mfa"
ACR_TO_SAML = {ACR_AAL1: AC_PASSWORD, ACR_AAL2: AC_MFA, ACR_PHR: "urn:ucp:acr:phr"}
SAML_TO_ACR = {AC_PASSWORD: ACR_AAL1, AC_MFA: ACR_AAL2, "urn:ucp:acr:phr": ACR_PHR}
MAX_REQUEST = 64 * 1024


# ---- canonical XML writer -------------------------------------------------------------------------------------------------
def _text(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\r", "&#xD;")


def _attr(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace('"', "&quot;").replace("\t", "&#x9;").replace("\n", "&#xA;")
            .replace("\r", "&#xD;"))


def el(tag: str, attrs: dict | None = None, *children, ns: dict | None = None) -> str:
    """tag with prefix; ns: {prefix: uri} declarations rendered on this element; attrs: unprefixed attributes."""
    decls = "".join(f' xmlns:{p}="{_attr(u)}"' for p, u in sorted((ns or {}).items()))
    at = "".join(f' {k}="{_attr(str(v))}"' for k, v in sorted((attrs or {}).items()) if v is not None)
    body = "".join(c if c.startswith("<") else _text(c) for c in children if c is not None)
    return f"<{tag}{decls}{at}>{body}</{tag}>"


def _ts(ns: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ns // 1_000_000_000))


def _id() -> str:
    return "_" + os.urandom(20).hex()


# ---- inbound AuthnRequest -----------------------------------------------------------------------------------------------
def parse_redirect_request(saml_request: str) -> dict:
    try:
        raw = base64.b64decode(saml_request)
        if raw.lstrip().startswith(b"<"):
            xml = raw
        else:                                     # bounded: a deflate bomb stops at MAX_REQUEST + 1 bytes, never fully inflates
            d = zlib.decompressobj(-15)
            xml = d.decompress(raw, MAX_REQUEST + 1)
    except (ValueError, zlib.error):
        raise FederationError("invalid_request", "SAMLRequest is not deflated base64", redirectable=False) from None
    if len(xml) > MAX_REQUEST or b"<!DOCTYPE" in xml.upper() or b"<!ENTITY" in xml.upper():
        raise FederationError("invalid_request", "DOCTYPE and ENTITY declarations are not accepted", redirectable=False)
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        raise FederationError("invalid_request", "SAMLRequest is not well-formed XML", redirectable=False) from None
    if root.tag != f"{{{NS['samlp']}}}AuthnRequest" or root.get("Version") != "2.0":
        raise FederationError("invalid_request", "expected a SAML 2.0 AuthnRequest", redirectable=False)
    issuer = root.find("saml:Issuer", NS)
    policy = root.find("samlp:NameIDPolicy", NS)
    ctx = [e.text for e in root.findall("samlp:RequestedAuthnContext/saml:AuthnContextClassRef", NS)]
    return {"id": root.get("ID"), "issue_instant": root.get("IssueInstant"), "acs": root.get("AssertionConsumerServiceURL"),
            "binding": root.get("ProtocolBinding"), "issuer": issuer.text.strip() if issuer is not None and issuer.text else None,
            "force_authn": root.get("ForceAuthn") == "true", "nameid_format": policy.get("Format") if policy is not None else None,
            "authn_context": ctx}


def _instant_ns(s: str) -> int:
    try:
        return calendar.timegm(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")) * 1_000_000_000
    except (TypeError, ValueError):
        raise FederationError("invalid_request", "bad IssueInstant", redirectable=False) from None


class SamlAdapter:
    def __init__(self, container):
        self.c = container
        self.fed = container.federation

    def entity_id(self, tenant: str) -> str:
        return f"{self.fed.issuer_base}/saml/{tenant}"

    # ---- metadata ------------------------------------------------------------------------------------------------
    def metadata_xml(self, call) -> str:
        cert = self.fed.saml_certificate(call)
        eid = self.entity_id(call.ctx.tenant)
        key = el("md:KeyDescriptor", {"use": "signing"},
                 el("ds:KeyInfo", None, el("ds:X509Data", None, el("ds:X509Certificate", None, base64.b64encode(cert).decode())),
                    ns={"ds": NS["ds"]}))
        idp = el("md:IDPSSODescriptor", {"WantAuthnRequestsSigned": "false", "protocolSupportEnumeration": NS["samlp"]}, key,
                 el("md:NameIDFormat", None, NAMEID_PERSISTENT), el("md:NameIDFormat", None, NAMEID_EMAIL),
                 el("md:SingleSignOnService", {"Binding": BINDING_REDIRECT, "Location": f"{eid}/sso"}))
        return el("md:EntityDescriptor", {"entityID": eid}, idp, ns={"md": NS["md"]})

    # ---- SSO -----------------------------------------------------------------------------------------------------
    def sso(self, call, saml_request: str, relay_state: str | None, session_token: str | None, device_id: str | None, ip: str | None) -> dict:
        req = parse_redirect_request(saml_request)
        sp = self.fed.saml_sp_by_entity(call, req["issuer"] or "")
        acs = req["acs"] or sp["redirect_uris"][0]
        if acs not in sp["redirect_uris"]:
            raise FederationError("invalid_request", "AssertionConsumerServiceURL is not registered for this SP", redirectable=False)
        if req["binding"] not in (None, BINDING_POST):
            raise FederationError("invalid_request", "only the HTTP-POST response binding is supported", redirectable=False)
        now = self.c.clock.now()
        if abs(now - _instant_ns(req["issue_instant"])) > 5 * 60 * 1_000_000_000:
            raise FederationError("invalid_request", "the AuthnRequest is too old or from the future", redirectable=False)
        if not req["id"]:
            raise FederationError("invalid_request", "AuthnRequest ID missing", redirectable=False)
        acr_values = [SAML_TO_ACR[x] for x in req["authn_context"] if x in SAML_TO_ACR] or None
        prompt = "login" if req["force_authn"] else None
        # same decision path as OIDC: session, freshness, acr, the application's sign-in action
        grant = self.fed.authorize_assertion(call, session_token, sp, acr_values, prompt, device_id, ip, request_id=f"saml:{sp['client_id']}:{req['id']}")
        return {"acs": acs, "relay_state": relay_state, "response": self._response(call, sp, req, acs, grant)}

    def _response(self, call, sp, req, acs, g) -> str:
        now = self.c.clock.now()
        eid = self.entity_id(call.ctx.tenant)
        aid, rid = _id(), _id()
        fmt = req["nameid_format"] if req["nameid_format"] in (NAMEID_PERSISTENT, NAMEID_EMAIL) else sp.get("nameid_format", NAMEID_PERSISTENT)
        claims = g["claims"]
        if fmt == NAMEID_EMAIL and not claims.get("email"):
            fmt = NAMEID_PERSISTENT
        name_id = claims["email"] if fmt == NAMEID_EMAIL else claims["sub"]
        not_after = _ts(now + 5 * 60 * 1_000_000_000)
        attrs = []
        for name, value in (("email", claims.get("email")), ("name", claims.get("name"))):
            if value:
                attrs.append(el("saml:Attribute", {"Name": name, "NameFormat": "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"},
                                el("saml:AttributeValue", None, value)))
        if claims.get("roles"):
            attrs.append(el("saml:Attribute", {"Name": "roles", "NameFormat": "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"},
                            *[el("saml:AttributeValue", None, r) for r in claims["roles"]]))
        parts = [
            el("saml:Issuer", None, eid),
            None,                                                   # signature goes here (after Issuer)
            el("saml:Subject", None,
               el("saml:NameID", {"Format": fmt, "SPNameQualifier": sp["entity_id"]}, name_id),
               el("saml:SubjectConfirmation", {"Method": "urn:oasis:names:tc:SAML:2.0:cm:bearer"},
                  el("saml:SubjectConfirmationData", {"InResponseTo": req["id"], "NotOnOrAfter": not_after, "Recipient": acs}))),
            el("saml:Conditions", {"NotBefore": _ts(now - 60 * 1_000_000_000), "NotOnOrAfter": not_after},
               el("saml:AudienceRestriction", None, el("saml:Audience", None, sp["entity_id"]))),
            el("saml:AuthnStatement", {"AuthnInstant": _ts(g["auth_time"]), "SessionIndex": g["sid"]},
               el("saml:AuthnContext", None, el("saml:AuthnContextClassRef", None, ACR_TO_SAML[g["acr"]]))),
            el("saml:AttributeStatement", None, *attrs) if attrs else None,
        ]
        a_attrs = {"ID": aid, "IssueInstant": _ts(now), "Version": "2.0"}
        unsigned = el("saml:Assertion", a_attrs, *[p for p in parts if p], ns={"saml": NS["saml"]})
        digest = base64.b64encode(hashlib.sha256(unsigned.encode()).digest()).decode()
        signed_info = el("ds:SignedInfo", None,
                         el("ds:CanonicalizationMethod", {"Algorithm": EXC_C14N}), el("ds:SignatureMethod", {"Algorithm": RSA_SHA256}),
                         el("ds:Reference", {"URI": f"#{aid}"},
                            el("ds:Transforms", None, el("ds:Transform", {"Algorithm": ENVELOPED}), el("ds:Transform", {"Algorithm": EXC_C14N})),
                            el("ds:DigestMethod", {"Algorithm": SHA256}), el("ds:DigestValue", None, digest)),
                         ns={"ds": NS["ds"]})
        sig_value = base64.b64encode(self.fed.saml_sign(call, signed_info.encode())).decode()
        cert = base64.b64encode(self.fed.saml_certificate(call)).decode()
        signature = el("ds:Signature", None, signed_info, el("ds:SignatureValue", None, sig_value),
                       el("ds:KeyInfo", None, el("ds:X509Data", None, el("ds:X509Certificate", None, cert))), ns={"ds": NS["ds"]})
        parts[1] = signature
        assertion = el("saml:Assertion", a_attrs, *[p for p in parts if p], ns={"saml": NS["saml"]})
        status = el("samlp:Status", None, el("samlp:StatusCode", {"Value": "urn:oasis:names:tc:SAML:2.0:status:Success"}))
        return el("samlp:Response", {"Destination": acs, "ID": rid, "InResponseTo": req["id"], "IssueInstant": _ts(now), "Version": "2.0"},
                  el("saml:Issuer", None, eid), status, assertion, ns={"samlp": NS["samlp"], "saml": NS["saml"]})

    @staticmethod
    def post_form(acs: str, response_xml: str, relay_state: str | None, nonce: str) -> str:
        """HTML for the HTTP-POST binding: auto-submits under a strict CSP (script nonce, form-action to the ACS)."""
        fields = f'<input type="hidden" name="SAMLResponse" value="{html.escape(base64.b64encode(response_xml.encode()).decode())}">'
        if relay_state:
            fields += f'<input type="hidden" name="RelayState" value="{html.escape(relay_state)}">'
        return (f'<!doctype html><html><head><meta charset="utf-8"><title>Signing you in…</title></head><body>'
                f'<form method="post" action="{html.escape(acs)}">{fields}<noscript><button type="submit">Continue</button></noscript></form>'
                f'<script nonce="{nonce}">document.forms[0].submit()</script></body></html>')

    @staticmethod
    def post_form_csp(acs: str, nonce: str) -> str:
        u = urlparse(acs)
        return f"default-src 'none'; script-src 'nonce-{nonce}'; form-action {u.scheme}://{u.netloc}; frame-ancestors 'none'; base-uri 'none'"


def certificate_for(cn: str, org: str, spki: bytes, now_ns: int, signer) -> bytes:
    n, e = der.rsa_public_from_spki(spki)
    return der.self_signed_certificate(cn, org, n, e, int.from_bytes(os.urandom(8), "big") >> 1, now_ns - 3600 * 10**9,
                                       now_ns + 10 * 365 * 86400 * 10**9, signer)
