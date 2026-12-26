"""Verifiable credentials end to end: issuance (pre-authorized offer, key proof, SD-JWT VC with pairwise subject and
status list), selective disclosure and key binding at verification, replay/forgery/theft/revocation/expiry
defences, trust frameworks with signed trust lists (two-person admission, anti-rollback, de-listing), credential-
based identity proofing and licence checks bound to the person presenting."""
import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.store import Call, system_call  # noqa: E402
from ucp.core.util import DAY, ManualClock  # noqa: E402
from ucp.credentials import sdjwt  # noqa: E402
from ucp.credentials.wallet import ReferenceWallet  # noqa: E402
from ucp.federation import jose  # noqa: E402
from ucp_kernel.crypto import ed25519  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402

PID, LIC, EMP = "urn:ucp:vct:pid", "urn:ucp:vct:driving_licence", "urn:acme:vct:employee"


class ExternalIssuer:
    """An issuer on another platform: its own key and its own status list."""

    def __init__(self, iss):
        self.iss, self.secret = iss, os.urandom(32)
        self.pub = ed25519.public_key(self.secret)
        self.kid = jose.kid_for(self.pub)
        self.bits = bytearray(1024)
        self.n = 0

    def jwks(self):
        return [jose.jwk(self.pub)]

    def issue(self, wallet, vct, claims, now_s, days=365):
        idx = self.n
        self.n += 1
        plain = {"iss": self.iss, "iat": now_s, "exp": now_s + days * 86400, "vct": vct, "sub": f"urn:pairwise:{os.urandom(8).hex()}",
                 "cnf": {"jwk": wallet.jwk}, "status": {"status_list": {"idx": idx, "uri": f"{self.iss}/status/1"}}}
        wallet.store(sdjwt.issue(plain, claims, self.kid, lambda b: ed25519.sign(self.secret, b)))
        return idx

    def status_jwt(self, uri, now_s):
        return jose.encode({"iss": self.iss, "sub": uri, "iat": now_s, "status_list": {"bits": 1, "lst": sdjwt.encode_status(self.bits)}}, self.kid,
                           lambda b: ed25519.sign(self.secret, b), typ="statuslist+jwt")


class Credentials(Harness, unittest.TestCase):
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

    def now_s(self):
        return self.clock.now() // 10**9

    def obtain(self, wallet, offer, tamper=None):
        base = f"/credentials/{self.t['tenant']}"
        code = offer["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]["pre-authorized_code"]
        _, tok = self.cl.call("POST", base + "/token", {"pre-authorized_code": code}, expect=200)
        aud, nonce = offer["credential_issuer"], tok["c_nonce"]
        if tamper == "aud":
            aud = "https://other.example"
        if tamper == "nonce":
            nonce = "wrong"
        s, out = self.api.handle("POST", base + "/credential", {"Authorization": f"Bearer {tok['access_token']}"},
                                 json.dumps({"proof": {"proof_type": "jwt", "jwt": wallet.proof(aud, nonce, self.now_s())}}).encode())
        if s == 200:
            wallet.store(out["credential"])
        return s, out

    def request(self, token, vct, claims):
        return self.cl.call("POST", "/v1/presentation-requests", {"vct": vct, "claims": claims, "purpose": "check"}, token=token, expect=201)[1]

    def submit(self, req, vp, session=None):
        h = {"Authorization": f"Bearer {session}"} if session else {}
        s, out = self.api.handle("POST", f"/verify/{self.t['tenant']}/presentations/{req['uid']}", h, json.dumps({"vp_token": vp}).encode())
        self.assertEqual(s, 200, out)
        return out

    def test_credentials(self):
        cl = self.cl
        ada, bo = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        self.enroll("bo", bo["enrollment_code"], "another long passphrase")
        ada_t, bo_t = self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test")
        people = {}
        for emp, name in (("E-1", "leo"), ("E-2", "mia")):
            _, j = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": emp, "email": f"{name}@acme.test", "display_name": name.title(),
                                                     "department": "Sales"}, client=self.hr, expect=200)
            self.enroll(name, j["enrollment_code"], {"leo": "granite meadow ninety", "mia": "orchid lantern seventeen"}[name])
            people[name] = j["principal"]
        leo_t, mia_t = self.login("leo", "leo@acme.test"), self.login("mia", "mia@acme.test")

        # ---- issuance: pre-authorized offer, key proof, SD-JWT with pairwise subject ----
        cl.call("POST", "/v1/credential-types", {"vct": EMP, "name": "Employee", "validity_days": 365, "claims": {
            "given_name": "string", "family_name": "string", "department": "string", "employee_no": "string"}}, token=ada_t, expect=201)
        cl.call("POST", "/v1/credential-offers", {"subject": people["leo"], "vct": EMP, "claims": {"given_name": "Leo"}}, token=ada_t, expect=400)
        claims = {"given_name": "Leo", "family_name": "Lindqvist", "department": "Sales", "employee_no": "ZX-90210"}
        mk = lambda: cl.call("POST", "/v1/credential-offers", {"subject": people["leo"], "vct": EMP, "claims": claims}, token=ada_t, expect=201)[1]  # noqa: E731
        wallet = ReferenceWallet()
        self.assertEqual(self.obtain(wallet, mk(), tamper="aud")[0], 409)
        self.assertEqual(self.obtain(wallet, mk(), tamper="nonce")[0], 409)
        offer = mk()
        code = offer["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]["pre-authorized_code"]
        s, out = self.obtain(wallet, offer)
        self.assertEqual(s, 200, out)
        cl.call("POST", f"/credentials/{self.t['tenant']}/token", {"pre-authorized_code": code}, expect=409)     # single use
        import hashlib
        with self.assertRaises(Exception):
            self.c.credentials.offers.get(system_call(self.c.ctx_for(self.t["tenant"]), "t"), hashlib.sha256(code.encode()).hexdigest())   # gone
        o2 = mk()
        c2 = o2["grants"]["urn:ietf:params:oauth:grant-type:pre-authorized_code"]["pre-authorized_code"]
        cl.call("POST", f"/credentials/{self.t['tenant']}/token", {"pre-authorized_code": c2}, expect=200)
        cl.call("POST", f"/credentials/{self.t['tenant']}/token", {"pre-authorized_code": c2}, expect=409)       # no second token
        payload = json.loads(jose.b64u_decode(out["credential"].split("~")[0].split(".")[1]))
        self.assertNotIn(people["leo"], json.dumps(payload))                                                       # never the platform UID
        self.assertNotIn("ZX-90210", json.dumps(payload))                                                         # claims only as digests
        self.assertTrue(payload["sub"].startswith("urn:pairwise:"))
        ctx = self.c.ctx_for(self.t["tenant"])
        self.assertFalse(any("ZX-90210" in json.dumps(d) for (t, s_, k, u), hist in getattr(self.c.aggregates, "_docs", {}).items()
                             for d in (h["doc"] for h in hist) if d and t == ctx.tenant))                       # issuer keeps no claim values

        # ---- verification: selective disclosure, only what was asked, key binding ----
        req = self.request(ada_t, EMP, ["department"])
        res = self.submit(req, wallet.present(req, self.now_s(), extra=["given_name"]))
        self.assertTrue(res["verified"], res)
        self.assertEqual((res["claims"], res["over_disclosed"]), ({"department": "Sales"}, ["given_name"]))
        req2 = self.request(ada_t, EMP, ["department"])
        replay = wallet.present(req, self.now_s())
        self.assertIn("another verifier or request", self.submit(req2, replay)["reason"])                         # nonce bound
        thief = ReferenceWallet()
        thief.credentials = list(wallet.credentials)
        rq = self.request(ada_t, EMP, ["department"])
        self.assertIn("key binding", self.submit(rq, thief.present(rq, self.now_s()))["reason"])                  # copied credential, wrong key
        rq = self.request(ada_t, EMP, ["department"])
        full = wallet.present(rq, self.now_s(), extra=["given_name"]).split("~")
        stripped = "~".join([full[0]] + [d for d in full[1:-1] if d and sdjwt.disclosure_name(d) == "department"] + [""]) + full[-1]
        self.assertIn("does not cover", self.submit(rq, stripped)["reason"])                                      # changed after binding
        rq = self.request(ada_t, EMP, ["department"])
        h_, p_, sig_ = wallet.credentials[-1].split("~")[0].split(".")
        pl = json.loads(jose.b64u_decode(p_))
        pl["exp"] += 10 * 365 * 86400
        tampered_cred = ".".join([h_, jose.b64u(json.dumps(pl).encode()), sig_]) + "~" + wallet.credentials[-1].split("~", 1)[1]
        tw = ReferenceWallet()
        tw.secret, tw.jwk, tw.credentials = wallet.secret, wallet.jwk, [tampered_cred]
        self.assertIn("issuer signature", self.submit(rq, tw.present(rq, self.now_s()))["reason"])                # payload altered
        req3 = self.request(ada_t, EMP, ["department"])
        vp = wallet.present(req3, self.now_s())
        forged = vp.split("~")
        forged.insert(1, sdjwt.make_disclosure("department", "Executive Board"))
        self.assertIn("not issued", self.submit(req3, "~".join(forged))["reason"])
        req4 = self.request(ada_t, EMP, ["employee_no"])
        self.assertIn("not disclosed", self.submit(req4, wallet.present({**req4, "requested": [{"vct": EMP, "claims": ["department"]}]},
                                                                         self.now_s()))["reason"])

        # ---- revocation through the status list ----
        cid = next(u for u in self.c.credentials.issued.find(system_call(ctx, "t"), "subject", people["leo"]))
        cl.call("POST", f"/v1/credentials/{cid}/revoke", {"reason": "left"}, token=ada_t, expect=200)
        req5 = self.request(ada_t, EMP, ["department"])
        self.assertIn("revoked", self.submit(req5, wallet.present(req5, self.now_s()))["reason"])
        _, st = cl.call("GET", f"/credentials/{self.t['tenant']}/status/1", expect=200)
        issuer_pub = self.c.credentials.public_key(system_call(ctx, "t"))
        sl = jose.decode(st["status_list"], lambda kid, data, sig: ed25519.verify(issuer_pub, data, sig), typ="statuslist+jwt")
        idx = self.c.credentials.issued.get(system_call(ctx, "t"), cid)[0]["status_idx"]
        self.assertEqual(sdjwt.status_bit(sl["status_list"]["lst"], idx), 1)                                     # anyone can check it

        # ---- trust frameworks: two people, signed trust lists, anti-rollback ----
        eid, dmv = ExternalIssuer("https://eid.example.gov"), ExternalIssuer("https://dmv.example.gov")
        self.issuers_by_name = {eid.iss: eid, dmv.iss: dmv}
        self.c.credentials.status_resolver = lambda uri: self.issuers_by_name[uri.rsplit("/status/", 1)[0]].status_jwt(uri, self.now_s())
        op = os.urandom(32)
        cl.call("POST", "/v1/trust-frameworks", {"id": "eu-wallet", "operator_public_key": ed25519.public_key(op).hex(), "accepted_vcts": [PID, LIC],
                                                 "assurance_map": {"HIGH": "IAL2"}}, token=ada_t, expect=201)
        tl = lambda seq, issuers: jose.encode({"seq": seq, "issuers": issuers}, "op", lambda b: ed25519.sign(op, b), typ="trustlist+jwt")  # noqa: E731
        entries = [{"iss": eid.iss, "jwks": eid.jwks(), "vcts": [PID, EMP], "assurance": "HIGH"},
                   {"iss": dmv.iss, "jwks": dmv.jwks(), "vcts": [LIC], "assurance": "SUBSTANTIAL"}]
        cl.call("POST", "/v1/trust-frameworks/eu-wallet/trust-list", {"trust_list": tl(1, entries)}, token=ada_t, expect=409)   # not yet active
        cl.call("POST", "/v1/trust-frameworks/eu-wallet/approve", token=ada_t, expect=409)
        cl.call("POST", "/v1/trust-frameworks/eu-wallet/approve", token=bo_t, expect=200)
        forged_tl = jose.encode({"seq": 1, "issuers": entries}, "op", lambda b: ed25519.sign(os.urandom(32), b), typ="trustlist+jwt")
        cl.call("POST", "/v1/trust-frameworks/eu-wallet/trust-list", {"trust_list": forged_tl}, token=ada_t, expect=409)
        _, imp = cl.call("POST", "/v1/trust-frameworks/eu-wallet/trust-list", {"trust_list": tl(1, entries)}, token=ada_t, expect=200)
        self.assertEqual(imp["issuers"], [dmv.iss, eid.iss])
        cl.call("POST", "/v1/trust-frameworks/eu-wallet/trust-list", {"trust_list": tl(1, entries)}, token=ada_t, expect=409)    # rollback
        self.assertEqual(self.c.credentials.issuers.get(system_call(ctx, "t"), eid.iss)[0]["vcts"], [PID])   # only types the framework accepts

        # ---- credential-based proofing: a HIGH PID presented by the person themselves ----
        leo_w = ReferenceWallet()
        eid.issue(leo_w, PID, {"given_name": "Leo", "family_name": "Lindqvist", "birth_date": "1990-04-01", "nationality": "SE"}, self.now_s())
        dmv.issue(leo_w, LIC, {"document_number": "DL-7781", "categories": ["B"], "expiry_date": "2031-06-30"}, self.now_s())
        self.c.consent.record_lawful_basis(system_call(ctx, "t"), "identity_verification", "LEGAL_OBLIGATION", ["EU-GDPR"], ada["principal"])
        anon = self.request(leo_t, PID, ["given_name", "family_name", "birth_date"])
        self.assertTrue(self.submit(anon, leo_w.present(anon, self.now_s()))["verified"])                        # verified, but nobody signed in
        _, pc = cl.call("POST", "/v1/me/proofing", {}, token=leo_t, expect=201)
        cl.call("POST", f"/v1/me/proofing/{pc['uid']}/evidence", {"type": "CREDENTIAL", "payload": {"request_id": anon["uid"]}}, token=leo_t, expect=409)
        pid_req = self.request(leo_t, PID, ["given_name", "family_name", "birth_date"])
        self.assertEqual(self.submit(pid_req, leo_w.present(pid_req, self.now_s()), session=leo_t)["presenter"], people["leo"])
        _, done = cl.call("POST", f"/v1/me/proofing/{pc['uid']}/evidence", {"type": "CREDENTIAL", "payload": {"request_id": pid_req["uid"]}},
                          token=leo_t, expect=200)
        self.assertEqual((done["state"], done["ial_achieved"]), ("DETERMINED", "IAL2"))
        _, me = cl.call("GET", "/v1/me", token=leo_t, expect=200)
        self.assertEqual(me["attributes"]["legal_name"], "Leo Lindqvist")

        lite = ExternalIssuer("https://eid-lite.example")
        self.issuers_by_name[lite.iss] = lite
        cl.call("POST", "/v1/trusted-issuers", {"iss": lite.iss, "jwks": lite.jwks(), "vcts": [PID], "assurance": "SUBSTANTIAL"}, token=ada_t, expect=201)
        lite_w = ReferenceWallet()
        lite.issue(lite_w, PID, {"given_name": "Leo", "family_name": "Lindqvist", "birth_date": "1990-04-01"}, self.now_s())
        lr = self.request(leo_t, PID, ["given_name", "family_name", "birth_date"])
        self.assertTrue(self.submit(lr, lite_w.present(lr, self.now_s()), session=leo_t)["verified"])
        _, pc2 = cl.call("POST", "/v1/me/proofing", {}, token=leo_t, expect=201)
        cl.call("POST", f"/v1/me/proofing/{pc2['uid']}/evidence", {"type": "CREDENTIAL", "payload": {"request_id": lr["uid"]}}, token=leo_t,
                expect=409)                                                                                       # SUBSTANTIAL is not enough for IAL2

        # ---- licences: bound to the driver who presents them; issuer must be accredited for the type ----
        lic_req = self.request(bo_t, LIC, ["document_number", "categories", "expiry_date"])
        self.submit(lic_req, leo_w.present(lic_req, self.now_s()), session=mia_t)                                  # Mia submits Leo's licence
        cl.call("POST", "/v1/vehicles/none/driver-authorizations", {"driver": people["leo"], "licence_presentation": lic_req["uid"],
                                                                    "valid_until": self.clock.now() + DAY}, token=bo_t, expect=409)
        lic_req = self.request(bo_t, LIC, ["document_number", "categories", "expiry_date"])
        self.submit(lic_req, leo_w.present(lic_req, self.now_s()), session=leo_t)
        lic = self.c.mobility.licence_from_credential(self.c.credentials.verified_for(Call(ctx=ctx, actor=bo["principal"]), lic_req["uid"],
                                                                                        people["leo"], LIC))
        self.assertEqual((lic["categories"], lic["source"]), (["B"], f"vc:{dmv.iss}"))
        fake = ExternalIssuer("https://dmv.example.gov")                                                           # same name, other key
        fake_w = ReferenceWallet()
        fake.issue(fake_w, LIC, {"document_number": "X", "categories": ["B"], "expiry_date": "2031-01-01"}, self.now_s())
        r = self.request(bo_t, LIC, ["categories"])
        self.assertIn("not trusted", self.submit(r, fake_w.present(r, self.now_s()))["reason"])
        dmv_pid = ReferenceWallet()
        dmv.issue(dmv_pid, PID, {"given_name": "X", "family_name": "Y", "birth_date": "2000-01-01"}, self.now_s())
        r = self.request(bo_t, PID, ["given_name"])
        self.assertIn("not trusted", self.submit(r, dmv_pid.present(r, self.now_s()))["reason"])                  # DMV not accredited for PID
        dmv.bits[0] |= 1                                                                                          # the DMV revokes Leo's licence
        r = self.request(bo_t, LIC, ["categories"])
        self.assertIn("revoked", self.submit(r, leo_w.present(r, self.now_s()))["reason"])

        # ---- de-listing: a later trust list without the issuer suspends it ----
        cl.call("POST", "/v1/trust-frameworks/eu-wallet/trust-list", {"trust_list": tl(2, entries[:1])}, token=ada_t, expect=200)
        dmv.bits[0] = 0
        r = self.request(bo_t, LIC, ["categories"])
        self.assertIn("not trusted", self.submit(r, leo_w.present(r, self.now_s()))["reason"])

        # ---- expiry ----
        short_w = ReferenceWallet()
        eid.issue(short_w, PID, {"given_name": "Old", "family_name": "Card", "birth_date": "1950-01-01"}, self.now_s(), days=1)
        self.clock.advance(2 * 86400)
        ada_t = self.admin_session("ada", "ada@acme.test")
        r = self.request(ada_t, PID, ["given_name"])
        self.assertIn("expired", self.submit(r, short_w.present(r, self.now_s()))["reason"])
        _, ver = cl.call("GET", "/v1/evidence/verify", token=ada_t, expect=200)
        self.assertTrue(ver["ok"], ver)


if __name__ == "__main__":
    unittest.main(verbosity=2)
