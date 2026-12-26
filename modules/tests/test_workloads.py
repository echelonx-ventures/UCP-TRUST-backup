"""Machine and workload identity end to end: attested, key-bound, short-lived workload credentials (WAL3); signed
workload requests; secrets readable only by attested workloads of allowed services; transaction tokens that stop
confused deputies; key-bound API clients instead of static secrets; federation with another trust domain."""
import base64
import hashlib
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core import signed_request  # noqa: E402
from ucp.core.util import ManualClock, canonical_json  # noqa: E402
from ucp_kernel.crypto import ed25519  # noqa: E402
from ucp_memory.security_compute import MemoryComputeRuntime  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402

B = lambda b: base64.b64encode(b).decode()  # noqa: E731


class Workload:
    def __init__(self, test, service):
        self.t, self.service, self.secret = test, service, os.urandom(32)
        self.pub = ed25519.public_key(self.secret).hex()
        self.uid = None

    def attest(self, runtime, dep, platform="k8s-eu", expect=200, proof_key=None):
        cl = self.t.cl
        _, n = cl.call("POST", "/v1/workload/challenge", {"service": self.service}, expect=200)
        ev = runtime.attest(dep, bytes.fromhex(n["nonce"]))
        proof = ed25519.sign(proof_key or self.secret, ev["evidence"])
        s, cred = cl.call("POST", "/v1/workload/credential", {"service": self.service, "platform": platform, "public_key": self.pub,
                                                              "evidence": {"evidence": B(ev["evidence"]), "signature": B(ev["signature"])},
                                                              "proof": B(proof)})
        self.t.assertEqual(s, expect, cred)
        if s == 200:
            self.uid = cred["workload"]
        return cred

    def call(self, method, path, body=None, headers=None, expect=None):
        raw = json.dumps(body).encode() if body is not None else b""
        h = {"X-Tenant": self.t.t["tenant"], "Authorization": signed_request.sign(self.secret, "Workload", self.uid, method, path, raw,
                                                                                  self.t.clock.now()), **(headers or {})}
        s, out = self.t.api.handle(method, path, h, raw, "10.3.3.3")
        if expect is not None:
            self.t.assertEqual(s, expect, out)
        return s, out


class Workloads(Harness, unittest.TestCase):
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

    def test_workloads(self):
        cl = self.cl
        ada, bo = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        self.enroll("bo", bo["enrollment_code"], "another long passphrase")
        ada_t, bo_t = self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test")
        _, leo = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "E-1", "email": "leo@acme.test", "display_name": "Leo",
                                                   "department": "Finance"}, client=self.hr, expect=200)
        self.enroll("leo", leo["enrollment_code"], "granite meadow ninety")
        leo_t = self.login("leo", "leo@acme.test")

        # ---- a compute platform that attests what it runs ----
        signer = os.urandom(32)
        runtime = MemoryComputeRuntime({"ci": ed25519.public_key(signer)})
        artifact = b"billing-service:1.4.2"
        deploy = lambda art, place="eu-west-a": runtime.deploy(self.c.ctx_for(self.t["tenant"]), {  # noqa: E731
            "artifact": art, "signature": ed25519.sign(signer, hashlib.sha256(art).digest()), "signer": "ci", "placement": place})
        cl.call("POST", "/v1/compute-platforms", {"name": "k8s-eu", "attestation_public_key": runtime.attestation_public_key().hex(),
                                                  "placements": ["eu-west-a", "eu-central-b"]}, token=ada_t, expect=201)
        digest = hashlib.sha256(artifact).hexdigest()
        cl.call("POST", "/v1/services", {"name": "x", "owner": ada["principal"], "attestation_policy": {"platforms": ["k8s-eu"]}}, token=ada_t, expect=400)
        _, billing = cl.call("POST", "/v1/services", {"name": "billing", "owner": ada["principal"], "credential_ttl_s": 600,
                                                      "attestation_policy": {"platforms": ["k8s-eu"], "artifact_digests": [digest], "placements": ["eu-west-a"]}},
                             token=ada_t, expect=201)
        reports_art = b"reports-service:2.0.0"
        _, reports = cl.call("POST", "/v1/services", {"name": "reports", "owner": bo["principal"], "credential_ttl_s": 600,
                                                      "attestation_policy": {"platforms": ["k8s-eu"], "artifact_digests": [hashlib.sha256(reports_art).hexdigest()]}},
                             token=ada_t, expect=201)
        self.assertEqual(billing["spiffe_id"], f"ucp://{self.t['tenant']}.eu.ucp/billing")

        # ---- attested, key-bound, short-lived credentials ----
        dep = deploy(artifact)
        wb = Workload(self, billing["uid"])
        wb.attest(runtime, deploy(b"billing-service:9.9.9-tampered"), expect=409)                      # artifact not in policy
        wb.attest(runtime, deploy(artifact, "eu-central-b"), expect=409)                               # placement not in policy
        wb.attest(runtime, dep, expect=409, proof_key=os.urandom(32))                                  # key not proven
        cred = wb.attest(runtime, dep)
        self.assertEqual(cred["wal"], "WAL3")
        issuer = bytes.fromhex(cl.call("GET", "/v1/workload/issuer-key", expect=200)[1]["public_key"])
        self.assertTrue(ed25519.verify(issuer, canonical_json({k: v for k, v in cred.items() if k != "signature"}).encode(), base64.b64decode(cred["signature"])))
        _, n = cl.call("POST", "/v1/workload/challenge", {"service": billing["uid"]}, expect=200)
        ev = runtime.attest(dep, bytes.fromhex(n["nonce"]))
        body = {"service": billing["uid"], "platform": "k8s-eu", "public_key": wb.pub, "evidence": {"evidence": B(ev["evidence"]), "signature": B(ev["signature"])},
                "proof": B(ed25519.sign(wb.secret, ev["evidence"]))}
        cl.call("POST", "/v1/workload/credential", body, expect=200)
        cl.call("POST", "/v1/workload/credential", body, expect=409)                                   # nonce used
        _, n = cl.call("POST", "/v1/workload/challenge", {"service": billing["uid"]}, expect=200)
        ev = runtime.attest(dep, bytes.fromhex(n["nonce"]))                                            # fresh nonce, forged signature
        forged = dict(body, evidence={"evidence": B(ev["evidence"]), "signature": B(ed25519.sign(os.urandom(32), ev["evidence"]))},
                      proof=B(ed25519.sign(wb.secret, ev["evidence"])))
        cl.call("POST", "/v1/workload/credential", forged, expect=409)                                 # not the platform's signature

        # ---- secrets only for attested workloads of allowed services ----
        cl.call("POST", "/v1/secrets", {"path": "db/billing", "value": "s3cr3t-pw", "allowed_services": [billing["uid"]]}, token=ada_t, expect=201)
        _, sec = wb.call("GET", "/v1/workload/secrets/db/billing", expect=200)
        self.assertEqual(sec["value"], "s3cr3t-pw")
        wr = Workload(self, reports["uid"])
        wr.attest(runtime, deploy(reports_art))
        wr.call("GET", "/v1/workload/secrets/db/billing", expect=409)
        self.assertFalse(any("s3cr3t" in json.dumps(r) for r in self.c.evidence.query(self.c.ctx_for(self.t["tenant"]))))   # never in evidence

        # ---- credentials expire; renewal means attesting again ----
        self.clock.advance(601)
        wb.call("GET", "/v1/workload/secrets/db/billing", expect=401)
        first = wb.uid
        wb.attest(runtime, dep)
        self.assertEqual(wb.uid, first)                                                                # same workload, renewed
        wr.attest(runtime, deploy(reports_art))
        leo_t = self.login("leo", "leo@acme.test")
        ada_t, bo_t = self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test")

        # ---- transaction tokens: no confused deputies ----
        wr.call("GET", f"/v1/workload/subject-profile/{leo['principal']}?purpose=invoice", expect=409)   # no transaction
        wb.call("POST", "/v1/workload/transaction-tokens", {"audience": "reports", "purpose": "invoice"}, expect=409)   # no subject involvement
        _, txn = wb.call("POST", "/v1/workload/transaction-tokens", {"audience": "reports", "purpose": "invoice", "subject_session_token": leo_t}, expect=201)
        hdr = {"X-Transaction-Token": B(json.dumps(txn).encode())}
        _, prof = wr.call("GET", f"/v1/workload/subject-profile/{leo['principal']}?purpose=invoice", headers=hdr, expect=200)
        self.assertEqual(prof["display_name"], "Leo")
        wr.call("GET", f"/v1/workload/subject-profile/{ada['principal']}?purpose=invoice", headers=hdr, expect=409)   # other subject
        wr.call("GET", f"/v1/workload/subject-profile/{leo['principal']}?purpose=marketing", headers=hdr, expect=409)  # other purpose
        wb.call("GET", f"/v1/workload/subject-profile/{leo['principal']}?purpose=invoice", headers=hdr, expect=409)    # not addressed to billing
        tampered = dict(txn, sub=ada["principal"])
        wr.call("GET", f"/v1/workload/subject-profile/{ada['principal']}?purpose=invoice",
                headers={"X-Transaction-Token": B(json.dumps(tampered).encode())}, expect=409)
        wr.call("POST", "/v1/workload/transaction-tokens", {"audience": "billing", "purpose": "marketing", "upstream": txn}, expect=409)   # purpose fixed
        _, down = wr.call("POST", "/v1/workload/transaction-tokens", {"audience": "billing", "purpose": "invoice", "upstream": txn}, expect=201)
        self.assertEqual(len(down["chain"]), 2)

        # ---- key-bound API clients replace static secrets ----
        cl.call("POST", "/v1/machine-clients", {"name": "hr2", "actions": ["ucp:hr.event"]}, token=ada_t, expect=400)
        hr_key = os.urandom(32)
        _, kc = cl.call("POST", "/v1/machine-clients", {"name": "hr2", "actions": ["ucp:hr.event"], "public_key": ed25519.public_key(hr_key).hex()},
                        token=ada_t, expect=201)
        self.assertEqual(kc["wal"], "WAL2")
        raw = json.dumps({"type": "JOINER", "employee_no": "E-9", "email": "nia@acme.test", "display_name": "Nia", "department": "Finance"}).encode()
        ts = self.clock.now()
        h = {"X-Tenant": self.t["tenant"], "Authorization": signed_request.sign(hr_key, "KeyClient", kc["client_id"], "POST", "/v1/hr/events", raw, ts)}
        self.assertEqual(self.api.handle("POST", "/v1/hr/events", h, raw)[0], 200)
        self.assertEqual(self.api.handle("POST", "/v1/hr/events", h, raw)[0], 401)                    # replayed
        h["Authorization"] = signed_request.sign(os.urandom(32), "KeyClient", kc["client_id"], "POST", "/v1/hr/events", raw, self.clock.now())
        self.assertEqual(self.api.handle("POST", "/v1/hr/events", h, raw)[0], 401)                    # wrong key
        _, legacy = cl.call("POST", "/v1/machine-clients", {"name": "old", "actions": ["ucp:hr.event"], "legacy": True}, token=ada_t, expect=201)
        self.assertEqual((legacy["wal"], legacy["restricted_tier"]), ("WAL0", True))

        # ---- federation with another trust domain: two people, attenuated assurance ----
        foreign_issuer = os.urandom(32)
        cl.call("POST", "/v1/trust-federations", {"domain": "partner.example", "issuer_public_key": ed25519.public_key(foreign_issuer).hex(),
                                                  "mapping": {"etl": "reports"}, "max_wal": "WAL2"}, token=ada_t, expect=201)
        fw_key = os.urandom(32)
        fbody = {"sub": "ucp://partner.example/etl", "public_key": ed25519.public_key(fw_key).hex(), "wal": "WAL3", "trust_domain": "partner.example",
                 "not_after": self.clock.now() + 120 * 10**9}
        fcred = {**fbody, "signature": B(ed25519.sign(foreign_issuer, canonical_json(fbody).encode()))}
        proof = B(ed25519.sign(fw_key, canonical_json(fbody).encode()))
        cl.call("POST", "/v1/workload/federated-exchange", {"credential": fcred, "proof": proof}, expect=409)   # not yet approved
        cl.call("POST", "/v1/trust-federations/partner.example/approve", token=ada_t, expect=409)           # same person
        cl.call("POST", "/v1/trust-federations/partner.example/approve", token=bo_t, expect=200)
        other = {**fbody, "sub": "ucp://partner.example/other"}
        cl.call("POST", "/v1/workload/federated-exchange", {"credential": {**other, "signature": B(ed25519.sign(foreign_issuer, canonical_json(other).encode()))},
                                                            "proof": B(ed25519.sign(fw_key, canonical_json(other).encode()))}, expect=409)  # unmapped service
        cl.call("POST", "/v1/workload/federated-exchange", {"credential": {**fbody, "signature": B(ed25519.sign(os.urandom(32), canonical_json(fbody).encode()))},
                                                            "proof": proof}, expect=409)                # not the federated issuer
        cl.call("POST", "/v1/workload/federated-exchange", {"credential": fcred, "proof": B(ed25519.sign(os.urandom(32), canonical_json(fbody).encode()))},
                expect=409)                                                                             # presenter lacks the key
        _, local = cl.call("POST", "/v1/workload/federated-exchange", {"credential": fcred, "proof": proof}, expect=200)
        self.assertEqual((local["wal"], local["service"], local["not_after"] <= fbody["not_after"]), ("WAL2", reports["uid"], True))
        fw = Workload(self, reports["uid"])
        fw.secret, fw.pub, fw.uid = fw_key, fbody["public_key"], local["workload"]
        cl.call("POST", "/v1/secrets", {"path": "reports/key", "value": "r", "allowed_services": [reports["uid"]]}, token=ada_t, expect=201)
        fw.call("GET", "/v1/workload/secrets/reports/key", expect=409)                                  # secret needs WAL3
        wr.call("GET", "/v1/workload/secrets/reports/key", expect=200)

        # ---- retiring a service revokes its workloads at once ----
        cl.call("POST", f"/v1/services/{billing['uid']}/retire", token=ada_t, expect=200)
        wb.call("GET", "/v1/workload/secrets/db/billing", expect=401)
        _, ver = cl.call("GET", "/v1/evidence/verify", token=bo_t, expect=200)
        self.assertTrue(ver["ok"], ver)


if __name__ == "__main__":
    unittest.main(verbosity=2)
