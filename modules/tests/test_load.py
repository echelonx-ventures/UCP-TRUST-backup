"""Performance gates (§29.4.1 Performance, Scale): a short open-loop load run against a separate server process with
the §24.7.2 decision budget, plus correctness of the caches that made the budget reachable — the compiled policy
bundle is rebuilt when another process changes the catalog (and within the TTL even if a generation bump was lost),
and generated client secrets use a fast verifier, upgrading older scrypt verifiers on use."""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
import loadtest  # noqa: E402
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.authentication import factors  # noqa: E402
from ucp.core.errors import Unauthenticated  # noqa: E402
from ucp.core.store import Call, system_call  # noqa: E402
from ucp.policy import service as policy_service  # noqa: E402

from tests.harness import Client  # noqa: E402


class Load(unittest.TestCase):
    def test_load_gates(self):
        rep = loadtest.run(users=300, reports=250, rate=40, duration=8, http_p99_ms=250, workers=16)
        self.assertTrue(rep["ok"], rep["breaches"])
        self.assertEqual(rep["http"]["error_rate"], 0)
        self.assertLessEqual(rep["in_process"]["decision"]["p99_ms"], 10.0 * loadtest.SLACK)
        self.assertEqual(set(rep["in_process"]["decision"]["outcomes"]) - {"PERMIT", "DENY", "CHALLENGE", "PERMIT_WITH_OBLIGATIONS"}, set())


class CacheCorrectness(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="ucp-cache-test-")
        self.mk = bytes(range(32))

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_bundle_follows_other_processes(self):
        a = Container(profile="sqlite", data_dir=self.dir, master_key=self.mk, platform_key="pk")
        _, t = Client(Api(a)).call("POST", "/v1/platform/tenants", {"name": "C", "sovereign": "eu", "admins": [
            {"email": "a@c.test", "display_name": "A"}, {"email": "b@c.test", "display_name": "B"}]}, platform="pk", expect=201)
        b = Container(profile="sqlite", data_dir=self.dir, master_key=self.mk, platform_key="pk")      # a second process
        ctx = a.ctx_for(t["tenant"])
        sa, sb = system_call(ctx, "a"), system_call(ctx, "b")
        user = t["admins"][0]["principal"]
        tok = a.authn._new_session(sa, user, "AAL2", ["pwd", "otp"], False, "d", "10.0.0.1")["token"]
        req = {"session_token": tok, "action": "doc:file.read", "resource": {"type": "document", "scope": t["root_scope"]},
               "context": {"ip": "10.0.0.1", "device_id": "d"}, "supported_obligations": ["LOG_ENHANCED", "RECORD_SESSION"]}
        pep = Call(ctx=ctx, actor="pep")
        self.assertEqual(a.decisions.decide(pep, req)["outcome"], "DENY")               # unknown action; bundle now cached in a
        b.entitlements.register_action(sb, "doc:file.read", ["document"], "LOW", "READ_ONLY")
        b.entitlements.define_role(sb, "doc-reader", [{"effect": "ALLOW", "actions": ["doc:file.read"], "resource_types": ["document"]}],
                                   "LOW", t["admins"][1]["principal"])
        iga = Call(ctx=ctx, actor=b.system(ctx)["iga_principal"])
        b.entitlements.assign(iga, b.system(ctx)["iga_grant"], user, "doc-reader", t["root_scope"], justification="test")
        self.assertTrue(a.decisions.decide(pep, req)["outcome"].startswith("PERMIT"))    # a sees b's catalog change at once
        # a change whose generation bump was lost (writer died in between) is picked up within the TTL
        doc, v = b.entitlements.roles.get(sb, "doc-reader")
        b.aggregates.save(ctx, "role", "doc-reader", v, {**doc, "permissions": [{**doc["permissions"][0], "effect": "DENY"}]}, [])
        self.assertTrue(a.decisions.decide(pep, req)["outcome"].startswith("PERMIT"))    # still the cached bundle
        old = policy_service.BUNDLE_TTL_S
        policy_service.BUNDLE_TTL_S = 0
        try:
            self.assertEqual(a.decisions.decide(pep, req)["outcome"], "DENY")
        finally:
            policy_service.BUNDLE_TTL_S = old

    def test_client_secret_verifiers(self):
        c = Container(platform_key="pk")
        _, t = Client(Api(c)).call("POST", "/v1/platform/tenants", {"name": "S", "sovereign": "eu", "admins": [
            {"email": "a@s.test", "display_name": "A"}, {"email": "b@s.test", "display_name": "B"}]}, platform="pk", expect=201)
        ctx = c.ctx_for(t["tenant"])
        sc = system_call(ctx, "t")
        pid = t["admins"][0]["principal"]
        cid, secret = c.authn.create_client(sc, pid)
        self.assertEqual(c.authn.clients.get(sc, cid)[0]["verifier"]["alg"], "SHA256-SALTED")
        self.assertEqual(c.authn.authenticate_client(sc, cid, secret), pid)
        with self.assertRaises(Unauthenticated):
            c.authn.authenticate_client(sc, cid, secret[:-1] + ("A" if secret[-1] != "A" else "B"))
        doc, v = c.authn.clients.get(sc, cid)                                              # a verifier from before the change
        c.authn.clients.update(sc, cid, v, {**doc, "verifier": factors.hash_password(secret)}, "test.old_verifier", {})
        with self.assertRaises(Unauthenticated):
            c.authn.authenticate_client(sc, cid, "wrong")
        self.assertEqual(c.authn.clients.get(sc, cid)[0]["verifier"]["alg"], "SCRYPT")    # a failure does not upgrade
        self.assertEqual(c.authn.authenticate_client(sc, cid, secret), pid)
        self.assertEqual(c.authn.clients.get(sc, cid)[0]["verifier"]["alg"], "SHA256-SALTED")
        self.assertNotIn(secret, str(c.authn.clients.get(sc, cid)[0]))


if __name__ == "__main__":
    unittest.main()
