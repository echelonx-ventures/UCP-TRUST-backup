"""Unit tests: factors, trust and risk math, authority attenuation, state machines, and the FF-NEUTRAL
architecture fitness function (no domain module depends on a concrete provider)."""
import ast
import json
import os
import pathlib
import sys
import unittest
from decimal import Decimal

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.app.container import Container  # noqa: E402
from ucp.authentication import factors  # noqa: E402
from ucp.core.errors import AlreadyExists, GuardFailed, IllegalTransition  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import DAY, ManualClock  # noqa: E402
from ucp.risk import service as risk  # noqa: E402
from ucp.trust.service import TrustService, freshness, level_for  # noqa: E402


class Factors(unittest.TestCase):
    def test_totp_rfc6238_sha1_vectors(self):
        secret = b"12345678901234567890"
        for t, code in [(59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (2000000000, "69279037")]:
            self.assertEqual(factors.totp_at(secret, t // 30, digits=8), code)

    def test_totp_window_and_replay(self):
        secret = b"12345678901234567890"
        now = 1_000_000_000 * 1_000_000_000
        code = factors.totp_at(secret, factors.totp_step(now))
        step = factors.totp_verify(secret, code, now, None)
        self.assertIsNotNone(step)
        self.assertIsNone(factors.totp_verify(secret, code, now, step))           # replay rejected
        self.assertIsNone(factors.totp_verify(secret, code, now + 120 * 1_000_000_000, None))   # outside window

    def test_password_verifier(self):
        v = factors.hash_password("correct horse battery")
        self.assertTrue(factors.verify_password("correct horse battery", v))
        self.assertFalse(factors.verify_password("correct horse batterz", v))
        self.assertNotIn("correct", str(v))
        self.assertTrue(factors.password_problems("short"))
        self.assertTrue(factors.password_problems("password1234"))
        self.assertTrue(factors.password_problems("alice-is-the-best", "alice@x.test"))


class TrustMath(unittest.TestCase):
    def test_freshness_halves_per_half_life(self):
        self.assertEqual(freshness(0, 100), Decimal(1))
        self.assertEqual(freshness(100, 100), Decimal("0.5"))

    def test_levels_require_confidence(self):
        self.assertEqual(level_for(Decimal("0.95"), Decimal("0.9")), "T5")
        self.assertEqual(level_for(Decimal("0.95"), Decimal("0.4")), "T2")
        self.assertEqual(level_for(Decimal("0.10"), Decimal("0.9")), "T0")

    def test_negative_evidence_weighs_more(self):
        clk = ManualClock()
        ts = TrustService(clk)
        now = clk.now()
        pos = ts.compute([{"dim": "D-BEH", "pol": 1, "mag": "0.5", "rho": "1", "at": now, "reason": "x"}], "ACCESS")
        neg = ts.compute([{"dim": "D-BEH", "pol": 1, "mag": "0.5", "rho": "1", "at": now, "reason": "x"},
                          {"dim": "D-BEH", "pol": -1, "mag": "0.5", "rho": "1", "at": now, "reason": "y"}], "ACCESS")
        self.assertLess(Decimal(neg["dimensions"]["D-BEH"]["score"]), Decimal("0.5"))
        self.assertGreater(Decimal(pos["dimensions"]["D-BEH"]["score"]), Decimal("0.5"))

    def test_floor_caps_composite(self):
        clk = ManualClock()
        ts = TrustService(clk)
        now = clk.now()
        sig = [{"dim": "D-IDA", "pol": 1, "mag": "1", "rho": "1", "at": now, "reason": "id"},
               {"dim": "D-AUS", "pol": 1, "mag": "0.2", "rho": "1", "at": now, "reason": "weak"}]
        admin = ts.compute(sig, "ADMIN")
        self.assertEqual(admin["floors_failed"], ["D-AUS"])
        self.assertLessEqual(Decimal(admin["score"]), Decimal(admin["dimensions"]["D-AUS"]["score"]))


class RiskMath(unittest.TestCase):
    def test_functions(self):
        self.assertEqual(risk.ramp(2, 3, 10), 0.0)
        self.assertEqual(risk.ramp(10, 3, 10), 1.0)
        self.assertAlmostEqual(risk.decay(7, 7), 0.5)
        self.assertEqual(risk.novelty(0, 0), 0.5)
        self.assertAlmostEqual(risk.noisy_or([0.5, 0.5]), 0.75)
        self.assertEqual(risk.rarity(100, 168, 168), 0.0)

    def test_treatment_matrix(self):
        rs = risk.RiskService(ManualClock())
        high = {"impact": 0.6, "criticality": "HIGH"}
        low_factors = [{"code": "F", "group": "Device", "x": 0.0, "reason": ""}]
        self.assertEqual(rs.assess(low_factors, None, high, "PUBLIC")["treatment"], "PERMIT")
        hot = [{"code": "F", "group": g, "x": 1.0, "reason": ""} for g in risk.WEIGHTS]
        r = rs.assess(hot, None, high, "SECRET")
        self.assertEqual((r["level"], r["treatment"]), ("R4", "DENY"))
        trusted = rs.assess(hot, {"score": "1", "confidence": "1"}, high, "SECRET")
        self.assertLess(trusted["likelihood"], r["likelihood"])        # trust lowers likelihood


class AuthorityAndState(unittest.TestCase):
    def setUp(self):
        self.c = Container(clock=ManualClock(), platform_key="k")
        t = self.c.bootstrap_tenant("T", "eu", [{"email": "a@t.test", "display_name": "A"}, {"email": "b@t.test", "display_name": "B"}])
        self.t = t
        self.ctx = self.c.ctx_for(t["tenant"])
        self.sys = system_call(self.ctx, "test")
        self.a = t["admins"][0]
        self.call_a = self.sys.__class__(ctx=self.ctx, actor=self.a["principal"])
        self.ou = self.c.tenancy.create_scope(self.sys, t["root_scope"], "OU", "ou")
        self.u = self.c.identity.create_principal(self.sys, "PRN.HUM.WRK.EMPLOYEE", "U", [{"namespace": "EMAIL", "value": "u@t.test"}],
                                                  verified_by="HR_AUTHORITATIVE")
        self.c.identity.activate(self.sys, self.u)

    def test_attenuation(self):
        au = self.c.authority
        g = au.issue(self.call_a, self.a["admin_grant"], self.u, "ADMIN_AUTHORITY", {"actions": ["ucp:role.define"]}, self.ou)
        u_call = self.sys.__class__(ctx=self.ctx, actor=self.u)
        other = self.c.identity.create_principal(self.sys, "PRN.HUM.WRK.EMPLOYEE", "O", [{"namespace": "EMAIL", "value": "o@t.test"}],
                                                 verified_by="HR_AUTHORITATIVE")
        self.c.identity.activate(self.sys, other)
        with self.assertRaises(GuardFailed):     # not re-delegable
            au.issue(u_call, g, other, "ADMIN_AUTHORITY", {"actions": ["ucp:role.define"]}, self.ou)
        g2 = au.issue(self.call_a, self.a["admin_grant"], self.u, "ADMIN_AUTHORITY", {"actions": ["ucp:role.*"]}, self.ou,
                      redelegable=True, max_depth=1)
        with self.assertRaises(GuardFailed):     # widening actions
            au.issue(u_call, g2, other, "ADMIN_AUTHORITY", {"actions": ["ucp:policy.author"]}, self.ou)
        with self.assertRaises(GuardFailed):     # widening scope
            au.issue(u_call, g2, other, "ADMIN_AUTHORITY", {"actions": ["ucp:role.define"]}, self.t["root_scope"])
        with self.assertRaises(GuardFailed):     # deeper delegation than allowed
            au.issue(u_call, g2, other, "ADMIN_AUTHORITY", {"actions": ["ucp:role.define"]}, self.ou, redelegable=True, max_depth=1)
        g3 = au.issue(u_call, g2, other, "ADMIN_AUTHORITY", {"actions": ["ucp:role.define"]}, self.ou)
        self.assertTrue(au.chain(self.sys, g3)["valid"])
        with self.assertRaises(GuardFailed):     # self-granting
            au.issue(self.call_a, self.a["admin_grant"], self.a["principal"], "ADMIN_AUTHORITY", {"actions": ["ucp:*"]}, self.ou)
        timed = au.issue(self.call_a, self.a["admin_grant"], self.u, "ADMIN_AUTHORITY", {"actions": ["ucp:role.*"]}, self.ou,
                         valid_until=self.c.clock.now() + DAY, redelegable=True, max_depth=1)
        with self.assertRaises(GuardFailed):     # outliving the parent
            au.issue(u_call, timed, other, "ADMIN_AUTHORITY", {"actions": ["ucp:role.define"]}, self.ou)

    def test_tampered_grant_is_invalid(self):
        au = self.c.authority
        g = au.issue(self.call_a, self.a["admin_grant"], self.u, "ADMIN_AUTHORITY", {"actions": ["ucp:role.define"]}, self.ou)
        doc, v = au.grants.get(self.sys, g)
        doc["payload"]["actions"] = ["ucp:*"]                       # an attacker edits stored data
        self.c.aggregates.save(self.ctx, "grant", g, v, doc, [])
        self.assertFalse(au.chain(self.sys, g)["valid"])

    def test_illegal_transitions_and_unique_identifiers(self):
        self.c.identity.deactivate(self.sys, self.u, "LEAVER")
        with self.assertRaises(IllegalTransition):
            self.c.identity.suspend(self.sys, self.u, "x")
        with self.assertRaises(AlreadyExists):
            self.c.identity.create_principal(self.sys, "PRN.HUM.WRK.EMPLOYEE", "dup", [{"namespace": "EMAIL", "value": "U@T.test "}])

    def test_non_human_needs_accountable_party(self):
        m = self.c.identity.create_principal(self.sys, "PRN.MCH.SERVICE", "svc", [{"namespace": "USERNAME", "value": "svc-1"}],
                                             verified_by="PLATFORM")
        with self.assertRaises(GuardFailed):
            self.c.identity.activate(self.sys, m)


class FitnessFunctions(unittest.TestCase):
    PROVIDER_MODULES = {"ucp_memory", "ucp_sqlite", "ucp_postgres", "ucp_redis", "ucp_pkcs11", "ucp_smtp", "ucp_scim", "ucp_otlp", "sqlite3", "psycopg", "redis", "pkcs11"}

    def test_ff_neutral_domain_modules_use_contracts_only(self):
        root = pathlib.Path(__file__).resolve().parents[1] / "ucp"
        offenders = []
        for f in root.rglob("*.py"):
            if f.parent.name == "app":            # the composition root is the one place allowed to pick providers
                continue
            tree = ast.parse(f.read_text())
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [a.name.split(".")[0] for a in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                    names = [node.module.split(".")[0]]
                bad = self.PROVIDER_MODULES.intersection(names)
                if bad:
                    offenders.append(f"{f.relative_to(root)} imports {sorted(bad)}")
        self.assertEqual(offenders, [])


class HttpBinding(unittest.TestCase):
    def test_body_formats(self):
        from ucp.api.http import Api
        api = Api(Container(clock=ManualClock(), platform_key="k"))
        body = json.dumps({"name": "T", "sovereign": "eu", "admins": [{"email": "a@t.test", "display_name": "A"},
                                                                     {"email": "b@t.test", "display_name": "B"}]}).encode()
        # JSON sent with curl's default form content type is still JSON
        s, out = api.handle("POST", "/v1/platform/tenants", {"X-Platform-Key": "k", "Content-Type": "application/x-www-form-urlencoded"}, body)
        self.assertEqual(s, 201, out)
        # OAuth endpoints read real form bodies, with percent-decoding
        s, out, _ = api.handle_ex("POST", f"/oidc/{out['tenant']}/token", {"Content-Type": "application/x-www-form-urlencoded"},
                                  b"grant_type=refresh_token&client_id=app%5Fnope&refresh_token=a%2Bb")
        self.assertEqual((s, out["error"]), (401, "invalid_client"))


    def test_console_files_and_sso_handoff(self):
        from ucp.api.http import Api
        api = Api(Container(clock=ManualClock(), platform_key="k"))
        s, body, hdr = api.handle_ex("GET", "/ui/", {})
        self.assertEqual((s, hdr["Content-Type"]), (200, "text/html; charset=utf-8"))
        self.assertIn("default-src 'self'", hdr["Content-Security-Policy"])
        self.assertIn(b"/ui/app.js", body)
        for bad in ("/ui/..", "/ui/../http.py", "/ui/%2e%2e", "/ui/nope.js"):
            self.assertEqual(api.handle_ex("GET", bad, {})[0], 404, bad)          # nothing outside the console directory
        _, t = api.handle("POST", "/v1/platform/tenants", {"X-Platform-Key": "k"}, json.dumps({"name": "T", "sovereign": "eu", "admins": [
            {"email": "a@t.test", "display_name": "A"}, {"email": "b@t.test", "display_name": "B"}]}).encode())
        # an application sign-in without a session is sent to the console's sign-in page, carrying the request back
        s, _, hdr = api.handle_ex("GET", f"/oidc/{t['tenant']}/authorize?client_id=x&redirect_uri=https%3A%2F%2Fa.test%2Fcb", {})
        self.assertEqual(s, 400)                                                  # unknown client: no redirect at all


if __name__ == "__main__":
    unittest.main(verbosity=2)
