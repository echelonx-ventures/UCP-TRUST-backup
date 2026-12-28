"""Red team and fuzzing (§29.4.1 Security and Red team): every attack in conformance/redteam/catalog.json is either run
here or names the test that demonstrates the control, and the catalog is checked against the test suite so it cannot
drift. Fuzzing covers every HTTP route (signed in and anonymous, with fields each handler reads, mistyped) and every
parser that reads untrusted input (CPL, SAML redirect binding including a deflate bomb, UCB artifacts, JOSE, SD-JWT,
MRZ, trace context, signed-request headers). The gate is: no 500s, no unexpected exception types, bounded time and
memory."""
import base64
import importlib
import inspect
import json
import logging
import os
import random
import re
import sys
import time
import tracemalloc
import unittest
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
import cpl  # noqa: E402
from cpl.lexer import LexError  # noqa: E402
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core import signed_request, telemetry  # noqa: E402
from ucp.core.errors import DomainError  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402
from ucp.credentials import sdjwt  # noqa: E402
from ucp.federation import jose, saml  # noqa: E402
from ucp.federation.service import FederationError  # noqa: E402
from ucp.policy.service import PLATFORM_POLICIES, registry_for  # noqa: E402
from ucp_contracts import Invalid  # noqa: E402
from ucp_kernel import ucb  # noqa: E402
from ucp_memory.integrations import parse_td3  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CATALOG = os.path.join(ROOT, "conformance", "redteam", "catalog.json")
PRE_AUTH = (None, "tenant", "optional", "platform")


def mutate(rnd: random.Random, data: bytes, n: int = 4) -> bytes:
    b = bytearray(data)
    for _ in range(rnd.randrange(1, n + 1)):
        op = rnd.random()
        if op < 0.4 and b:
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        elif op < 0.7:
            b.insert(rnd.randrange(len(b) + 1), rnd.randrange(256))
        elif b:
            del b[rnd.randrange(len(b))]
    return bytes(b)


class Capture(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, r):
        self.records.append(r)


class RedTeam(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock()
        cls.c = Container(profile=os.environ.get("UCP_PROFILE", "memory"), data_dir=os.environ.get("UCP_DATA_DIR"), clock=cls.clock,
                          rp_origin=ORIGIN, platform_key="pk", master_key=bytes(range(32)))
        cls.api = Api(cls.c)
        _, cls.t = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        _, cls.t2 = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Other", "sovereign": "eu", "admins": [
            {"email": "eve@other.test", "display_name": "Eve"}, {"email": "fay@other.test", "display_name": "Fay"}]}, platform="pk", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.pep, cls.hr, cls.secrets = cls.t["clients"]["pep"], cls.t["clients"]["hr"], {}
        h = cls()
        h.enroll("ada", cls.t["admins"][0]["enrollment_code"], "correct horse battery staple")
        h.cl = Client(cls.api, cls.t2["tenant"])
        h.enroll("eve", cls.t2["admins"][0]["enrollment_code"], "violet tundra lantern")

    # ---- HTTP fuzzing ----------------------------------------------------------------------------------------------
    def test_http_fuzz(self):
        tok = self.admin_session("ada", "ada@acme.test")
        cap = Capture()
        lg = logging.getLogger("ucp.api")
        lg.addHandler(cap)
        rnd = random.Random(int(os.environ.get("UCP_FUZZ_SEED", "20261005")))
        ids = [self.t["admins"][0]["principal"], self.t["root_scope"], "x", "..%2F..%2Fetc%2Fpasswd", "A" * 300]
        values = lambda: [None, True, 7, -1, 2 ** 70, 0.5, "", "x", "y" * 5000, [], ["a"], [{"a": 1}], {}, {"k": {"k": [None]}},  # noqa: E731
                          rnd.choice(ids), "2026-01-01", "deadbeef", "‮🙂", "<script>", "' OR 1=1 --", "${jndi:ldap://x}"]
        statuses, n = {}, 0
        try:
            for method, _, fn, auth, template in self.api.routes:
                src = inspect.getsource(fn)
                fields = sorted(set(re.findall(r'"(\w+)"', " ".join(re.findall(r'(?:need|text)\(([^)]*)\)', src)))) | \
                    set(re.findall(r'(?:json\.get|opt_text)\("(\w+)"', src)))       # sorted: the same seed gives the same requests
                for i in range(30):
                    path = re.sub(r"\{(\w+)\}", lambda m: rnd.choice(ids + ["approve", "revoke", "verify"]), template)
                    if rnd.random() < 0.2:
                        path += "?" + rnd.choice(["from_seq=-1", "at=abc", "locale=%00", "state=" + "z" * 300, "x=1&x=2"])
                    body = {f: rnd.choice(values()) for f in fields}
                    for f in list(body):
                        if rnd.random() < 0.3:
                            body[f] = rnd.choice(["text", "ada@acme.test", ids[0]])
                    raw = json.dumps(body).encode() if rnd.random() < 0.9 else rnd.choice([os.urandom(32), b"[1,2]", b'{"a":', b"\xff\xfe"])
                    who = rnd.random()
                    hdr = {"X-Tenant": self.t["tenant"]}
                    if who < 0.6:
                        hdr["Authorization"] = f"Bearer {tok}"
                    elif who < 0.75:
                        hdr["Authorization"] = f"Client {self.pep['client_id']}:{self.pep['client_secret']}"
                    elif who < 0.85:
                        hdr["Authorization"] = rnd.choice(["Bearer x", "Device a b c", "KeyClient a 1 x", "Agent ", "Basic Zm9vOmJhcg==", "Bearer " + "A" * 5000])
                    elif who < 0.9:
                        hdr["X-Tenant"] = rnd.choice(["", "nope", self.t2["tenant"], "\x00"])
                    s, _, _ = self.api.handle_ex(method, path, hdr, b"" if method == "GET" else raw)
                    statuses[s] = statuses.get(s, 0) + 1
                    n += 1
        finally:
            lg.removeHandler(cap)
        errors = [r for r in cap.records if r.levelno >= logging.ERROR]
        malformed = {r.getMessage().splitlines()[0] for r in cap.records if r.levelno == logging.WARNING}
        self.assertEqual(statuses.get(500, 0), 0, [r.getMessage()[-400:] for r in errors][:3])
        pre_auth = {tpl for m, _, _, a, tpl in self.api.routes if a in PRE_AUTH}
        self.assertEqual([m for m in malformed if m.split(" ", 4)[-1] in pre_auth], [], "pre-authentication routes validate input types")
        self.assertGreater(n, 5000)

    # ---- parsers -------------------------------------------------------------------------------------------------------
    def _fuzz(self, name, seeds, fn, allowed, rounds=400, budget_s=20):
        seed = zlib.crc32(name.encode()) ^ int(os.environ.get("UCP_FUZZ_SEED", "20261005"))   # reproducible; vary the env to explore
        rnd, t0 = random.Random(seed), time.monotonic()
        for i in range(rounds):
            data = mutate(rnd, rnd.choice(seeds)) if i % 5 else os.urandom(rnd.randrange(0, 200))
            try:
                fn(data)
            except allowed:
                pass
            except Exception as e:  # noqa: BLE001
                self.fail(f"{name}: {type(e).__name__}: {e} on input {data[:80]!r}")
        self.assertLess(time.monotonic() - t0, budget_s, f"{name} is too slow on hostile input")

    def test_parser_fuzz(self):
        reg = registry_for(["ucp:principal.read", "app:doc.read"])
        src = "\n".join(PLATFORM_POLICIES).encode()
        self._fuzz("cpl", [src], lambda b: cpl.compile_policies([b.decode("utf-8", "replace")], reg),
                   (cpl.CompileError, cpl.ParseError, LexError), rounds=150)
        req = saml.el("samlp:AuthnRequest", {"xmlns:samlp": saml.NS["samlp"], "xmlns:saml": saml.NS["saml"], "ID": "_1", "Version": "2.0",
                                             "IssueInstant": "2026-01-01T00:00:00Z", "AssertionConsumerServiceURL": "https://sp/acs"},
                      saml.el("saml:Issuer", None, "https://sp")).encode()
        deflated = zlib.compress(req)[2:-4]
        self._fuzz("saml", [base64.b64encode(deflated), base64.b64encode(req)],
                   lambda b: saml.parse_redirect_request(b.decode("latin-1")), (FederationError,))
        bomb = zlib.compressobj(9, zlib.DEFLATED, -15)
        bomb = bomb.compress(b"<" + b"A" * 200_000_000) + bomb.flush()                     # ~200 MB inflated, ~200 kB on the wire
        tracemalloc.start()
        t0 = time.monotonic()
        with self.assertRaises(FederationError):
            saml.parse_redirect_request(base64.b64encode(bomb).decode())
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        self.assertLess(peak, 20_000_000, "the deflate bomb was inflated")
        self.assertLess(time.monotonic() - t0, 2)
        art = ucb.sign_artifact("ACCESS_CHALLENGE", {3: os.urandom(16), 4: "portal", 5: ucb.Timestamp(1), 6: 1}, os.urandom(32))
        self._fuzz("ucb", [art], lambda b: ucb.verify_artifact(b, os.urandom(32), 10), (ucb.NonCanonical,))
        self._fuzz("ucb.decode", [art], ucb.decode, (ucb.NonCanonical,))
        tok = jose.encode({"sub": "x", "aud": "y"}, "k", lambda b: b"\x00" * 64)
        self._fuzz("jose", [tok.encode()], lambda b: jose.decode(b.decode("latin-1"), lambda k, d, s: True), (ValueError,))
        for h, p in (("[]", "{}"), ("1", "{}"), ('{"alg":"EdDSA"}', "[]"), ("null", "null")):                  # JSON, but not objects
            with self.assertRaises(ValueError):
                jose.decode(jose.b64u(h.encode()) + "." + jose.b64u(p.encode()) + "." + jose.b64u(b"x"), lambda k, d, s: True)
        self._fuzz("sdjwt", [tok.encode() + b"~", tok.encode() + b"~WyJhIiwiYiIsImMiXQ~" + tok.encode()],
                   lambda b: sdjwt.verify(b.decode("latin-1"), lambda iss, kid: None, 0, "a", "n"), (sdjwt.InvalidPresentation,))
        for body in ("[]", "1", '"x"', '{"iss":"a","cnf":[]}'):                                         # JSON of the wrong shape
            t = jose.b64u(b'{"alg":"EdDSA","typ":"dc+sd-jwt","kid":"k"}') + "." + jose.b64u(body.encode()) + "." + jose.b64u(b"x") + "~"
            with self.assertRaises(sdjwt.InvalidPresentation):
                sdjwt.verify(t, lambda iss, kid: b"\x00" * 32, 0, "a", "n")
        mrz = b"P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408122F1204159ZE184226B<<<<<10"
        self._fuzz("mrz", [mrz], lambda b: parse_td3(b.decode("latin-1").split("\n")), (Invalid,))
        self._fuzz("traceparent", [b"00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"],
                   lambda b: telemetry.parse_traceparent(b.decode("latin-1")), ())
        self._fuzz("signed-request", [b"KeyClient cli_1 1791100000000000000 c2ln"], lambda b: signed_request.parse(b.decode("latin-1")), (DomainError,))

    # ---- digital attacks ---------------------------------------------------------------------------------------------------
    def test_digital_attacks(self):
        c, cl = self.c, self.cl
        ada_t = self.admin_session("ada", "ada@acme.test")
        eve_cl = Client(self.api, self.t2["tenant"])
        self.cl = eve_cl
        eve_t = self.admin_session("eve", "eve@other.test")
        self.cl = cl
        # RT-DIG-01 a session from one tenant is worthless in another
        self.assertEqual(Client(self.api, self.t["tenant"]).call("GET", "/v1/me", token=eve_t)[0], 401)
        self.assertEqual(Client(self.api, self.t2["tenant"]).call("GET", "/v1/me", token=ada_t)[0], 401)
        s, out = Client(self.api, self.t2["tenant"]).call("GET", f"/v1/principals/{self.t['admins'][0]['principal']}/roles", token=eve_t)
        self.assertIn(s, (403, 404))
        # RT-DIG-02 an ordinary person cannot administer, or self-elevate
        _, j = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "R-1", "email": "mal@acme.test", "display_name": "Mal",
                                                 "department": "Ops"}, client=self.hr, expect=200)
        mal = j["principal"]
        self.enroll("mal", j["enrollment_code"], "eleven quiet harbours")
        mal_t = self.login("mal", "mal@acme.test")
        for method, path, body in (("POST", "/v1/role-assignments", {"principal": mal, "role": "x", "scope": self.t["root_scope"], "justification": "j"}),
                                   ("POST", "/v1/machine-clients", {"legacy": True, "name": "mine", "actions": ["ucp:*"]}),
                                   ("POST", "/v1/policies", {"name": "p", "source": "x"}),
                                   ("GET", "/v1/evidence", None), ("POST", "/v1/legal-holds", {"subjects": [mal], "basis": "b"}),
                                   ("POST", "/v1/investigations", {"title": "t", "subjects": [mal], "lead": mal, "basis": "b"})):
            s, out = cl.call(method, path, body, token=mal_t)
            self.assertIn(s, (400, 401, 403, 404, 409), f"{path}: {s} {out}")
            self.assertNotIn(s, (200, 201))
        # RT-DIG-03 a user session cannot act as the decision point
        self.assertEqual(cl.call("POST", "/v1/decisions", {"session_token": mal_t, "action": "ucp:principal.read",
                                                          "resource": {"type": "tenant_admin", "scope": self.t["root_scope"]}}, token=mal_t)[0], 401)
        # RT-DIG-04 logout really ends the session; a guessed token is nothing
        cl.call("POST", "/v1/auth/logout", token=mal_t, expect=200)
        self.assertEqual(cl.call("GET", "/v1/me", token=mal_t)[0], 401)
        self.assertEqual(cl.call("GET", "/v1/me", token=mal_t[:-2] + "AA")[0], 401)
        # RT-DIG-05 account enumeration: unknown user and wrong password look the same
        s1, o1 = cl.call("POST", "/v1/auth/login", {"username": "nobody@acme.test", "password": "whatever passphrase"})
        s2, o2 = cl.call("POST", "/v1/auth/login", {"username": "mal@acme.test", "password": "whatever passphrase"})
        self.assertEqual((s1, o1["error"]["message"]), (s2, o2["error"]["message"]))
        # RT-DIG-06 brute force locks the account; the lock is not a way to learn the password
        for _ in range(12):
            cl.call("POST", "/v1/auth/login", {"username": "mal@acme.test", "password": "guess guess guess"}, ip="203.0.113.9")
        s, o = cl.call("POST", "/v1/auth/login", {"username": "mal@acme.test", "password": "eleven quiet harbours"}, ip="203.0.113.9")
        self.assertIn(s, (401, 429))                                                          # locked, or throttled per username first
        # RT-DIG-07 mass assignment: fields a client must not set are ignored
        cl.call("POST", "/v1/actions", {"code": "app:doc.read", "resource_types": ["doc"], "criticality": "LOW", "side_effect_class": "READ_ONLY"},
                token=ada_t, expect=201)
        cl.call("POST", "/v1/roles", {"name": "reader", "permissions": [{"effect": "ALLOW", "actions": ["app:doc.read"], "resource_types": ["doc"]}],
                                      "risk_rating": "LOW", "owner": self.t["admins"][1]["principal"]}, token=ada_t, expect=201)
        _, g = cl.call("POST", "/v1/role-assignments", {"principal": self.t["admins"][1]["principal"], "role": "reader", "scope": self.t["root_scope"],
                                                        "justification": "j", "source": "BIRTHRIGHT", "approvals": [{"by": "ceo"}], "state": "ACTIVE",
                                                        "valid_until": None, "signature": "00"}, token=ada_t, expect=201)
        grant = c.authority.grants.get(system_call(c.ctx_for(self.t["tenant"]), "x"), g["grant"])[0]
        self.assertEqual((grant["source"], grant["approvals"]), ("DIRECT", []))
        # RT-DIG-08 administrators cannot hand themselves administrative authority
        s, out = cl.call("POST", "/v1/grants", {"grantee": self.t["admins"][0]["principal"], "grant_type": "ADMIN_AUTHORITY",
                                                "payload": {"actions": ["ucp:*"]}, "scope": self.t["root_scope"]}, token=ada_t)
        self.assertNotIn(s, (200, 201))
        # RT-DIG-09 static files cannot be used to read outside the console directory
        for p in ("/ui/../../serve.py", "/ui/%2e%2e/%2e%2e/serve.py", "/ui/..%2f..%2fserve.py", "/ui/....//serve.py", "/ui/%00"):
            s, body, h = self.api.handle_ex("GET", p, {}, b"")
            self.assertIn(s, (400, 404), p)
        s, body, h = self.api.handle_ex("GET", "/ui/", {}, b"")
        self.assertIn("default-src 'self'", h.get("Content-Security-Policy", ""))
        # RT-DIG-10 oversized and hostile bodies are refused before parsing
        self.assertEqual(self.api.handle("POST", "/v1/auth/login", {"X-Tenant": self.t["tenant"]}, b"{" + b" " * (300 * 1024) + b"}")[0], 400)
        self.assertEqual(self.api.handle("POST", "/v1/auth/login", {"X-Tenant": self.t["tenant"]}, b"[" * 100_000)[0], 400)
        # RT-DIG-11 forged tokens: unsigned, wrong algorithm, re-signed by someone else
        s, cfg = self.api.handle("GET", f"/oidc/{self.t['tenant']}/.well-known/openid-configuration", {}, b"")
        if s == 200:
            none_tok = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode() + "." + \
                base64.urlsafe_b64encode(json.dumps({"sub": "x", "scope": "openid"}).encode()).rstrip(b"=").decode() + "."
            for t in (none_tok, jose.encode({"sub": "x"}, "k", lambda b: b"\x01" * 64)):
                s, out = self.api.handle("GET", f"/oidc/{self.t['tenant']}/userinfo", {"Authorization": f"Bearer {t}"}, b"")
                self.assertEqual(s, 401, out)

    # ---- the catalog ----------------------------------------------------------------------------------------------------------
    def test_catalog_is_backed_by_tests(self):
        with open(CATALOG) as f:
            cat = json.load(f)
        ids = [a["id"] for a in cat["attacks"]]
        self.assertEqual(len(ids), len(set(ids)), "duplicate attack ids")
        surfaces = {a["surface"] for a in cat["attacks"]}
        self.assertTrue({"digital", "physical", "device", "ai-agent", "privacy", "supply-chain"} <= surfaces, surfaces)
        for a in cat["attacks"]:
            self.assertTrue(a.get("control") and a.get("technique") and a.get("test"), a["id"])
            mod, cls, meth = a["test"].rsplit(".", 2)
            m = importlib.import_module(mod)
            self.assertTrue(hasattr(getattr(m, cls), meth), f"{a['id']} points at a missing test {a['test']}")
            if a.get("marker"):
                src = inspect.getsource(getattr(getattr(m, cls), meth))
                self.assertIn(a["marker"], src, f"{a['id']}: the test no longer contains {a['marker']!r}")


if __name__ == "__main__":
    unittest.main()
