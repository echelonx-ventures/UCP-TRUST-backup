"""Security controls (§19): rate limits beyond account lockout (per address, per username, per principal, per client,
per tenant; trusted-proxy handling; 429 with Retry-After; a bounded number of concurrent password hashes), TLS on the
server itself, and WebAuthn passkeys with attestation."""
import os
import sys
import threading
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.authentication import factors  # noqa: E402
from ucp.core.errors import Overloaded  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402


class RateLimits(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock()
        cls.c = Container(profile=os.environ.get("UCP_PROFILE", "memory"), data_dir=os.environ.get("UCP_DATA_DIR"), clock=cls.clock,
                          rp_origin=ORIGIN, platform_key="pk", master_key=bytes(range(32)))
        cls.c.rate_clock = cls.clock                     # these tests move time to refill buckets
        cls.api = Api(cls.c)
        _, cls.t = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.pep, cls.hr, cls.secrets = cls.t["clients"]["pep"], cls.t["clients"]["hr"], {}
        if hasattr(cls.c.rate_limiter, "prefix"):        # shared Redis: a namespace of our own, so other suites' buckets do not interfere
            cls.c.rate_limiter.prefix += ":" + os.urandom(4).hex()

    def attempt(self, user, ip, xff=None):
        h = {"X-Tenant": self.t["tenant"]}
        if xff:
            h["X-Forwarded-For"] = xff
        return self.api.handle_ex("POST", "/v1/auth/login", h, b'{"username": "%s", "password": "wrong wrong wrong"}' % user.encode(), ip)

    def test_limits(self):
        c = self.c
        # per address: a flood of sign-ins from one address is throttled; another address is not affected
        statuses = [self.attempt(f"user{i}@acme.test", "198.51.100.7")[0] for i in range(120)]
        self.assertEqual(statuses[:100].count(429), 0)
        self.assertGreater(statuses[100:].count(429), 15)
        s, out, h = self.attempt("someone@acme.test", "198.51.100.7")
        self.assertEqual(s, 429)
        self.assertGreaterEqual(int(h["Retry-After"]), 1)
        self.assertIn("name=ip_auth", h["RateLimit-Policy"])
        self.assertEqual(self.attempt("someone@acme.test", "198.51.100.8")[0], 401)
        self.clock.advance(int(h["Retry-After"]))
        self.assertEqual(self.attempt("someone@acme.test", "198.51.100.7")[0], 401)                  # refilled
        # per username: spreading guesses over many addresses does not get around it
        res = [self.attempt("target@acme.test", f"203.0.113.{i}")[0] for i in range(20)]
        self.assertIn(429, res)
        self.assertEqual(self.attempt("other@acme.test", "203.0.113.99")[0], 401)
        # forwarded addresses are believed only from trusted proxies
        while self.attempt("drain@acme.test", "198.51.100.7")[0] != 429:
            pass
        self.assertEqual(self.attempt("x1@acme.test", "198.51.100.7", xff="192.0.2.50")[0], 429)        # spoofed header ignored
        c.trusted_proxies = [__import__("ipaddress").ip_network("10.0.0.0/8")]
        try:
            self.assertEqual(self.attempt("x2@acme.test", "10.0.0.5", xff="198.51.100.7, 10.0.0.9")[0], 429)   # the real client is limited
            self.assertEqual(self.attempt("x3@acme.test", "10.0.0.5", xff="192.0.2.51, 10.0.0.9")[0], 401)
            self.assertEqual(self.attempt("x4@acme.test", "10.0.0.5", xff="garbage")[0], 401)
        finally:
            c.trusted_proxies = []
        # per principal and per client
        ada = self.t["admins"][0]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        tok = self.admin_session("ada", "ada@acme.test")
        rate, burst = c.rate_limits["principal"]
        res = [self.cl.call("GET", "/v1/me", token=tok)[0] for _ in range(int(burst) + 20)]
        self.assertIn(429, res)
        self.assertEqual(res[: int(burst) - 5].count(429), 0)
        c.rate_limits["client"] = (1.0, 3)
        try:
            pep = [self.cl.call("POST", "/v1/decisions", {"session_token": tok, "action": "ucp:principal.read",
                                                           "resource": {"type": "tenant_admin", "scope": self.t["root_scope"]}},
                                client=self.pep)[0] for _ in range(6)]
            self.assertEqual(pep[:3], [200, 200, 200])
            self.assertEqual(pep[3:], [429, 429, 429])
        finally:
            c.rate_limits["client"] = (500.0, 2000)
        # a signed-in person's own calls to authentication routes (step-up) count per principal, not per office address
        self.clock.advance(int(burst / rate) + 1)                                             # the principal bucket refills first
        tok = self.admin_session("ada", "ada@acme.test")
        for _ in range(110):
            st, out = self.cl.call("POST", "/v1/auth/step-up/totp", {"code": "000000"}, token=tok, ip="198.51.100.7")
            self.assertNotEqual(st, 429, out)
        # health, readiness and metrics are never throttled
        self.assertTrue(all(self.api.handle("GET", "/v1/health", {}, b"", "198.51.100.7")[0] == 200 for _ in range(300)))
        self.assertIn('ucp_rate_limited_total{bucket="ip_auth",result="limited"}', c.metrics.render())
        # a broken limiter does not take the service down
        orig = c.rate_limiter.take
        c.rate_limiter.take = lambda *a, **k: (_ for _ in ()).throw(__import__("ucp_contracts").Unavailable("redis down"))
        try:
            self.assertEqual(self.attempt("y@acme.test", "192.0.2.77")[0], 401)
        finally:
            c.rate_limiter.take = orig

    def test_password_hashing_is_bounded(self):
        held = []
        for _ in range(int(os.environ.get("UCP_HASH_CONCURRENCY", "4"))):
            factors._HASH_SLOTS.acquire()
            held.append(1)
        os.environ["UCP_HASH_WAIT_S"] = "0.2"
        try:
            with self.assertRaises(Overloaded):
                factors.hash_password("a long enough passphrase")
            s, out, h = self.api.handle_ex("POST", "/v1/auth/login", {"X-Tenant": self.t["tenant"]},
                                           b'{"username": "nobody@acme.test", "password": "x"}', "192.0.2.200")
            self.assertEqual((s, h.get("Retry-After")), (503, "1"))
        finally:
            for _ in held:
                factors._HASH_SLOTS.release()
            os.environ.pop("UCP_HASH_WAIT_S")
        self.assertTrue(factors.verify_password("pw pw pw pw pw", factors.hash_password("pw pw pw pw pw")))
        done = []
        ths = [threading.Thread(target=lambda: done.append(factors.hash_password("parallel passphrase"))) for _ in range(12)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        self.assertEqual(len(done), 12)                                                            # queued, not refused


def make_pki(d, server_serial=1001):
    """A test CA, a server certificate for 127.0.0.1/localhost and a client certificate (written as PEM files)."""
    import datetime as dt
    import ipaddress
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    now = dt.datetime.now(dt.timezone.utc)

    def cert(subject, key, issuer, issuer_key, serial, ca=False, san=None):
        b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
             .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])).public_key(key.public_key())
             .serial_number(serial).not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=2))
             .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
        if san:
            b = b.add_extension(x509.SubjectAlternativeName(san), critical=False)
        b = b.add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        b = b.add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
        b = b.add_extension(x509.KeyUsage(digital_signature=not ca, key_cert_sign=ca, crl_sign=ca, content_commitment=False,
                                          key_encipherment=False, data_encipherment=False, key_agreement=False, encipher_only=False,
                                          decipher_only=False), critical=True)
        if not ca:
            b = b.add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH if san else
                                                       x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        return b.sign(issuer_key, hashes.SHA256())
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM)  # noqa: E731
    keypem = lambda k: k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())  # noqa: E731
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = cert("UCP Test CA", ca_key, "UCP Test CA", ca_key, 1, ca=True)
    out = {}
    for name, serial, san in (("server", server_serial, [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
                              ("client", 2001, None)):
        k = ec.generate_private_key(ec.SECP256R1())
        c = cert(name, k, "UCP Test CA", ca_key, serial, san=san)
        for suffix, data in (("crt", pem(c)), ("key", keypem(k))):
            path = os.path.join(d, f"{name}.{suffix}")
            with open(path, "wb") as f:
                f.write(data)
            out[f"{name}_{suffix}"] = path
    out["ca"] = os.path.join(d, "ca.crt")
    with open(out["ca"], "wb") as f:
        f.write(pem(ca))
    return out


class Tls(unittest.TestCase):
    def setUp(self):
        import tempfile
        from ucp.api.http import ReloadingTLS, serve
        self.dir = tempfile.mkdtemp(prefix="ucp-tls-")
        self.pki = make_pki(self.dir)
        ReloadingTLS.CHECK_EVERY_S = 0
        self.tls = ReloadingTLS(self.pki["server_crt"], self.pki["server_key"], self.pki["ca"], require_client_cert=False)
        self.httpd = serve(Container(platform_key="pk"), "127.0.0.1", 0, self.tls, io_timeout_s=1.0)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        import shutil
        self.httpd.shutdown()
        self.httpd.server_close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def client_ctx(self, **kw):
        import ssl
        ctx = ssl.create_default_context(cafile=self.pki["ca"])
        for k, v in kw.items():
            setattr(ctx, k, v)
        return ctx

    def get(self, ctx, path="/v1/health"):
        import http.client
        conn = http.client.HTTPSConnection("127.0.0.1", self.port, context=ctx, timeout=5)
        conn.connect()
        version, peer = conn.sock.version(), conn.sock.getpeercert()
        conn.request("GET", path)
        r = conn.getresponse()
        out = (r.status, dict(r.getheaders()), r.read(), version, peer)
        conn.close()
        return out

    def test_tls(self):
        import socket
        import ssl
        server = self.tls.context()
        self.assertEqual(server.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertTrue(all("GCM" in c["name"] or "CHACHA20" in c["name"] for c in server.get_ciphers()))
        self.assertTrue(server.options & ssl.OP_NO_COMPRESSION)
        status, headers, body, version, peer = self.get(self.client_ctx())
        self.assertEqual((status, version), (200, "TLSv1.3"))
        self.assertEqual(headers["Strict-Transport-Security"], "max-age=31536000; includeSubDomains")
        self.assertEqual(int(peer["serialNumber"], 16), 1001)
        ctx12 = self.client_ctx(maximum_version=ssl.TLSVersion.TLSv1_2)
        self.assertEqual(self.get(ctx12)[3], "TLSv1.2")                                       # still accepted, forward-secret AEAD
        old = self.client_ctx(maximum_version=ssl.TLSVersion.TLSv1_1)
        old.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        with self.assertRaises((ssl.SSLError, OSError)):
            self.get(old)                                                                     # TLS 1.1 refused
        weak = self.client_ctx(maximum_version=ssl.TLSVersion.TLSv1_2)
        weak.set_ciphers("ECDHE-ECDSA-AES128-SHA")                                            # forward secret, but CBC: refused
        with self.assertRaises((ssl.SSLError, OSError)):
            self.get(weak)
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as raw:            # plain HTTP on the TLS port
            raw.sendall(b"GET /v1/health HTTP/1.1\r\nHost: x\r\n\r\n")
            try:
                self.assertNotIn(b"200 OK", raw.recv(1024) or b"")
            except ConnectionResetError:
                pass
        # a client that never sends anything is dropped and does not block others
        idle = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.assertEqual(self.get(self.client_ctx())[0], 200)
        idle.settimeout(15)
        self.assertEqual(idle.recv(1), b"")                                                   # closed by the server
        idle.close()
        # rotation: new certificate files are picked up by new connections
        import time
        time.sleep(0.01)
        new = make_pki(os.path.join(self.dir), server_serial=4242)
        self.pki = new
        self.assertEqual(int(self.get(self.client_ctx())[4]["serialNumber"], 16), 4242)
        # a half-written rotation keeps serving the last good certificate
        with open(new["server_key"], "w") as f:
            f.write("not a key")
        self.assertEqual(self.get(self.client_ctx())[0], 200)

    def test_mutual_tls(self):
        import ssl
        self.tls.require = True
        self.tls._stamp = None                                                                # force a rebuild with the new setting
        with self.assertRaises((ssl.SSLError, OSError, ConnectionError)):
            self.get(self.client_ctx())
        ctx = self.client_ctx()
        ctx.load_cert_chain(self.pki["client_crt"], self.pki["client_key"])
        self.assertEqual(self.get(ctx)[0], 200)


class Passkeys(Harness, unittest.TestCase):
    """WebAuthn registration and sign-in against the platform, with a software authenticator."""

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
        cls.rp_id = ORIGIN.split("://")[1].split(":")[0]

    def person(self, emp, name):
        _, j = self.cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": emp, "email": f"{name}@acme.test", "display_name": name,
                                                      "department": "Ops"}, client=self.hr, expect=200)
        return j

    def reg(self, auth, code=None, token=None, expect=201, **kw):
        body = {"enrollment_code": code} if code else {}
        _, opt = self.cl.call("POST", "/v1/auth/webauthn/register/options", body, token=token, expect=200)
        cred = auth.create(opt, **kw)
        return self.cl.call("POST", "/v1/auth/webauthn/register", {"ceremony": opt["ceremony"], "binding": opt["binding"], "credential": cred},
                            token=token, expect=expect)[1]

    def signin(self, auth, username=None, expect=200, **kw):
        _, opt = self.cl.call("POST", "/v1/auth/webauthn/login/options", {"username": username} if username else {}, expect=200)
        return self.cl.call("POST", "/v1/auth/webauthn/login", {"ceremony": opt["ceremony"], "credential": auth.get(opt, **kw)}, expect=expect)[1]

    def test_passkeys(self):
        from tests.soft_authenticator import AttestationCA, SoftAuthenticator, b64d
        c = self.c
        ada, bo = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        ada_t = self.admin_session("ada", "ada@acme.test")
        j = self.person("E-1", "leo")
        # ---- registration: a consumer-style synced passkey with no attestation ----
        leo = SoftAuthenticator(ORIGIN, self.rp_id, backup_eligible=True)
        r = self.reg(leo, code=j["enrollment_code"])
        self.assertEqual((r["attestation"]["trust"], r["max_aal"], r["backup_eligible"]), ("NONE", "AAL2", True))
        s = self.signin(leo, "leo@acme.test")
        self.assertEqual((s["aal"], s["phishing_resistant"]), ("AAL2", True))
        s2 = self.signin(leo)                                                                  # discoverable: no username
        self.assertEqual(self.cl.call("GET", "/v1/me", token=s2["token"])[1]["principal"], j["principal"])
        # ---- every check on sign-in ----
        self.signin(leo, origin="https://id.example.test.evil.example", expect=401)          # phishing site
        self.signin(leo, rp_id="evil.example", expect=401)
        self.signin(leo, sign_with=os.urandom(32) if leo.alg == "EdDSA" else __import__("cryptography.hazmat.primitives.asymmetric.ec",
                    fromlist=["x"]).generate_private_key(__import__("cryptography.hazmat.primitives.asymmetric.ec", fromlist=["x"]).SECP256R1()),
                    expect=401)                                                                   # someone else's key
        _, opt = self.cl.call("POST", "/v1/auth/webauthn/login/options", {}, expect=200)
        a1 = leo.get(opt)
        self.cl.call("POST", "/v1/auth/webauthn/login", {"ceremony": opt["ceremony"], "credential": a1}, expect=200)
        self.cl.call("POST", "/v1/auth/webauthn/login", {"ceremony": opt["ceremony"], "credential": a1}, expect=401)   # replay
        leo.uv = False
        self.signin(leo, expect=401)                                                              # user verification required
        leo.uv = True
        self.signin(leo, cd_extra={"challenge": "AAAA"}, expect=401)                           # answers another challenge
        self.signin(leo, cd_extra={"type": "webauthn.create"}, expect=401)                     # a registration response reused
        self.signin(leo, user_handle="bm90LWxlbw", expect=401)                                    # someone else's account
        self.signin(leo, cd_extra={"crossOrigin": True}, expect=401)                             # embedded in another site
        # ---- registration checks ----
        j2 = self.person("E-2", "mia")
        mia = SoftAuthenticator(ORIGIN, self.rp_id)
        self.reg(mia, code=j2["enrollment_code"], origin="https://evil.example", expect=401)
        j3 = self.person("E-3", "zoe")
        zoe = SoftAuthenticator(ORIGIN, self.rp_id, alg="EdDSA")
        self.reg(zoe, code=j3["enrollment_code"], rp_id="evil.example", expect=401)
        jx = self.person("E-20", "uvless")
        self.reg(SoftAuthenticator(ORIGIN, self.rp_id, uv=False), code=jx["enrollment_code"], expect=401)   # verification required
        jy = self.person("E-21", "typo")
        self.reg(SoftAuthenticator(ORIGIN, self.rp_id), code=jy["enrollment_code"], cd_extra={"type": "webauthn.get"}, expect=401)
        jz = self.person("E-22", "chal")
        self.reg(SoftAuthenticator(ORIGIN, self.rp_id), code=jz["enrollment_code"], cd_extra={"challenge": "AAAA"}, expect=401)
        j4 = self.person("E-4", "kai")
        _, opt = self.cl.call("POST", "/v1/auth/webauthn/register/options", {"enrollment_code": j4["enrollment_code"]}, expect=200)
        cred = SoftAuthenticator(ORIGIN, self.rp_id).create(opt)
        self.cl.call("POST", "/v1/auth/webauthn/register", {"ceremony": opt["ceremony"], "binding": "stolen", "credential": cred}, expect=401)
        self.cl.call("POST", "/v1/auth/webauthn/register/options", {"enrollment_code": j4["enrollment_code"]}, expect=401)   # code used
        kai_tok = c.authn._new_session(__import__("ucp.core.store", fromlist=["x"]).system_call(c.ctx_for(self.t["tenant"]), "t"),
                                       j4["principal"], "AAL2", ["pwd", "otp"], False, "d", "10.1.2.3")["token"]
        kai = SoftAuthenticator(ORIGIN, self.rp_id, alg="RS256", attestation="packed-self")
        r = self.reg(kai, token=kai_tok)
        self.assertEqual(r["attestation"]["trust"], "SELF")
        self.assertEqual(self.signin(kai, "kai@acme.test")["aal"], "AAL2")                     # RS256 (Windows Hello) works
        stolen = SoftAuthenticator(ORIGIN, self.rp_id)
        stolen.creds = dict(kai.creds)                                                            # a credential ID registered twice
        _, opt = self.cl.call("POST", "/v1/auth/webauthn/register/options", {}, token=kai_tok, expect=200)
        self.assertEqual([b64d(x["id"]) for x in opt["publicKey"]["excludeCredentials"]], list(kai.creds))
        # ---- cloned authenticator: the counter must increase ----
        clone = SoftAuthenticator(ORIGIN, self.rp_id)
        clone.creds = dict(leo.creds)
        clone.counter = 0
        self.signin(leo)                                                                          # counter moves on
        self.signin(clone, counter=1, expect=401)
        self.signin(leo, expect=401)                                                              # the credential is suspended now
        a = c.authn.authenticators.get(__import__("ucp.core.store", fromlist=["x"]).system_call(c.ctx_for(self.t["tenant"]), "t"),
                                       r["authenticator"])[0]
        self.assertEqual(a["state"], "ACTIVE")                                                    # (kai's is untouched)
        # ---- workforce policy: attested hardware only; AAL3 for device-bound trusted keys ----
        self.cl.call("PUT", "/v1/webauthn/policy", {"attestation": "TRUSTED_ONLY"}, token=ada_t, expect=200)
        ag = os.urandom(16)
        vendor = AttestationCA(ag, "KeyCo")
        self.cl.call("POST", "/v1/webauthn/trust-anchors", {"aaguid": ag.hex(), "description": "KeyCo FIPS key", "roots": [vendor.root_pem()],
                                                            "level": "HARDWARE"}, token=ada_t, expect=201)
        j5 = self.person("E-5", "pim")
        self.reg(SoftAuthenticator(ORIGIN, self.rp_id), code=j5["enrollment_code"], expect=401)          # none: refused now
        j6 = self.person("E-6", "ola")
        key = SoftAuthenticator(ORIGIN, self.rp_id, attestation="packed", ca=vendor, aaguid=ag)
        r = self.reg(key, code=j6["enrollment_code"])
        self.assertEqual((r["attestation"]["trust"], r["attestation"]["model"], r["max_aal"]), ("TRUSTED", "KeyCo FIPS key", "AAL3"))
        s = self.signin(key, "ola@acme.test")
        self.assertEqual(s["aal"], "AAL3")
        j7 = self.person("E-7", "ivy")
        fake = AttestationCA(ag, "KeyCo")                                                         # same AAGUID, someone else's root
        self.reg(SoftAuthenticator(ORIGIN, self.rp_id, attestation="packed", ca=fake, aaguid=ag), code=j7["enrollment_code"], expect=401)
        j8 = self.person("E-8", "max")
        other = os.urandom(16)
        self.reg(SoftAuthenticator(ORIGIN, self.rp_id, attestation="packed", ca=vendor, aaguid=other), code=j8["enrollment_code"],
                 expect=401)                                                                       # certificate AAGUID ≠ authenticator's
        j9 = self.person("E-9", "eva")
        self.reg(SoftAuthenticator(ORIGIN, self.rp_id, attestation="packed", ca=AttestationCA(ag, "KeyCo", leaf_is_ca=True), aaguid=ag),
                 code=j9["enrollment_code"], expect=401)
        self.cl.call("POST", "/v1/webauthn/trust-anchors", {"aaguid": other.hex(), "description": "KeyCo other model", "roots": [vendor.root_pem()],
                                                            "level": "HARDWARE"}, token=ada_t, expect=201)
        j8b = self.person("E-8b", "max2")
        self.reg(SoftAuthenticator(ORIGIN, self.rp_id, attestation="packed", ca=vendor, aaguid=other), code=j8b["enrollment_code"],
                 expect=401)                                                                       # trusted root, but the certificate is for ag
        j9b = self.person("E-9b", "eva2")
        self.reg(SoftAuthenticator(ORIGIN, self.rp_id, attestation="packed", ca=AttestationCA(ag, "KeyCo", leaf_is_ca=True, root_of=vendor),
                                   aaguid=ag), code=j9b["enrollment_code"], expect=401)          # a CA certificate cannot attest
        j10 = self.person("E-10", "ned")
        u2f_ca = AttestationCA(bytes(16), "OldKey", aaguid_ext=False)
        self.cl.call("POST", "/v1/webauthn/trust-anchors", {"aaguid": os.urandom(16).hex(), "description": "OldKey U2F", "roots": [u2f_ca.root_pem()],
                                                            "level": "HARDWARE"}, token=ada_t, expect=201)
        u2f = SoftAuthenticator(ORIGIN, self.rp_id, attestation="fido-u2f", ca=u2f_ca, aaguid=bytes(16))
        j10b = self.person("E-10b", "ned2")

        def bad_sig(att):
            att["attStmt"]["sig"] = SoftAuthenticator.sign(u2f_ca.key, b"something else")
        self.reg(SoftAuthenticator(ORIGIN, self.rp_id, attestation="fido-u2f", ca=u2f_ca, aaguid=bytes(16)), code=j10b["enrollment_code"],
                 tamper=bad_sig, expect=401)
        r = self.reg(u2f, code=j10["enrollment_code"])
        self.assertEqual((r["attestation"]["fmt"], r["attestation"]["trust"]), ("fido-u2f", "TRUSTED"))
        j11 = self.person("E-11", "lia")
        synced = SoftAuthenticator(ORIGIN, self.rp_id, attestation="packed", ca=vendor, aaguid=ag, backup_eligible=True)
        self.assertEqual(self.reg(synced, code=j11["enrollment_code"])["max_aal"], "AAL2")       # synced: never AAL3
        # tampering with the signed authenticator data breaks the attestation
        j12 = self.person("E-12", "ray")

        def flip(att):
            ad = bytearray(att["authData"])
            ad[33] ^= 1
            att["authData"] = bytes(ad)
        self.reg(SoftAuthenticator(ORIGIN, self.rp_id, attestation="packed", ca=vendor, aaguid=ag), code=j12["enrollment_code"], tamper=flip,
                 expect=401)
        # step-up with a passkey raises an existing session
        pw = self.person("E-13", "sam")
        self.enroll("sam", pw["enrollment_code"], "quiet amber harbour", device=False)
        sam_t = self.login("sam", "sam@acme.test", otp=False)
        sam = SoftAuthenticator(ORIGIN, self.rp_id, attestation="packed", ca=vendor, aaguid=ag)
        self.reg(sam, token=self.login("sam", "sam@acme.test"))
        _, opt = self.cl.call("POST", "/v1/auth/step-up/webauthn/options", {}, token=sam_t, expect=200)
        up = self.cl.call("POST", "/v1/auth/step-up/webauthn", {"ceremony": opt["ceremony"], "credential": sam.get(opt)}, token=sam_t, expect=200)[1]
        self.assertEqual((up["aal"], up["phishing_resistant"]), ("AAL3", True))
        _, opt = self.cl.call("POST", "/v1/auth/step-up/webauthn/options", {}, token=sam_t, expect=200)
        self.cl.call("POST", "/v1/auth/step-up/webauthn", {"ceremony": opt["ceremony"], "credential": key.get(opt, cred_id=next(iter(key.creds)))},
                     token=sam_t, expect=401)                                                     # someone else's passkey
        self.assertTrue(c.evidence.verify(c.ctx_for(self.t["tenant"]))["ok"])


class KernelParsers(unittest.TestCase):
    """The kernel primitives WebAuthn relies on, against hostile input."""

    def test_cbor(self):
        from ucp_kernel import cbor
        self.assertEqual(cbor.decode(cbor.encode({1: [b"x", -2, "t", None, True]})), {1: [b"x", -2, "t", None, True]})
        for bad in (b"\xa2\x01\x01\x01\x02",            # duplicate key
                    b"\x81" * 40 + b"\x00",                # nesting bomb
                    b"\x9f\x01\xff",                      # indefinite length
                    b"\x01\x02",                           # trailing bytes
                    b"\x5a\xff\xff\xff\xff",            # length beyond the data
                    b"\x63\xff\xfe\xfd",                 # invalid UTF-8
                    b"\xa1\x81\x01\x02"):                # array as a map key
            with self.assertRaises(cbor.CborError, msg=bad):
                cbor.decode(bad)

    def test_p256(self):
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from ucp_kernel.crypto import p256
        k = ec.generate_private_key(ec.SECP256R1())
        pub = k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        sig = k.sign(b"m", ec.ECDSA(hashes.SHA256()))
        self.assertTrue(p256.verify(pub, b"m", sig))
        r, s_ = p256.parse_der_signature(sig)

        def der_sig(r, s):
            enc = lambda v: b"\x02" + bytes([len(b := v.to_bytes((v.bit_length() + 8) // 8, "big"))]) + b  # noqa: E731
            body = enc(r) + enc(s)
            return b"\x30" + bytes([len(body)]) + body
        self.assertTrue(p256.verify(pub, b"m", der_sig(r, s_)))
        self.assertTrue(p256.verify(pub, b"m", r.to_bytes(32, "big") + s_.to_bytes(32, "big")))      # raw r‖s
        self.assertFalse(p256.verify(pub, b"m", der_sig(r + p256.N, s_)))                            # r out of range (reduced it would match)
        self.assertFalse(p256.verify(pub, b"m", der_sig(r, s_ + p256.N)))
        self.assertFalse(p256.verify(pub, b"m", der_sig(r, 0)))
        off = bytearray(pub)
        off[-1] ^= 1
        self.assertFalse(p256.verify(bytes(off), b"m", sig))                                        # point not on the curve
        with self.assertRaises(ValueError):
            p256.point_from_bytes(bytes(off))
        self.assertFalse(p256.verify(pub, b"m", sig[:-1] + bytes([sig[-1] ^ 1])))

    def test_x509_chain_rules(self):
        import datetime as dt
        import time
        from cryptography import x509 as cx
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from ucp_kernel import x509
        now = dt.datetime.now(dt.timezone.utc)

        def cert(cn, key, issuer_cn, issuer_key, ca, days=(-10, 10)):
            return x509.parse(cx.CertificateBuilder().subject_name(cx.Name([cx.NameAttribute(NameOID.COMMON_NAME, cn)]))
                              .issuer_name(cx.Name([cx.NameAttribute(NameOID.COMMON_NAME, issuer_cn)])).public_key(key.public_key())
                              .serial_number(cx.random_serial_number()).not_valid_before(now + dt.timedelta(days=days[0]))
                              .not_valid_after(now + dt.timedelta(days=days[1]))
                              .add_extension(cx.BasicConstraints(ca=ca, path_length=None), critical=True)
                              .sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
        rk, ik, lk = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
        root = cert("Root", rk, "Root", rk, True)
        inter = cert("Inter", ik, "Root", rk, True)
        leaf = cert("Leaf", lk, "Inter", ik, False)
        t = time.time_ns()
        self.assertEqual(x509.verify_chain([leaf, inter], [root], t)["subject"], {"CN": "Root"})
        not_ca = cert("Inter", ik, "Root", rk, False)
        with self.assertRaises(x509.CertificateError):
            x509.verify_chain([leaf, not_ca], [root], t)                                          # an end-entity cannot issue
        wrong_name = cert("Leaf", lk, "Someone Else", ik, False)
        with self.assertRaises(x509.CertificateError):
            x509.verify_chain([wrong_name, inter], [root], t)                                     # right key, wrong issuer name
        expired = cert("Leaf", lk, "Inter", ik, False, days=(-20, -1))
        with self.assertRaises(x509.CertificateError):
            x509.verify_chain([expired, inter], [root], t)
        impostor_key = ec.generate_private_key(ec.SECP256R1())
        with self.assertRaises(x509.CertificateError):
            x509.verify_chain([leaf, inter], [cert("Root", impostor_key, "Root", impostor_key, True)], t)   # same name, other key
        for junk in (b"", b"\x30\x03\x02\x01\x01", root["der"][:-5], b"\x30" + root["der"][1:40]):
            with self.assertRaises(x509.CertificateError):
                x509.parse(junk)


if __name__ == "__main__":
    unittest.main()
