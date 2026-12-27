"""Shared helpers for the API-level tests: an in-process client and sign-in helpers."""
import base64
import json
import os
import secrets
import tempfile
from unittest import mock

from ucp.app.container import Container
from ucp.authentication import factors
from ucp.authentication.service import AuthenticationService
from ucp_kernel.crypto import ed25519

ORIGIN = "https://id.example.test"


def fresh_container(clock, **kw):
    """A container on empty stores of its own, in whichever profile the suite runs on."""
    profile, data = os.environ.get("UCP_PROFILE", "memory"), None
    if profile == "sqlite":
        data = tempfile.mkdtemp(prefix="ucp-test-")
    mine = {k: "t_" + secrets.token_hex(5) for k in ("UCP_PG_SCHEMA", "UCP_MYSQL_SCHEMA")}
    with mock.patch.dict(os.environ, mine):
        return Container(profile=profile, data_dir=data, clock=clock, rp_origin=ORIGIN, platform_key="pk", master_key=bytes(range(32)), **kw)


class Client:
    def __init__(self, api, tenant=None):
        self.api, self.tenant = api, tenant

    def call(self, method, path, body=None, token=None, client=None, device="laptop-1", platform=None, expect=None, ip="10.1.2.3"):
        h = {"X-Device-Id": device}
        if self.tenant:
            h["X-Tenant"] = self.tenant
        if token:
            h["Authorization"] = f"Bearer {token}"
        if client:
            h["Authorization"] = f"Client {client['client_id']}:{client['client_secret']}"
        if platform:
            h["X-Platform-Key"] = platform
        status, out = self.api.handle(method, path, h, json.dumps(body).encode() if body is not None else b"", ip)
        if expect is not None and status != expect:
            raise AssertionError(f"{method} {path} -> {status} (expected {expect}): {json.dumps(out)[:600]}")
        return status, out


def totp_now(secret_b32, clock):
    raw = base64.b32decode(secret_b32 + "=" * (-len(secret_b32) % 8))
    return factors.totp_at(raw, factors.totp_step(clock._t))


class Harness:
    """Mixin for test classes that set self.cl (a Client), self.clock, self.secrets and self.pep."""

    def enroll(self, who, code, password, device=True):
        self.cl.call("POST", "/v1/auth/enroll/password", {"enrollment_code": code, "password": password}, expect=201)
        _, t = self.cl.call("POST", "/v1/auth/enroll/totp", {"enrollment_code": code}, expect=201)
        self.secrets[who] = {"totp": t["secret_base32"], "password": password}
        if device:
            sk = os.urandom(32)
            self.secrets[who]["device_sk"] = sk
            self.cl.call("POST", "/v1/auth/enroll/device-key", {"enrollment_code": code, "public_key": ed25519.public_key(sk).hex(),
                                                                "label": f"{who}-laptop"}, expect=201)

    def login(self, who, email, otp=True):
        body = {"username": email, "password": self.secrets[who]["password"]}
        if otp:
            body["totp"] = totp_now(self.secrets[who]["totp"], self.clock)
        _, s = self.cl.call("POST", "/v1/auth/login", body, expect=200)
        if otp:
            self.clock.advance(31)     # the next code uses a fresh step (replay protection); advancing before sending
        return s["token"]              # could push the code two steps back, outside the ±1 window

    def device_sign(self, who, email, origin=ORIGIN):
        _, ch = self.cl.call("POST", "/v1/auth/device/challenge", {"username": email}, expect=200)
        msg = AuthenticationService.device_message(ch["txn_id"], ch["challenge"], origin)
        return {"txn_id": ch["txn_id"], "signature": ed25519.sign(self.secrets[who]["device_sk"], msg).hex(), "origin": origin}

    def admin_session(self, who, email):
        token = self.login(who, email)
        self.cl.call("POST", "/v1/auth/step-up/device", self.device_sign(who, email), token=token, expect=200)
        return token

    def decide(self, token, action, resource, context=None, obligations=("RECORD_SESSION", "LOG_ENHANCED")):
        _, d = self.cl.call("POST", "/v1/decisions", {"session_token": token, "action": action, "resource": resource,
                                                       "context": context or {"ip": "10.1.2.3", "device_id": "laptop-1"},
                                                       "supported_obligations": list(obligations)}, client=self.pep, expect=200)
        return d
