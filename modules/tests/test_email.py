"""Email from the settings to the inbox: serve.py wired to a mail server that requires TLS and a login, and what happens when
email is missing or wrong (it must be loud and must not lose messages that could still be sent)."""
import base64
import email
import email.policy
import json
import os
import re
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

import ucp  # noqa: E402,F401
from ucp_contracts import Ctx, Invalid, Unavailable  # noqa: E402
from ucp_memory.integrations import NoMessageChannel  # noqa: E402
from ucp_smtp import SmtpMessageChannel  # noqa: E402
from ucp.app.container import Container, message_channel_from_env  # noqa: E402
from ucp.core.store import system_call  # noqa: E402

from tests.harness import Client, Harness  # noqa: E402

SERVE = os.path.join(HERE, "..", "serve.py")
USER, PASSWORD = "mailer", "s3cret-smtp"
CTX = Ctx("t1", "eu")


class MailServer(socketserver.ThreadingTCPServer):
    """RFC 5321 with STARTTLS or TLS from the first byte; accepts mail only after AUTH PLAIN over TLS."""
    allow_reuse_address = daemon_threads = True

    def __init__(self, tls: ssl.SSLContext, implicit: bool = False):
        self.tls, self.implicit, self.messages = tls, implicit, []
        super().__init__(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.serve_forever, daemon=True).start()

    def last_to(self, address, wait_s=10):
        end = time.time() + wait_s
        while time.time() < end:
            hit = next((m for to, m in reversed(self.messages) if to == address), None)
            if hit is not None:
                return hit
            time.sleep(0.02)
        return None


class _Handler(socketserver.StreamRequestHandler):
    def secure(self):
        self.request = self.server.tls.wrap_socket(self.request, server_side=True)
        self.rfile, self.wfile, self.is_tls = self.request.makefile("rb"), self.request.makefile("wb", 0), True

    def reply(self, *lines):
        for i, ln in enumerate(lines):
            self.wfile.write(f"{ln[:3]}{'-' if i < len(lines) - 1 else ' '}{ln[4:]}\r\n".encode())

    def handle(self):
        self.is_tls, authed, to = False, False, None
        try:
            if self.server.implicit:
                self.secure()
            self.reply("220 mail")
            while line := self.rfile.readline().decode().rstrip("\r\n"):
                verb = line.split(" ")[0].upper()
                if verb == "EHLO":
                    self.reply("250 mail", "250 AUTH PLAIN" if self.is_tls else "250 STARTTLS")
                elif verb == "STARTTLS":
                    self.reply("220 go")
                    self.secure()
                elif verb == "AUTH":
                    ok = self.is_tls and base64.b64decode(line.split(" ")[2]).decode().split("\0")[1:] == [USER, PASSWORD]
                    authed = authed or ok
                    self.reply("235 ok" if ok else "535 bad credentials")
                elif verb == "MAIL":
                    self.reply("530 sign in first" if not authed else "553 sender not verified" if "unverified" in line else "250 ok")
                elif verb == "RCPT":
                    to = re.search(r"<(.*)>", line).group(1)
                    self.reply("451 greylisted" if to.startswith("later@") else "550 no such user" if to.startswith("gone@") else "250 ok")
                elif verb == "DATA":
                    self.reply("354 go")
                    raw = b""
                    while (chunk := self.rfile.readline()) != b".\r\n":
                        raw += chunk
                    self.server.messages.append((to, email.message_from_bytes(raw, policy=email.policy.default)))
                    self.reply("250 queued")
                elif verb == "QUIT":
                    return self.reply("221 bye")
                else:
                    self.reply("250 ok")
        except (OSError, ssl.SSLError):
            pass


class HttpApi:
    """The Client's `api`, over HTTP to a running server."""

    def __init__(self, base):
        self.base = base

    def handle(self, method, path, headers, body=b"", ip=None):
        r = urllib.request.Request(self.base + path, method=method, data=body or None, headers={"Content-Type": "application/json", **headers})
        try:
            with urllib.request.urlopen(r, timeout=20) as x:
                return x.status, json.loads(x.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command for a test certificate")
class Smtp(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="ucp-email-")
        cls.crt, key = os.path.join(cls.dir, "crt.pem"), os.path.join(cls.dir, "key.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cls.crt, "-days", "2",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cls.crt, key)
        cls.starttls, cls.implicit = MailServer(tls), MailServer(tls, implicit=True)

    @classmethod
    def tearDownClass(cls):
        for s in (cls.starttls, cls.implicit):
            s.shutdown()
            s.server_close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def settings(self, server=None, **kw):
        server = server or self.starttls
        return {"UCP_SMTP_HOST": "localhost", "UCP_SMTP_PORT": str(server.server_address[1]), "UCP_SMTP_FROM": "Acme <no-reply@acme.test>",
                "UCP_SMTP_USERNAME": USER, "UCP_SMTP_PASSWORD": PASSWORD, "SSL_CERT_FILE": self.crt, **kw}

    def channel(self, *a, **kw):
        with mock.patch.dict(os.environ, self.settings(*a, **kw)):
            return message_channel_from_env()

    def serve(self, *args, **env):
        base = {k: v for k, v in os.environ.items() if not k.startswith(("UCP_SMTP",))}
        return dict(args=[sys.executable, SERVE, *args], env={**base, "UCP_PLATFORM_KEY": "pk", "UCP_MASTER_KEY": "11" * 32, **env})

    # ---- the whole way ---------------------------------------------------------------------------------------------
    def test_sign_up_through_the_running_server(self):
        with socket.create_server(("127.0.0.1", 0)) as s:
            port = s.getsockname()[1]
        origin = f"http://localhost:{port}"
        log = open(os.path.join(self.dir, "server.log"), "w+")
        p = subprocess.Popen(**self.serve("--profile", "sqlite", "--data", os.path.join(self.dir, "data"), "--port", str(port), **self.settings()),
                             stdout=log, stderr=log)
        try:
            api, end = HttpApi(origin), time.time() + 30
            while time.time() < end:
                try:
                    if api.handle("GET", "/v1/ready", {})[0] == 200:
                        break
                except OSError:
                    time.sleep(0.1)
            _, t = Client(api).call("POST", "/v1/platform/tenants", {"name": "Shop", "sovereign": "eu", "admins": [
                {"email": "ada@shop.test", "display_name": "Ada"}, {"email": "bo@shop.test", "display_name": "Bo"}]}, platform="pk", expect=201)
            self.cl, self.secrets = Client(api, t["tenant"]), {}
            self.enroll("ada", t["admins"][0]["enrollment_code"], "correct horse battery staple")
            _, s = self.cl.call("POST", "/v1/auth/device/login", self.device_sign("ada", "ada@shop.test", origin), expect=200)
            self.cl.call("PUT", "/v1/registration/settings", {"enabled": True}, token=s["token"], expect=200)
            _, r = self.cl.call("POST", "/v1/registrations", {"email": "eve@mail.test", "password": "violet harbor lantern",
                                                              "display_name": "Eve"}, expect=202)
            m = self.starttls.last_to("eve@mail.test")
            self.assertIsNotNone(m, "the sign-up code did not arrive")
            self.assertEqual((m["From"], m["Subject"]), ("Acme <no-reply@acme.test>", "Your verification code"))
            code = re.search(r"\b\d{6}\b", m.get_content()).group(0)
            self.cl.call("POST", f"/v1/registrations/{r['registration']}/verify", {"code": code}, expect=200)
            self.cl.call("POST", "/v1/auth/login", {"username": "eve@mail.test", "password": "violet harbor lantern"}, expect=200)
        finally:
            p.terminate()
            p.wait(15)
        log.seek(0)
        out = log.read()
        log.close()
        for secret in (PASSWORD, code, "eve@mail.test"):
            self.assertNotIn(secret, out)

    def test_send_test_email(self):
        r = subprocess.run(**self.serve("--send-test-email", "me@mail.test", **self.settings()), capture_output=True, text=True, timeout=30)
        self.assertEqual((r.returncode, "accepted by the mail server" in r.stdout), (0, True), r.stderr)
        self.assertIn("Email is working", self.starttls.last_to("me@mail.test").get_content())
        r = subprocess.run(**self.serve("--send-test-email", "me@mail.test", **self.settings(UCP_SMTP_PASSWORD="wrong")), capture_output=True,
                           text=True, timeout=30)
        self.assertEqual(r.returncode, 1)
        self.assertIn("did not accept the credentials", r.stderr)
        self.assertNotIn("wrong", r.stderr)

    # ---- transport ---------------------------------------------------------------------------------------------------
    def test_tls_from_the_first_byte(self):
        self.channel(self.implicit, UCP_SMTP_SECURITY="tls").send(CTX, "EMAIL", "tls@mail.test", "Hi", "b")
        self.assertIsNotNone(self.implicit.last_to("tls@mail.test"))

    def test_an_untrusted_certificate_is_refused(self):
        env = self.settings()
        del env["SSL_CERT_FILE"]
        with mock.patch.dict(os.environ, env):
            ch = message_channel_from_env()
        with self.assertRaises(Unavailable):
            ch.send(CTX, "EMAIL", "mitm@mail.test", "Hi", "b")
        self.assertIsNone(self.starttls.last_to("mitm@mail.test", wait_s=0.2))

    def test_what_is_retried_and_what_is_not(self):
        for kw, to in (({"UCP_SMTP_PASSWORD": "wrong"}, "a@mail.test"), ({"UCP_SMTP_FROM": "unverified@acme.test"}, "a@mail.test"),
                       ({}, "later@mail.test"), ({"UCP_SMTP_PORT": "1"}, "a@mail.test")):
            with self.subTest(kw, to=to), self.assertRaises(Unavailable):
                self.channel(**kw).send(CTX, "EMAIL", to, "Hi", "b")
        with self.assertRaises(Invalid) as e:
            self.channel().send(CTX, "EMAIL", "gone@mail.test", "Hi", "b")
        self.assertNotIn("gone@", str(e.exception))                             # this text is logged

    def test_a_message_survives_wrong_credentials(self):
        c = Container(platform_key="pk", channel=self.channel(UCP_SMTP_PASSWORD="wrong"))
        t = c.bootstrap_tenant("T", "eu", [{"email": "a@t.test", "display_name": "A"}, {"email": "b@t.test", "display_name": "B"}])
        sc = system_call(c.ctx_for(t["tenant"]), "t")
        n = c.notifications
        with self.assertLogs("ucp.notifications", "WARNING") as logs:
            n.send(sc, "verify_email", "kept@mail.test", {"code": "424242"})
        self.assertTrue("will retry" in logs.output[0] and "kept@" not in logs.output[0] and "424242" not in logs.output[0], logs.output)
        n.channel = self.channel()                                              # the operator fixes the password
        n.clock = type("Later", (), {"now": lambda _: time.time_ns() + 61 * 10 ** 9})()
        self.assertEqual(n.dispatch_due(sc), 1)
        self.assertIn("424242", self.starttls.last_to("kept@mail.test").get_content())
        m = c.metrics.render()
        self.assertIn('ucp_messages_total{channel="EMAIL",template="verify_email",result="RETRY"} 1', m)
        self.assertIn('ucp_messages_total{channel="EMAIL",template="verify_email",result="SENT"} 1', m)


class Settings(unittest.TestCase):
    def env(self, **kw):
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("UCP_SMTP",))}
        return mock.patch.dict(os.environ, {**clean, **kw}, clear=True)

    def test_without_settings_there_is_no_channel(self):
        with self.env():
            self.assertIsInstance(message_channel_from_env(), NoMessageChannel)

    def test_no_channel_fails_loudly(self):
        with self.assertRaises(Unavailable):
            NoMessageChannel().send(CTX, "EMAIL", "a@b.test", "s", "b")

    def test_bad_settings_are_refused(self):
        ok = {"UCP_SMTP_HOST": "h", "UCP_SMTP_FROM": "Acme <a@b.test>"}
        with self.env(**ok, UCP_SMTP_PORT="", UCP_SMTP_SECURITY="", UCP_SMTP_USERNAME=""):      # empty means not set (Docker Compose)
            ch = message_channel_from_env()
            self.assertEqual((ch.port, ch.security, ch.domain, ch.username), (587, "starttls", "b.test", None))
        with self.env(**ok, UCP_SMTP_SECURITY="tls"):
            self.assertEqual(message_channel_from_env().port, 465)
        for bad in ({"UCP_SMTP_FROM": ""}, {"UCP_SMTP_FROM": "nobody"}, {"UCP_SMTP_USERNAME": "u"}, {"UCP_SMTP_SECURITY": "ssl"},
                    {"UCP_SMTP_PORT": "x"}, {"UCP_SMTP_SECURITY": "none", "UCP_SMTP_USERNAME": "u", "UCP_SMTP_PASSWORD": "p"}):
            with self.subTest(bad), self.env(**{**ok, **bad}), self.assertRaises(Invalid):
                message_channel_from_env()
        with self.assertRaises(Invalid):
            SmtpMessageChannel("h", sender="a@b.test\r\nBcc: x@y.test")


if __name__ == "__main__":
    unittest.main()
