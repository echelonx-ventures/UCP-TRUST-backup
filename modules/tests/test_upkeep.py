"""Keeping a server healthy for years: clean-up of old data, database upgrades, bounded threads and connections, workers that
crash or are stopped, and requests other than GET, POST and PUT."""
import http.client
import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ucp  # noqa: E402,F401
from ucp_contracts import Ctx, Invalid, NotFound  # noqa: E402
from ucp_kernel.migrations import Step, pending  # noqa: E402
from ucp.api.http import Api, Work, serve  # noqa: E402
from ucp.app import jobs, relay  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.store import Call, system_call  # noqa: E402
from ucp.core.util import DAY, ManualClock  # noqa: E402
from ucp.ops import retention  # noqa: E402
from ucp.privacy.service import HOLD_SM  # noqa: E402

from tests.harness import Client, Harness, fresh_container  # noqa: E402

PW = "violet harbor lantern"
SERVE = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "serve.py"))


class CleanUp(Harness, unittest.TestCase):
    def setUp(self):
        self.clock = ManualClock()
        self.c = fresh_container(self.clock)
        self.api, self.secrets = Api(self.c), {}
        self.t = Client(self.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)[1]
        self.cl, self.pep = Client(self.api, self.t["tenant"]), self.t["clients"]["pep"]
        self.ctx = self.c.ctx_for(self.t["tenant"])
        self.sc = system_call(self.ctx, "test")

    def days(self, n):
        self.clock.advance(n * 86400)

    def settings(self, expect=200, **kw):
        return self.api.handle("PUT", "/v1/platform/retention", {"X-Platform-Key": "pk", "X-Operator": "sam"}, json.dumps(kw).encode())

    def test_old_sign_ins_go_and_everything_else_works_on(self):
        self.enroll("ada", self.t["admins"][0]["enrollment_code"], PW)
        old = self.admin_session("ada", "ada@acme.test")
        for _ in range(5):
            self.c.identity.set_attributes(self.sc, self.t["admins"][0]["principal"], {"department": "x"}, "TEST")
        self.days(20)
        fresh = self.admin_session("ada", "ada@acme.test")
        n = lambda kind, field, value: len(self.c.aggregates.query(self.ctx, kind, field, value))      # noqa: E731
        before = n("session", "principal", self.t["admins"][0]["principal"])
        self.days(12)                                                     # the first sign-in is 32 days old, the second 12
        report = self.c.retention.run_if_due(self.ctx)
        self.assertGreater(report["sign_in_records"], 0)
        self.assertEqual(before - n("session", "principal", self.t["admins"][0]["principal"]), 1)
        self.assertIsNone(self.c.retention.run_if_due(self.ctx))           # once a day
        self.cl.call("GET", "/v1/me", token=old, expect=401)
        self.cl.call("GET", "/v1/me", token=fresh, expect=401)              # expired, but still known
        self.days(100)
        self.assertGreater(self.c.retention.run_if_due(self.ctx)["old_versions"], 0)
        tok = self.admin_session("ada", "ada@acme.test")                    # accounts, rights and evidence are intact
        self.cl.call("GET", "/v1/administrators", token=tok, expect=200)
        self.assertTrue(self.c.evidence.verify(self.ctx)["ok"])

    def test_the_job_runs_for_every_company_and_the_platform(self):
        out = jobs.run_once(self.c, only=["retention.clean_up", "retention.platform"])
        self.assertNotIn("platform", out)
        for ctx in (self.ctx, Ctx("platform", "eu"), Ctx("platform", "in")):
            self.assertEqual(self.c.retention.runs.get(system_call(ctx, "x"), "last")[0]["at"] > 0, True)

    def test_evidence_details_only_if_asked_and_never_under_a_hold(self):
        details = lambda: sum(r["details"] is not None for r in self.c.evidence.records(self.ctx))      # noqa: E731
        everything = details()
        self.days(800)
        self.c.retention.run_if_due(self.ctx)
        self.assertEqual(details() >= everything, True)
        self.assertEqual(self.settings(evidence_detail_days=400)[0], 200)
        hold = self.c.privacy.place_hold(Call(ctx=self.ctx, actor=self.t["admins"][0]["principal"]), [self.t["admins"][1]["principal"]], "court case")
        self.days(1)
        self.assertNotIn("evidence_details", self.c.retention.run_if_due(self.ctx))
        self.assertGreaterEqual(details(), everything)
        self.c.privacy.holds.transition(self.sc, hold["uid"], HOLD_SM, "release", "privacy.legal_hold.released")
        self.days(1)
        gone = self.c.retention.run_if_due(self.ctx)["evidence_details"]
        self.assertGreaterEqual(gone, everything)
        v = self.c.evidence.verify(self.ctx)
        self.assertTrue(v["ok"], v)
        self.days(1)
        self.assertEqual(self.c.retention.run_if_due(self.ctx)["evidence_details"], 0)          # goes on where it stopped

    def test_settings_are_checked(self):
        for bad in ({"sign_in_days": 7}, {"history_days": 0}, {"events_kept": 10}, {"evidence_detail_days": 30}, {"key_log_days": None}, {"history_days": True},
                    {"history_days": 1.5}, {"other": 1}):
            self.assertEqual(self.settings(**bad)[0], 400, bad)
        self.assertEqual(self.settings(history_days=10)[1]["sign_in_days"], 30)
        self.assertEqual(self.c.retention.settings()["history_days"], 10)

    def test_every_event_lane_is_covered(self):
        """A lane missing from the list would grow for ever."""
        root = os.path.join(os.path.dirname(SERVE), "ucp")
        found = set()
        for d, _, files in os.walk(root):
            for f in files:
                if f.endswith(".py"):
                    src = open(os.path.join(d, f), encoding="utf-8").read()
                    for m in re.finditer(r"\.(?:create|update|transition)\((.{0,700}?)\n\n", src + "\n\n", re.S):
                        found |= {x.split(".")[0] for x in re.findall(r'f?"([a-z0-9_]+\.[a-z0-9_.]+)', m.group(1))}
        self.assertGreater(len(found), 40)
        self.assertEqual(found - set(retention.LANES), set())


class Upgrades(unittest.TestCase):
    ONE, TWO = Step(("CREATE TABLE a(x INT)",)), Step(("ALTER TABLE a ADD y INT",))

    def test_rules(self):
        done = {1: (self.ONE.digest, False)}
        self.assertEqual([n for n, _ in pending("a", {}, [self.ONE, self.TWO], True)], [1, 2])
        self.assertEqual([n for n, _ in pending("a", done, [self.ONE, self.TWO], True)], [2])
        self.assertEqual(pending("a", done, [self.ONE], False), [])
        with self.assertRaisesRegex(Invalid, "--migrate"):
            pending("a", done, [self.ONE, self.TWO], False)
        with self.assertRaisesRegex(Invalid, "must not be edited"):
            pending("a", done, [self.TWO], True)
        newer = {**done, 2: (self.TWO.digest, False)}
        with self.assertLogs("ucp.migrations", "WARNING"):
            self.assertEqual(pending("a", newer, [self.ONE], True), [])                   # the previous release goes on working
        with self.assertRaisesRegex(Invalid, "newer release"):
            pending("a", {**done, 2: (self.TWO.digest, True)}, [self.ONE], True)


class Threads(unittest.TestCase):
    class Slow:
        def __init__(self):
            self.go, self.now, self.most, self.lock, self.names = threading.Event(), 0, 0, threading.Lock(), set()

        def handle_ex(self, *a):
            if a[1] == "/v1/health":
                return 200, {}, {}
            with self.lock:
                self.now += 1
                self.most = max(self.most, self.now)
                self.names.add(threading.current_thread().name)
            self.go.wait(10)
            with self.lock:
                self.now -= 1
            return 200, {}, {}

    def test_only_so_many_at_once(self):
        api, work, got = self.Slow(), Work(3, waiting=1), []
        ts = [threading.Thread(target=lambda: got.append(work.run(api, "GET", "/x", {}, b"", "")[0])) for _ in range(10)]
        for t in ts:
            t.start()
        end = time.time() + 5
        while (len(got) < 4 or api.most < 3) and time.time() < end:
            time.sleep(0.01)
        self.assertEqual(sorted(got), [503] * 4)                       # 3 working, 3 waiting, the rest told to come back
        self.assertEqual(work.run(api, "GET", "/v1/health", {}, b"", "")[0], 200)
        api.go.set()
        for t in ts:
            t.join(5)
        self.assertEqual((sorted(got), api.most, len(api.names)), ([200] * 6 + [503] * 4, 3, 3))
        work.close()

    def test_methods_over_http(self):
        c = Container(platform_key="pk", rp_origin="http://localhost")
        httpd = serve(c, port=0)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()

        def ask(method, path, headers=None, body=None):
            k = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
            k.request(method, path, body, headers or {})
            r = k.getresponse()
            return r.status, r.read(), dict(r.getheaders())
        try:
            t = c.bootstrap_tenant("T", "eu", [{"email": "a@t.test", "display_name": "A"}, {"email": "b@t.test", "display_name": "B"}])
            self.assertEqual(ask("DELETE", "/v1/decisions/cache", {"X-Tenant": t["tenant"]})[0], 401)      # reaches the route now
            s, body, h = ask("HEAD", "/v1/health")
            self.assertEqual((s, body), (200, b""))
            self.assertGreater(int(h["Content-Length"]), 0)
            s, body, _ = ask("OPTIONS", f"/oidc/{t['tenant']}/jwks", {"Origin": "https://x.test"})
            self.assertEqual((s, body), (204, b""))
            self.assertEqual(ask("POST", "/v1/auth/login", {"Content-Length": "abc"})[0], 400)
            self.assertEqual(ask("POST", "/v1/auth/login", {"Transfer-Encoding": "chunked"})[0], 411)
        finally:
            httpd.shutdown()
            httpd.server_close()


class Workers(unittest.TestCase):
    def test_a_dead_process_is_noticed(self):
        alive = relay._Alive("ab" * 8)
        self.assertFalse(relay._Alive.ended("ab" * 8))
        self.assertFalse(relay._Alive.ended("cd" * 8))                    # unknown: may be on another machine
        self.assertFalse(relay._Alive.ended("../../etc/passwd"))
        code = ("import sys,os;sys.path.insert(0,sys.argv[1]);import ucp;from ucp.app import relay;a=relay._Alive('ef'*8);"
                "assert a.file;os.kill(os.getpid(),9)")
        subprocess.run([sys.executable, "-c", code, os.path.dirname(SERVE)], timeout=30)
        self.assertTrue(os.path.exists(relay._Alive.path("ef" * 8)))
        self.assertTrue(relay._Alive.ended("ef" * 8))
        self.assertFalse(os.path.exists(relay._Alive.path("ef" * 8)))
        path = relay._Alive.path("ab" * 8)
        del alive
        self.assertFalse(os.path.exists(path))

    def test_the_lease_of_a_dead_process_is_taken_over(self):
        c = Container(platform_key="pk")
        ctx = Ctx("t", "eu")
        dead, lost = "12" * 8, "34" * 8
        with open(relay._Alive.path(dead), "w"):
            pass
        for owner, taken in ((dead, True), (lost, False)):
            v = c.aggregates.save(ctx, "relay_lease", "outbox", 0, {"owner": owner, "until": time.time_ns() + 10 ** 10}, [])
            self.assertEqual(c.relay._acquire(ctx) is not None, taken)
            c.aggregates.delete(ctx, "relay_lease", "outbox", v + taken, "HARD")

    def test_stopping_right_after_a_crash(self):
        """The stop used to hang when it met the supervisor replacing a worker."""
        with tempfile.TemporaryDirectory() as d:
            for attempt, pause in enumerate((0.0, 0.25, 0.49, 0.55, 0.7)):
                with socket.create_server(("127.0.0.1", 0)) as s:
                    port = s.getsockname()[1]
                env = {**os.environ, "UCP_PLATFORM_KEY": "pk", "UCP_MASTER_KEY": "11" * 32}
                p = subprocess.Popen([sys.executable, SERVE, "--profile", "sqlite", "--data", os.path.join(d, "data"), "--port", str(port), "--workers", "2"],
                                     env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    end = time.time() + 30
                    while time.time() < end:
                        try:
                            k = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                            k.request("GET", "/v1/ready")
                            if k.getresponse().status == 200:
                                break
                        except OSError:
                            time.sleep(0.1)
                    kids = [int(x) for x in subprocess.run(["pgrep", "-P", str(p.pid)], capture_output=True, text=True).stdout.split()]
                    os.kill(kids[0], signal.SIGKILL)
                    time.sleep(pause)
                    p.terminate()
                    p.wait(20)
                    left = [x for x in kids if subprocess.run(["ps", "-p", str(x)], capture_output=True).returncode == 0]
                    self.assertEqual(left, [], attempt)
                finally:
                    if p.poll() is None:
                        subprocess.run(["pkill", "-9", "-P", str(p.pid)])
                        p.kill()
                        p.wait()


if __name__ == "__main__":
    unittest.main()
