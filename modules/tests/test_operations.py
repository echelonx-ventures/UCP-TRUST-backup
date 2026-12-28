"""Operations: Prometheus metrics (route templates, decisions, outbox), metrics access control, W3C trace context
(continuation, child spans, correlation ids on events and evidence, sampling, OTLP/HTTP export, exporter failure),
readiness, scheduled jobs, encrypted backups with tamper, truncation and wrong-key detection, restore and restore
drills (SQLite always; PostgreSQL when the production infrastructure is configured), and the Helm chart's guards and
security settings (when helm is installed)."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
import backup  # noqa: E402
from ucp.api.http import Api  # noqa: E402
from ucp.app import jobs  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.telemetry import Metrics, Tracer, parse_traceparent  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402
from ucp.ops import archive  # noqa: E402
from ucp_memory.integrations import MemorySpanExporter  # noqa: E402
from ucp_otlp import OtlpHttpExporter  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CHART = os.path.join(ROOT, "deploy", "helm", "ucp-trust")
TP = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"


class Collector(ThreadingHTTPServer):
    def __init__(self):
        self.bodies = []
        super().__init__(("127.0.0.1", 0), _CollectorHandler)


class _CollectorHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        self.server.bodies.append((self.path, self.headers.get("Content-Type"), json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


class Operations(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock()
        cls.spans = MemorySpanExporter()
        cls.c = Container(profile=os.environ.get("UCP_PROFILE", "memory"), data_dir=os.environ.get("UCP_DATA_DIR"), clock=cls.clock,
                          rp_origin=ORIGIN, platform_key="pk", master_key=bytes(range(32)), span_exporter=cls.spans)
        cls.api = Api(cls.c)
        _, cls.t = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.pep, cls.hr, cls.secrets = cls.t["clients"]["pep"], cls.t["clients"]["hr"], {}
        cls.ctx = cls.c.ctx_for(cls.t["tenant"])

    def scrape(self, token=None, ip="127.0.0.1"):
        h = {"Authorization": f"Bearer {token}"} if token else {}
        return self.api.handle_ex("GET", "/metrics", h, b"", ip)

    def test_metrics_tracing_readiness_jobs(self):
        cl, c = self.cl, self.c
        ada, bo = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        ada_t = self.admin_session("ada", "ada@acme.test")
        cl.call("GET", f"/v1/principals/{ada['principal']}/roles", token=ada_t, expect=200)
        cl.call("GET", f"/v1/principals/{bo['principal']}/roles", token=ada_t, expect=200)
        cl.call("GET", "/v1/no/such/route", expect=404)

        # ---- metrics: route templates (never raw ids), decisions, relay; access control ----
        s, text, h = self.scrape()
        self.assertEqual((s, h["Content-Type"]), (200, "text/plain; version=0.0.4; charset=utf-8"))
        text = text.decode()
        self.assertIn('ucp_http_requests_total{method="GET",route="/v1/principals/{uid}/roles",status="200"} 2', text)
        self.assertIn('ucp_http_requests_total{method="GET",route="unmatched",status="404"} 1', text)
        self.assertNotIn(ada["principal"], text)
        self.assertRegex(text, r'ucp_decisions_total\{outcome="PERMIT[A-Z_]*"\} \d+')
        self.assertRegex(text, r'ucp_outbox_relayed_total\{kind="event",domain="identity"\} \d+')
        self.assertIn('ucp_http_request_duration_seconds_bucket{route="/v1/principals/{uid}/roles",le="+Inf"} 2', text)
        self.assertEqual(self.scrape(ip="10.0.0.9")[0], 403)                                    # loopback only without a token
        c.metrics_token = "scrape-secret"
        try:
            self.assertEqual(self.scrape()[0], 401)
            self.assertEqual(self.scrape("wrong")[0], 401)
            self.assertEqual(self.scrape("scrape-secret", ip="10.0.0.9")[0], 200)
        finally:
            c.metrics_token = ""
        m = Metrics()
        m.counter("x_total", "x", ("k",)).inc(k='a"b\\c\nd')
        self.assertIn('x_total{k="a\\"b\\\\c\\nd"} 1', m.render())                                # exposition escaping
        with self.assertRaises(ValueError):
            m.counter("x_total", "x", ("k",)).inc(-1, k="a")

        # ---- tracing: continue the caller's trace; child spans; correlation ids; response header ----
        self.spans.spans.clear()
        s, out, h = self.api.handle_ex("POST", "/v1/hr/events", {"X-Tenant": self.t["tenant"], "traceparent": TP,
                                                                 "Authorization": f"Client {self.hr['client_id']}:{self.hr['client_secret']}"},
                                       json.dumps({"type": "JOINER", "employee_no": "E-9", "email": "zed@acme.test", "display_name": "Zed",
                                                   "department": "Ops"}).encode())
        self.assertEqual(s, 200, out)
        trace_id, parent, sampled = parse_traceparent(h["traceparent"])
        self.assertEqual((trace_id, sampled), ("4bf92f3577b34da6a3ce929d0e0e4736", True))
        c.tracer.flush()
        server = [x for x in self.spans.spans if x["kind"] == "SERVER"][-1]
        self.assertEqual((server["trace_id"], server["parent_span_id"], server["span_id"]), (trace_id, "00f067aa0ba902b7", parent))
        self.assertEqual((server["name"], server["attributes"]["http.route"], server["attributes"]["http.response.status_code"]),
                         ("POST /v1/hr/events", "/v1/hr/events", 200))
        recs = [r for r in c.evidence.records(self.ctx) if r.get("correlation_id") == trace_id]
        self.assertTrue(recs, "evidence written in the request carries the trace id")
        self.assertTrue(any(e["correlation_id"] == trace_id for e in c.relay.read_events(self.ctx, "identity", "ops-test")))
        self.spans.spans.clear()
        self.decide(ada_t, "ucp:principal.read", {"type": "tenant_admin", "scope": self.t["root_scope"]})
        c.tracer.flush()
        server = [x for x in self.spans.spans if x["kind"] == "SERVER"][-1]
        dec = [x for x in self.spans.spans if x["name"] == "ucp.decide"][-1]
        self.assertEqual((dec["trace_id"], dec["parent_span_id"]), (server["trace_id"], server["span_id"]))
        self.assertEqual(dec["attributes"]["ucp.outcome"], "PERMIT_WITH_OBLIGATIONS")
        bad = self.api.handle_ex("GET", "/v1/health", {"traceparent": "00-" + "0" * 32 + "-00f067aa0ba902b7-01"}, b"")[2]["traceparent"]
        self.assertNotIn("0" * 32, bad)                                                          # invalid parents start a new trace
        # sampling: an unsampled parent is honored and nothing is exported
        c.tracer.flush()
        self.spans.spans.clear()
        h = self.api.handle_ex("GET", "/v1/health", {"traceparent": TP[:-2] + "00"}, b"")[2]
        self.assertTrue(h["traceparent"].endswith("-00"))
        c.tracer.flush()
        self.assertEqual(self.spans.spans, [])
        never = Tracer(MemorySpanExporter(), sample_ratio=0.0, interval_s=0)
        with never.span("x"):
            pass
        never.flush()
        self.assertEqual(never.exporter.spans, [])

        # ---- OTLP/HTTP export to a collector; a failing exporter never fails requests ----
        col = Collector()
        threading.Thread(target=col.serve_forever, daemon=True).start()
        try:
            tr = Tracer(OtlpHttpExporter(f"http://127.0.0.1:{col.server_address[1]}", resource={"deployment.environment": "test"}), interval_s=0)
            with tr.span("parent", kind="SERVER", traceparent=TP) as p:
                with tr.span("child", attributes={"n": 3, "ok": True}):
                    pass
                p.error("boom")
            self.assertEqual(tr.flush(), 2)
            path, ctype, body = col.bodies[-1]
            self.assertEqual((path, ctype), ("/v1/traces", "application/json"))
            rs = body["resourceSpans"][0]
            self.assertIn({"key": "service.name", "value": {"stringValue": "ucp-trust"}}, rs["resource"]["attributes"])
            spans = {s_["name"]: s_ for s_ in rs["scopeSpans"][0]["spans"]}
            self.assertEqual((spans["child"]["traceId"], spans["child"]["parentSpanId"]), (TP[3:35], spans["parent"]["spanId"]))
            self.assertEqual((spans["parent"]["kind"], spans["parent"]["status"]["code"], spans["child"]["kind"]), (2, 2, 1))
            self.assertIn({"key": "n", "value": {"intValue": "3"}}, spans["child"]["attributes"])
            self.assertTrue(spans["parent"]["startTimeUnixNano"].isdigit())
        finally:
            col.shutdown()
            col.server_close()
        dead = Tracer(OtlpHttpExporter("http://127.0.0.1:1", timeout=0.5), metrics=Metrics(), interval_s=0)
        with dead.span("lost"):
            pass
        dead.flush()
        self.assertEqual(dead.m_dropped.value(reason="export_failed"), 1)
        real = c.tracer.exporter
        c.tracer.exporter = OtlpHttpExporter("http://127.0.0.1:1", timeout=0.5)
        try:
            self.assertEqual(self.api.handle("GET", "/v1/health", {}, b"")[0], 200)
            c.tracer.flush()
        finally:
            c.tracer.exporter = real

        # ---- readiness: every provider is probed; a broken one makes the instance unready ----
        self.assertEqual(self.api.handle("GET", "/v1/ready", {}, b"")[0], 200)
        orig = c.kms.algorithms
        c.kms.algorithms = lambda: (_ for _ in ()).throw(ConnectionError("hsm unreachable"))
        try:
            s, out = self.api.handle("GET", "/v1/ready", {}, b"")
            self.assertEqual((s, out["ready"], out["checks"]["keys"]), (503, False, "error: ConnectionError"))
            self.assertEqual(self.api.handle("GET", "/v1/health", {}, b"")[0], 200)                 # liveness is unaffected
        finally:
            c.kms.algorithms = orig

        # ---- scheduled jobs: every job runs for every tenant; a failing job does not stop the others ----
        report = jobs.run_once(c)
        self.assertEqual(set(report[self.t["tenant"]]), set(jobs.JOBS))
        self.assertFalse([v for v in report[self.t["tenant"]].values() if str(v).startswith("error")])
        seals = c.evidence.verify(self.ctx)["seals"]
        self.assertGreaterEqual(seals, 1)
        orig = c.privacy.overdue
        c.privacy.overdue = lambda call: 1 / 0
        try:
            out = jobs.run_once(c)[self.t["tenant"]]
        finally:
            c.privacy.overdue = orig
        self.assertEqual(out["privacy.overdue"], "error: ZeroDivisionError")
        self.assertNotIn("error", str(out["notifications.dispatch_due"]))
        self.assertRegex(c.metrics.render(), r'ucp_job_runs_total\{job="privacy.overdue",result="error"\} [1-9]')


def _drivers() -> bool:
    import importlib.util
    return all(importlib.util.find_spec(m) for m in ("psycopg", "pkcs11", "redis"))


class Backups(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="ucp-ops-test-")
        self.key = os.urandom(32)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _tenant(self, c, name):
        api = Api(c)
        return Client(api).call("POST", "/v1/platform/tenants", {"name": name, "sovereign": "eu", "admins": [
            {"email": f"a@{name}.test", "display_name": "A"}, {"email": f"b@{name}.test", "display_name": "B"}]}, platform="pk", expect=201)[1]

    def test_archive_integrity(self):
        src = os.path.join(self.tmp, "big.db")
        with open(src, "wb") as f:
            f.write(os.urandom(2 * archive.CHUNK + 123))
        out = os.path.join(self.tmp, "arch")
        os.makedirs(out)
        e = archive.encrypt_file(self.key, src, os.path.join(out, "big.db.enc"), "big.db")
        archive.write_manifest(self.key, out, {"profile": "sqlite", "files": [e]})
        archive.verify(self.key, out, os.path.join(self.tmp, "v"))
        with self.assertRaises(archive.BackupError):
            archive.verify(os.urandom(32), out, os.path.join(self.tmp, "v2"))                      # wrong key
        enc = os.path.join(out, "big.db.enc")
        raw = bytearray(open(enc, "rb").read())
        for mutate in (lambda b: b.__setitem__(100, b[100] ^ 1),                                     # flipped bit
                       lambda b: b.__delitem__(slice(len(b) - archive.CHUNK // 2, None))):          # truncated
            b = bytearray(raw)
            mutate(b)
            open(enc, "wb").write(b)
            with self.assertRaises(archive.BackupError):
                archive.verify(self.key, out, os.path.join(self.tmp, "v3"))
        # dropping the whole final chunk is caught too: the remaining last chunk was not sealed as final
        first_len = int.from_bytes(raw[4:8], "big")
        second_end = 8 + first_len + 4 + int.from_bytes(raw[8 + first_len:12 + first_len], "big")
        open(enc, "wb").write(raw[:second_end])
        with self.assertRaises(archive.BackupError):
            archive.verify(self.key, out, os.path.join(self.tmp, "v4"))
        open(enc, "wb").write(raw)
        m = json.load(open(os.path.join(out, "manifest.json")))
        m["manifest"]["files"][0]["size"] += 1
        json.dump(m, open(os.path.join(out, "manifest.json"), "w"))
        with self.assertRaises(archive.BackupError):
            archive.read_manifest(self.key, out)
        with self.assertRaises(archive.BackupError):
            archive.encrypt_file(b"short", src, enc, "x")

    def test_sqlite_backup_restore_drill(self):
        data, mk = os.path.join(self.tmp, "data"), bytes(range(32))
        c = Container(profile="sqlite", data_dir=data, platform_key="pk", master_key=mk)
        t = self._tenant(c, "acme")
        ctx = c.ctx_for(t["tenant"])
        before = c.evidence.verify(ctx)["records"]
        out = os.path.join(self.tmp, "bk")
        m = backup.create("sqlite", out, self.key, data_dir=data)                                 # online, while c is open
        self.assertEqual(sorted(f["name"] for f in m["files"]), sorted(n for n in os.listdir(data) if n.endswith(".db")))
        self._tenant(c, "later")                                                                   # after the backup
        newer = os.path.join(self.tmp, "bk2")
        backup.create("sqlite", newer, self.key, data_dir=data)
        shutil.copyfile(os.path.join(out, "aggregates.db.enc"), os.path.join(newer, "aggregates.db.enc"))   # rollback of one file
        with self.assertRaises(archive.BackupError):
            backup.verify(newer, self.key)
        self.assertEqual(backup.verify(out, self.key)["profile"], "sqlite")
        restored = os.path.join(self.tmp, "restored")
        backup.restore(out, self.key, data_dir=restored)
        with self.assertRaises(FileExistsError):
            backup.restore(out, self.key, data_dir=restored)                                       # never over existing data
        r = Container(profile="sqlite", data_dir=restored, platform_key="pk", master_key=mk)
        self.assertEqual([x["name"] for x in r.tenancy.list_tenants("eu")], ["acme"])
        ev = r.evidence.verify(r.ctx_for(t["tenant"]))
        self.assertEqual((ev["ok"], ev["records"]), (True, before))
        self.assertEqual(r.identity.get(__import__("ucp.core.store", fromlist=["system_call"]).system_call(r.ctx_for(t["tenant"]), "t"),
                                        t["admins"][0]["principal"])["display_name"], "A")
        rep = backup.drill(out, self.key, mk)
        self.assertTrue(rep["ok"], rep)
        self.assertEqual([x["name"] for x in rep["tenants"]], ["acme"])
        with self.assertRaises(archive.BackupError):
            backup.create("sqlite", out, self.key, data_dir=data)                                  # never into a used directory
        with self.assertRaises(archive.BackupError):
            backup.restore(out, os.urandom(32), data_dir=os.path.join(self.tmp, "r2"))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "r2", "aggregates.db")))            # nothing written on failure

    @unittest.skipUnless(os.environ.get("UCP_PG_DSN") and shutil.which("pg_dump") and _drivers(), "production infrastructure not configured")
    def test_postgres_backup_drill(self):
        schema = f"bk_{os.getpid()}_{os.urandom(2).hex()}"
        env = dict(os.environ)
        os.environ["UCP_PG_SCHEMA"] = schema
        try:
            c = Container(profile="production", platform_key="pk")
            t = self._tenant(c, "pgacme")
            out = os.path.join(self.tmp, "pgbk")
            m = backup.create("production", out, self.key, dsn=os.environ["UCP_PG_DSN"], schema=schema)
            self.assertEqual(m["source"]["schemas"], [schema, schema + "_kms"])
            rep = backup.drill(out, self.key)
            self.assertTrue(rep["ok"], rep)
            self.assertEqual([x["tenant"] for x in rep["tenants"]], [t["tenant"]])
        finally:
            os.environ.clear()
            os.environ.update(env)


@unittest.skipUnless(shutil.which("helm"), "helm not installed")
class HelmChart(unittest.TestCase):
    def render(self, *sets, ok=True):
        r = subprocess.run(["helm", "template", "t", CHART, *[x for s in sets for x in ("--set", s)]], capture_output=True, text=True)
        if ok:
            self.assertEqual(r.returncode, 0, r.stderr)
            return r.stdout
        self.assertNotEqual(r.returncode, 0)
        return r.stderr

    def test_chart(self):
        self.assertEqual(subprocess.run(["helm", "lint", CHART, "--set", "existingSecret=s"], capture_output=True).returncode, 0)
        self.assertIn("existingSecret must name", self.render(ok=False))
        self.assertIn("replicas must be 1", self.render("existingSecret=s", "profile=sqlite", ok=False))
        self.assertIn("origin must be an https URL", self.render("existingSecret=s", "origin=http://x", ok=False))
        prod = self.render("existingSecret=s", "metrics.serviceMonitor.enabled=true")
        kinds = sorted(ln.split(": ")[1] for ln in prod.splitlines() if ln.startswith("kind: "))
        self.assertEqual(kinds, sorted(["Deployment", "Service", "ServiceAccount", "PersistentVolumeClaim", "CronJob", "CronJob", "CronJob",
                                        "PodDisruptionBudget", "HorizontalPodAutoscaler", "NetworkPolicy", "ServiceMonitor"]))
        for needle in ("runAsNonRoot: true", "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false", "drop: [ALL]",
                       "automountServiceAccountToken: false", "path: /v1/ready", "path: /v1/health", "concurrencyPolicy: Forbid",
                       "seccompProfile: {type: RuntimeDefault}", "secretRef: {name: s}"):
            self.assertIn(needle, prod)
        self.assertIn("--report --keep $BACKUP_KEEP", prod)
        self.assertNotIn("--offsite", prod)
        self.assertIn("--report --offsite", self.render("existingSecret=s", "backup.drillOffsite=true"))
        self.assertEqual(prod.count("readOnlyRootFilesystem: true"), 4)                            # server and three CronJobs
        self.assertNotIn("UCP_PLATFORM_KEY\n          value", prod)                                  # secrets only via secretRef
        tls = self.render("existingSecret=s", "tls.secretName=ucp-tls", "trustedProxies={10.0.0.0/8}")
        self.assertIn("scheme: HTTPS", tls)
        self.assertIn("secretName: ucp-tls", tls)
        self.assertIn("value: /etc/ucp/tls/tls.crt", tls)
        self.assertIn('value: "10.0.0.0/8"', tls)
        self.assertIn("tls.clientCASecretName needs tls.secretName", self.render("existingSecret=s", "tls.clientCASecretName=x", ok=False))
        lite = self.render("existingSecret=s", "profile=sqlite", "replicas=1", "autoscaling.enabled=false")
        self.assertIn("type: Recreate", lite)
        self.assertNotIn("kind: CronJob", lite)
        self.assertIn("name: UCP_JOBS_INTERVAL", lite)

    def test_ingress_and_alerts(self):
        web = self.render("existingSecret=s", "origin=https://id.acme.example", "ingress.enabled=true", "ingress.className=nginx", "ingress.clusterIssuer=le")
        for needle in ("kind: Ingress", 'host: "id.acme.example"', "ingressClassName: nginx", 'cert-manager.io/cluster-issuer: "le"', "secretName: t-ucp-trust-ingress-tls",
                       "path: /metrics", "name: t-ucp-trust-nowhere"):
            self.assertIn(needle, web)
        self.assertNotIn("nowhere", self.render("existingSecret=s", "ingress.enabled=true", "ingress.exposeMetrics=true"))
        self.assertIn("needs metrics.serviceMonitor", self.render("existingSecret=s", "metrics.alerts.enabled=true", ok=False))
        out = self.render("existingSecret=s", "metrics.alerts.enabled=true", "metrics.serviceMonitor.enabled=true", "metrics.dashboard.enabled=true")
        self.assertIn("kind: PrometheusRule", out)
        self.assertIn("> 93600", out)
        self.assertIn("ucp-trust.json", out)


class Monitoring(unittest.TestCase):
    """Alerts and the dashboard are worth nothing if they ask for numbers the server does not publish, or name no remedy."""
    def test_names_exist_and_every_alert_has_a_page(self):
        c = Container(profile="memory", platform_key="pk")
        Api(c)
        published = set(re.findall(r"^# TYPE (\w+)", c.metrics.render(), re.M))
        with open(os.path.join(CHART, "templates", "monitoring.yaml")) as f:
            rules = f.read()
        with open(os.path.join(CHART, "dashboard.json")) as f:
            board = f.read()
        used = {re.sub(r"_bucket$", "", n) for n in re.findall(r"\bucp_\w+", rules + board)}
        self.assertEqual(used - published, set())
        with open(os.path.join(ROOT, "deploy", "RUNBOOK.md")) as f:
            book = re.findall(r"^### (\w+)$", f.read(), re.M)
        self.assertEqual(sorted(re.findall(r"- alert: (\w+)", rules)), sorted(book))

    def test_the_last_run_of_the_jobs_is_known(self):
        c = Container(profile="memory", platform_key="pk", clock=ManualClock())
        Client(Api(c)).call("POST", "/v1/platform/tenants", {"name": "x", "sovereign": "eu", "admins": [{"email": "a@x.test", "display_name": "A"}, {"email": "b@x.test", "display_name": "B"}]}, platform="pk", expect=201)
        self.assertRegex(c.metrics.render(), r"ucp_jobs_last_run_time_seconds 0\b")
        jobs.run_once(c)
        self.assertRegex(c.metrics.render(), rf"ucp_jobs_last_run_time_seconds {c.clock.now() // 10**9}\b")
        c.privacy.overdue = None
        jobs.run_once(c)
        self.assertRegex(c.metrics.render(), r"ucp_jobs_last_run_failures 1\b")


if __name__ == "__main__":
    unittest.main()
