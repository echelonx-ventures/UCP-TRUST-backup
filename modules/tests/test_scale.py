"""Scale (§29.4.1 Scale): directory search through the SearchIndex on a large directory (results equal a brute-force
scan, latency bounded, a stale index never returns the wrong person, existing deployments are back-filled, a failed
index write is repaired), and several server processes sharing one port and one store (requests spread over workers,
no evidence appended twice, every outbox entry relayed, a killed worker replaced, a clean stop)."""
import json
import os
import random
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.app import jobs  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.assurance import synthetic  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp_kernel.text import normalize_tokens  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SERVE = os.path.join(HERE, "..", "serve.py")


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(p / 100 * (len(xs) - 1)))]


class DirectorySearch(unittest.TestCase):
    N = int(os.environ.get("UCP_SCALE_DIRECTORY", "4000"))

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="ucp-scale-")
        cls.c = Container(profile="sqlite", data_dir=cls.dir, platform_key="pk", master_key=bytes(range(32)))
        t = cls.c.bootstrap_tenant("Big", "eu", [{"email": "a@big.test", "display_name": "A"}, {"email": "b@big.test", "display_name": "B"}])
        cls.ctx = cls.c.ctx_for(t["tenant"])
        cls.sc = system_call(cls.ctx, "scale")
        rnd, cls.people = random.Random(5), {}
        for i, p in enumerate(synthetic.population(17, cls.N // len(synthetic.ORIGINS) + 1)[: cls.N]):
            uid = cls.c.identity.create_principal(cls.sc, "PRN.HUM.EMPLOYEE", p["name"], [{"namespace": "EMAIL", "value": f"u{i}@big.test"},
                                                                                          {"namespace": "EMPLOYEE_NO", "value": f"E{i:06d}"}],
                                                  attributes={"department": rnd.choice(["Sales", "Ops", "Engineering", "Legal"])}, verified_by="HR")
            cls.people[uid] = p["name"]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def brute(self, q):
        terms = normalize_tokens(q)
        out = []
        for uid in self.people:
            d = self.c.identity.get(self.sc, uid)
            toks = set(normalize_tokens(" ".join([d["display_name"], *(i["value"] for i in d["identifiers"]),
                                                  (d["attributes"].get("department") or {}).get("value") or ""])))
            if all(any(t.startswith(w) for t in toks) for w in terms):
                out.append(uid)
        return set(out)

    def test_search(self):
        rnd = random.Random(8)
        names = list(self.people.values())
        queries = [n.split()[0][:3] + " " + n.split()[-1][:4] for n in rnd.sample(names, 25)] + \
                  ["e000123", "u17@big", "engineering kim", "garcia", "GARCÍA", "ивано", "zz-no-match"]
        lat = []
        for q in queries:
            t0 = time.perf_counter()
            got = self.c.identity.search(self.sc, q, limit=200)
            lat.append((time.perf_counter() - t0) * 1000)
            want = self.brute(q)
            self.assertEqual({r["uid"] for r in got}, set(sorted(want, key=lambda u: self.people[u].casefold())[:200]) if len(want) <= 200
                             else {r["uid"] for r in got} & want, q)
            if len(want) <= 200:
                self.assertEqual(len(got), len(want), q)
        self.assertLess(pct(lat, 95), 250, f"directory search p95 {pct(lat, 95):.1f} ms over {self.N} people")
        # a stale index never returns the wrong person
        uid = next(iter(self.people))
        old = self.people[uid]
        self.c.identity.rename(self.sc, uid, "Quintessa Zylberstein")
        self.assertEqual([r["uid"] for r in self.c.identity.search(self.sc, "quintessa")], [uid])
        self.assertNotIn(uid, [r["uid"] for r in self.c.identity.search(self.sc, old, limit=200)])
        self.c.search_index.index(self.ctx, "principals", uid, {"name": "Totally Different"}, "PERSONAL", {"DIRECTORY"})   # stale entry
        self.assertEqual(self.c.identity.search(self.sc, "totally different"), [])
        self.c.identity.erase(self.sc, uid)
        self.assertEqual(self.c.identity.search(self.sc, "quintessa"), [])
        self.assertEqual(self.c.search_index.search(self.ctx, "principals", "totally different", "DIRECTORY"), [])   # gone from the index itself

    def test_backfill_and_repair(self):
        d = tempfile.mkdtemp(prefix="ucp-scale-bf-")
        try:
            c = Container(profile="sqlite", data_dir=d, platform_key="pk", master_key=bytes(range(32)))
            t = c.bootstrap_tenant("Old", "eu", [{"email": "a@o.test", "display_name": "A"}, {"email": "b@o.test", "display_name": "B"}])
            ctx = c.ctx_for(t["tenant"])
            sc = system_call(ctx, "t")
            c.identity.search_index = None                                              # a deployment from before the index
            uid = c.identity.create_principal(sc, "PRN.HUM.EMPLOYEE", "Leopold Bloom", [{"namespace": "EMAIL", "value": "lb@o.test"}])
            c.identity.search_index = c.search_index
            self.assertEqual(c.identity.search(sc, "leopold"), [])
            self.assertGreaterEqual(jobs.run_once(c, ["identity.reindex_if_needed"])[t["tenant"]]["identity.reindex_if_needed"], 3)
            self.assertEqual([r["uid"] for r in c.identity.search(sc, "leopold")], [uid])
            self.assertEqual(jobs.run_once(c, ["identity.reindex_if_needed"])[t["tenant"]]["identity.reindex_if_needed"], 0)   # once
            orig = c.search_index.index
            c.search_index.index = lambda *a, **k: (_ for _ in ()).throw(ConnectionError("index down"))
            try:
                c.identity.rename(sc, uid, "Molly Bloom")                               # the change stands
            finally:
                c.search_index.index = orig
            self.assertEqual(c.identity.get(sc, uid)["display_name"], "Molly Bloom")
            self.assertEqual(c.identity.search(sc, "molly"), [])
            jobs.run_once(c, ["identity.reindex_if_needed"])
            self.assertEqual([r["uid"] for r in c.identity.search(sc, "molly")], [uid])
        finally:
            shutil.rmtree(d, ignore_errors=True)


class SharedStream(unittest.TestCase):
    def test_concurrent_publishers(self):
        """Several processes publish through their own connections to one SQLite stream: each event id once, no clashes."""
        from ucp_contracts import Ctx
        from ucp_sqlite.providers import SqliteEventStream
        d = tempfile.mkdtemp(prefix="ucp-stream-")
        try:
            a = os.path.join(d, "a.db"), os.path.join(d, "b.db")
            first = SqliteEventStream(*a)
            ctx = Ctx("t", "eu")
            first.create_stream(ctx, "s", 4)
            streams = [first] + [SqliteEventStream(*a) for _ in range(3)]
            errors = []

            def pub(st, k):
                for i in range(60):
                    try:
                        st.publish(ctx, "s", f"key{i % 7}", f"ev{i}", b"x")       # every publisher sends the same ids
                    except Exception as e:  # noqa: BLE001
                        errors.append(repr(e))
            ths = [threading.Thread(target=pub, args=(streams[k % 4], k)) for k in range(8)]
            for t in ths:
                t.start()
            for t in ths:
                t.join()
            self.assertEqual(errors, [])
            got = []
            while True:
                batch = first.poll(ctx, "s", "g", 500)
                if not batch:
                    break
                got += batch
            self.assertEqual(sorted(r.event_id for r in got), sorted(f"ev{i}" for i in range(60)))
            per = {}
            for r in got:
                per.setdefault(r.partition, []).append(r.offset)
            self.assertTrue(all(sorted(v) == list(range(len(v))) for v in per.values()), per)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class MultiProcess(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="ucp-mp-")
        self.mk, self.pk = secrets.token_bytes(32), secrets.token_hex(16)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        env = {**os.environ, "UCP_PLATFORM_KEY": self.pk, "UCP_MASTER_KEY": self.mk.hex(), "UCP_LOG_FORMAT": "json"}
        self.log = open(os.path.join(self.dir, "server.log"), "wb")
        self.profile = "production" if os.environ.get("UCP_PROFILE") == "production" else "sqlite"
        self.proc = subprocess.Popen([sys.executable, SERVE, "--profile", self.profile, "--data", self.dir, "--port", str(self.port),
                                      "--workers", "3", "--origin", "https://scale.test"], env=env, stdout=subprocess.DEVNULL, stderr=self.log)
        self.base = f"http://127.0.0.1:{self.port}"
        end = time.time() + 30
        while time.time() < end:
            try:
                urllib.request.urlopen(self.base + "/v1/ready", timeout=1).read()
                break
            except OSError:
                time.sleep(0.2)

    def tearDown(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(10)
        self.log.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def call(self, method, path, body=None, headers=None):
        req = urllib.request.Request(self.base + path, json.dumps(body).encode() if body is not None else None,
                                     {"Content-Type": "application/json", **(headers or {})}, method=method)
        try:
            with urllib.request.urlopen(req, timeout=15) as r:
                return r.status, json.loads(r.read() or b"{}"), r.headers.get("X-UCP-Instance")
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}"), e.headers.get("X-UCP-Instance")

    def workers(self):
        out = subprocess.run(["pgrep", "-P", str(self.proc.pid)], capture_output=True, text=True).stdout.split()
        return [int(p) for p in out]

    def test_workers(self):
        self.assertEqual(len(self.workers()), 3)
        s, t, _ = self.call("POST", "/v1/platform/tenants", {"name": "MP", "sovereign": "eu", "admins": [
            {"email": "a@mp.test", "display_name": "A"}, {"email": "b@mp.test", "display_name": "B"}]}, {"X-Platform-Key": self.pk})
        self.assertEqual(s, 201, t)
        hr = t["clients"]["hr"]
        h = {"X-Tenant": t["tenant"], "Authorization": f"Client {hr['client_id']}:{hr['client_secret']}"}
        seen, errors, lock = set(), [], threading.Lock()

        def work(k):
            for i in range(25):
                s, out, inst = self.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": f"W{k}-{i}", "email": f"w{k}.{i}@mp.test",
                                                                   "display_name": f"Worker {k} {i}", "department": "Ops"}, h)
                with lock:
                    seen.add(inst)
                    if s != 200:
                        errors.append((s, out))
        ths = [threading.Thread(target=work, args=(k,)) for k in range(8)]
        for th in ths:
            th.start()
        for th in ths:
            th.join()
        if errors:
            self.log.flush()
            tail = "\n".join(ln for ln in open(os.path.join(self.dir, "server.log"), errors="replace") if '"ERROR"' in ln)[-4000:]
            self.fail(f"{errors[:2]}\n--- server log ---\n{tail}")
        self.assertGreaterEqual(len(seen), 2, "requests should spread over the workers")
        # a worker dies: the supervisor replaces it and the service carries on
        victim = self.workers()[0]
        os.kill(victim, signal.SIGKILL)
        end = time.time() + 10
        while time.time() < end and (victim in self.workers() or len(self.workers()) < 3):
            time.sleep(0.2)
        self.assertEqual(len(self.workers()), 3)
        self.assertNotIn(victim, self.workers())
        self.assertEqual(self.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "after", "email": "after@mp.test",
                                                             "display_name": "After Crash", "department": "Ops"}, h)[0], 200)
        time.sleep(2.5)                                                     # relay tickers drain anything deferred
        # a clean stop
        self.proc.send_signal(signal.SIGTERM)
        self.proc.wait(15)
        self.assertEqual(self.workers(), [])
        # the shared store: every entry relayed exactly once, chain intact, everyone indexed
        c = Container(profile=self.profile, data_dir=self.dir, platform_key=self.pk, master_key=self.mk)
        ctx = c.ctx_for(t["tenant"])
        c.flush(ctx)
        self.assertEqual(c.relay.pending(ctx), 0)
        ev = c.evidence.verify(ctx)
        self.assertTrue(ev["ok"], ev)
        ids = [json.loads(r.data).get("outbox_id") for r in c.ledger.read(ctx, "evidence", 0, 1_000_000)]
        ids = [i for i in ids if i]
        self.assertEqual(len(ids), len(set(ids)), "an outbox entry was appended twice by two workers")
        sc = system_call(ctx, "t")
        self.assertEqual(len(c.identity.search(sc, "worker", limit=200)), 200)
        self.assertEqual(len(c.identity.search(sc, "worker 7", limit=200)), 32)        # "Worker 7 i" (25) and "Worker k 7" (7 more): prefix match


if __name__ == "__main__":
    unittest.main()
