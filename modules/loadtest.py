"""Load and performance testing (architecture §29.4.1 Performance and Scale, §24.7.2 decision latency budget).

  python3 modules/loadtest.py --users 2000 --reports 1500 --rate 200 --duration 30          # one run at a target rate
  python3 modules/loadtest.py --users 2000 --find-capacity                                  # step the rate up until an SLO breaks

1. Seed: a tenant with N people from HR, a role catalog, role assignments, a manager hierarchy with one super-node
   manager, and a pre-established session per person. Seeding is done once into a SQLite data directory.
2. In-process budgets: the decision path (`DecisionService.decide`) is timed against the §24.7.2 budget of 10 ms p99
   (rules only), and graph checks against the super-node against 2 ms p99.
3. HTTP load: the server runs as a separate process on the seeded data; worker threads send an open-loop mix
   (decisions from a PEP client, directory reads, password sign-ins) at the target rate. Latency is measured from the
   scheduled send time, so a slow server cannot hide queueing (no coordinated omission).
4. Gates: error rate ≤ 0.1 %, decision p99 over HTTP ≤ --http-p99-ms, achieved rate ≥ 95 % of target. A JSON report
   is written with every number.

Planned peak and the 1.5× scale factor come from the deployment's capacity plan; pass them as --rate.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ucp  # noqa: E402,F401
from ucp.app.container import Container  # noqa: E402
from ucp.authentication import factors  # noqa: E402
from ucp.core.store import Call, system_call  # noqa: E402

PASSWORD = "load test passphrase 7"
ACTIONS = [("app:doc.read", "READ_ONLY", "LOW"), ("app:doc.write", "REVERSIBLE", "MEDIUM"), ("app:ticket.close", "REVERSIBLE", "MEDIUM"),
           ("app:report.export", "READ_ONLY", "MEDIUM"), ("app:payment.approve", "FINANCIAL", "HIGH")]
ROLES = {"reader": ["app:doc.read"], "editor": ["app:doc.read", "app:doc.write"], "support": ["app:ticket.close", "app:doc.read"],
         "analyst": ["app:report.export"], "approver": ["app:payment.approve"]}


def pct(xs: list[float], p: float) -> float:
    if not xs:
        return 0.0
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(p / 100 * (len(xs) - 1))))]


def summary(xs: list[float]) -> dict:
    return {"n": len(xs), "p50_ms": round(pct(xs, 50), 2), "p95_ms": round(pct(xs, 95), 2), "p99_ms": round(pct(xs, 99), 2),
            "max_ms": round(max(xs), 2) if xs else 0}


# ---- seeding ---------------------------------------------------------------------------------------------------------
def seed(data_dir: str, master_key: bytes, users: int, reports: int, platform_key: str, password_users: int = 50) -> dict:
    from ucp.api.http import Api
    os.environ["UCP_PLATFORM_KEY"] = platform_key
    c = Container(profile="sqlite", data_dir=data_dir, master_key=master_key, platform_key=platform_key, rp_origin="https://load.test")
    api = Api(c)
    s, t = api.handle("POST", "/v1/platform/tenants", {"X-Platform-Key": platform_key},
                      json.dumps({"name": "Load", "sovereign": "eu", "admins": [{"email": "ada@load.test", "display_name": "Ada"},
                                                                                {"email": "bo@load.test", "display_name": "Bo"}]}).encode())
    assert s == 201, t
    ctx = c.ctx_for(t["tenant"])
    sc = system_call(ctx, "loadseed")
    owner = t["admins"][1]["principal"]
    for code, side, crit in ACTIONS:
        c.entitlements.register_action(sc, code, ["document"], crit, side)
    for name, acts in ROLES.items():
        c.entitlements.define_role(sc, name, [{"effect": "ALLOW", "actions": acts, "resource_types": ["document"]}], "MEDIUM", owner)
    iga = Call(ctx=ctx, actor=c.system(ctx)["iga_principal"])
    root = t["root_scope"]
    people, sessions, rnd = [], [], random.Random(7)
    verifier = factors.hash_password(PASSWORD)          # hashed once: the cost is the point of the hash, not of the seed
    hr = Call(ctx=ctx, actor=c.system(ctx)["iga_principal"])
    for i in range(users):
        out = c.governance.hr_event(hr, {"type": "JOINER", "employee_no": f"E-{i}", "email": f"u{i}@load.test", "display_name": f"User {i}",
                                         "department": rnd.choice(["Sales", "Ops", "Eng", "Finance"])})
        uid = out["principal"]
        people.append(uid)
        for role in rnd.sample(sorted(ROLES), rnd.choice([0, 1, 1, 2])):
            c.entitlements.assign(iga, c.system(ctx)["iga_grant"], uid, role, root, source="DIRECT", justification="load seed")
        sessions.append(c.authn._new_session(sc, uid, "AAL2", ["pwd", "otp"], False, "load-device", "10.9.0.1")["token"])
        if i < password_users:
            c.authn.enroll_password_verifier(sc, uid, verifier)
    boss = people[0]
    for p in people[1:1 + reports]:                                          # one super-node manager
        c.relationships.set_manager(sc, p, boss)
    for i, p in enumerate(people[1 + reports:], start=1 + reports):          # everyone else in small teams
        c.relationships.set_manager(sc, p, people[1 + (i % max(1, reports))])
    _, pep = api.handle("POST", "/v1/machine-clients", {"X-Tenant": t["tenant"], "Authorization": f"Bearer {_admin(c, api, t)}"},
                        json.dumps({"legacy": True, "name": "load-pep", "actions": ["ucp:decision.evaluate"]}).encode())
    c.flush(ctx)
    return {"tenant": t["tenant"], "root": root, "people": people, "sessions": sessions, "boss": boss, "pep": pep,
            "password_users": [f"u{i}@load.test" for i in range(min(users, password_users))], "_container": c}


def _admin(c, api, t) -> str:
    """A device-key-stepped-up admin session for the one admin call the seed needs."""
    ctx = c.ctx_for(t["tenant"])
    sc = system_call(ctx, "loadseed")
    uid = t["admins"][0]["principal"]
    return c.authn._new_session(sc, uid, "AAL2", ["pwd", "hwk"], True, "load-admin", "127.0.0.1")["token"]


# ---- in-process budgets --------------------------------------------------------------------------------------------------
def in_process(seeded: dict, n: int = 500) -> dict:
    c = seeded["_container"]
    ctx = c.ctx_for(seeded["tenant"])
    pep = Call(ctx=ctx, actor=seeded["pep"]["principal"])
    rnd = random.Random(11)
    for tok in seeded["sessions"]:                     # steady state: each session's grants seen once (signature memo warm)
        c.decisions.decide(pep, {"session_token": tok, "action": ACTIONS[0][0], "resource": {"type": "document", "scope": seeded["root"]},
                                 "context": {"ip": "10.9.0.1", "device_id": "load-device"}, "supported_obligations": ["LOG_ENHANCED"]})
    lat = []
    outcomes = {}
    for _ in range(n):
        tok = rnd.choice(seeded["sessions"])
        req = {"session_token": tok, "action": rnd.choice(ACTIONS)[0], "resource": {"type": "document", "scope": seeded["root"]},
               "context": {"ip": "10.9.0.1", "device_id": "load-device"}, "supported_obligations": ["LOG_ENHANCED", "RECORD_SESSION"]}
        t0 = time.perf_counter()
        out = c.decisions.decide(pep, req)
        lat.append((time.perf_counter() - t0) * 1000)
        outcomes[out["outcome"]] = outcomes.get(out["outcome"], 0) + 1
    graph = []
    sc = system_call(ctx, "load")
    for _ in range(n):
        p = rnd.choice(seeded["people"][1:])
        t0 = time.perf_counter()
        c.relationships.reports_to(sc, p, seeded["boss"])
        graph.append((time.perf_counter() - t0) * 1000)
    c.flush(ctx)
    return {"decision": {**summary(lat), "budget_p99_ms": 10.0, "outcomes": outcomes},
            "graph_reports_to_super_node": {**summary(graph), "budget_p99_ms": 2.0}}


# ---- HTTP load ----------------------------------------------------------------------------------------------------------
def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def start_server(data_dir: str, master_key: bytes, platform_key: str) -> tuple[subprocess.Popen, int]:
    port = _free_port()
    env = {**os.environ, "UCP_PLATFORM_KEY": platform_key, "UCP_MASTER_KEY": master_key.hex(), "UCP_LOG_FORMAT": "json"}
    log = open(os.path.join(data_dir, "server.log"), "wb")             # a file, not a pipe: an undrained pipe would block the server
    proc = subprocess.Popen([sys.executable, os.path.join(HERE, "serve.py"), "--profile", "sqlite", "--data", data_dir, "--port", str(port),
                             "--origin", "https://load.test"], env=env, stdout=subprocess.DEVNULL, stderr=log)
    log.close()                                                        # the child keeps its own descriptor
    end = time.time() + 30
    while time.time() < end:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/ready", timeout=1):
                return proc, port
        except OSError:
            time.sleep(0.2)
    proc.kill()
    raise RuntimeError("server did not become ready: " + open(os.path.join(data_dir, "server.log")).read()[-500:])


def http_load(port: int, seeded: dict, rate: float, duration: float, workers: int = 32, mix=(0.85, 0.10, 0.05)) -> dict:
    tenant, pep = seeded["tenant"], seeded["pep"]
    base = f"http://127.0.0.1:{port}"
    rnd = random.Random(3)
    n = int(rate * duration)
    schedule = []
    for i in range(n):
        r = rnd.random()
        kind = "decision" if r < mix[0] else "read" if r < mix[0] + mix[1] else "login"
        schedule.append((i / rate, kind))
    lat = {"decision": [], "read": [], "login": []}
    errors = {"decision": 0, "read": 0, "login": 0}
    statuses: dict = {}
    lock = threading.Lock()
    idx = [0]
    t_start = time.perf_counter() + 0.2

    def one(kind: str) -> int:
        h = {"X-Tenant": tenant, "Content-Type": "application/json", "X-Device-Id": "load-device"}
        if kind == "decision":
            h["Authorization"] = f"Client {pep['client_id']}:{pep['client_secret']}"
            body = {"session_token": random.choice(seeded["sessions"]), "action": random.choice(ACTIONS)[0],
                    "resource": {"type": "document", "scope": seeded["root"]}, "context": {"ip": "10.9.0.1", "device_id": "load-device"},
                    "supported_obligations": ["LOG_ENHANCED", "RECORD_SESSION"]}
            req = urllib.request.Request(base + "/v1/decisions", json.dumps(body).encode(), h, method="POST")
        elif kind == "read":
            h["Authorization"] = f"Bearer {random.choice(seeded['sessions'])}"
            req = urllib.request.Request(base + "/v1/me", headers=h)
        else:
            body = {"username": random.choice(seeded["password_users"]), "password": PASSWORD}
            req = urllib.request.Request(base + "/v1/auth/login", json.dumps(body).encode(), h, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                r.read()
                return r.status
        except urllib.error.HTTPError as e:
            e.read()
            e.close()
            return e.code
        except OSError:
            return 599

    def worker():
        while True:
            with lock:
                if idx[0] >= len(schedule):
                    return
                at, kind = schedule[idx[0]]
                idx[0] += 1
            wait = t_start + at - time.perf_counter()
            if wait > 0:
                time.sleep(wait)
            status = one(kind)
            done = time.perf_counter()
            ms = (done - (t_start + at)) * 1000                   # from the scheduled time: queueing counts
            with lock:
                lat[kind].append(ms)
                statuses[status] = statuses.get(status, 0) + 1
                if status >= 500 or (kind != "decision" and status >= 400 and status != 401):
                    errors[kind] += 1
    threads = [threading.Thread(target=worker, daemon=True) for _ in range(workers)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    elapsed = time.perf_counter() - t_start
    total = sum(len(v) for v in lat.values())
    return {"target_rps": rate, "achieved_rps": round(total / elapsed, 1), "duration_s": round(elapsed, 1), "requests": total,
            "error_rate": round(sum(errors.values()) / max(1, total), 5), "statuses": {str(k): v for k, v in sorted(statuses.items())},
            **{k: summary(v) for k, v in lat.items()}}


# Shared machines (GitHub's runners) are slower and uneven, so a time budget there says little. The workflow sets 5: a change that
# makes things many times slower is still caught. Error rates and outcomes are never relaxed.
SLACK = float(os.environ.get("UCP_LOAD_SLACK", "1"))


def gates(inproc: dict, http: dict, http_p99_ms: float) -> list[str]:
    out = []
    if inproc["decision"]["p99_ms"] > inproc["decision"]["budget_p99_ms"] * SLACK:
        out.append(f"in-process decision p99 {inproc['decision']['p99_ms']} ms > {inproc['decision']['budget_p99_ms']} ms")
    if inproc["graph_reports_to_super_node"]["p99_ms"] > inproc["graph_reports_to_super_node"]["budget_p99_ms"] * SLACK:
        out.append(f"graph p99 {inproc['graph_reports_to_super_node']['p99_ms']} ms > 2 ms")
    if http:
        if http["error_rate"] > 0.001:
            out.append(f"error rate {http['error_rate']:.4%} > 0.1%")
        if http["decision"]["p99_ms"] > http_p99_ms * SLACK:
            out.append(f"HTTP decision p99 {http['decision']['p99_ms']} ms > {http_p99_ms} ms")
        if http["achieved_rps"] < 0.95 * http["target_rps"]:
            out.append(f"achieved {http['achieved_rps']} rps < 95% of {http['target_rps']}")
    return out


def run(users: int, reports: int, rate: float, duration: float, http_p99_ms: float, find_capacity: bool = False, report_path: str | None = None,
        workers: int = 32) -> dict:
    work = tempfile.mkdtemp(prefix="ucp-load-")
    mk, pk = secrets.token_bytes(32), secrets.token_hex(16)
    try:
        t0 = time.time()
        seeded = seed(work, mk, users, reports, pk)
        report = {"users": users, "super_node_reports": reports, "seed_s": round(time.time() - t0, 1)}
        report["in_process"] = in_process(seeded)
        seeded.pop("_container")
        proc, port = start_server(work, mk, pk)
        try:
            if find_capacity:
                steps, r = [], rate
                while True:
                    res = http_load(port, seeded, r, duration, workers)
                    bad = [b for b in gates(report["in_process"], res, http_p99_ms) if "in-process" not in b and "graph" not in b]
                    steps.append({"rate": r, "ok": not bad, "result": res, "breaches": bad})
                    if bad or r > 5000:
                        break
                    r = round(r * 1.5)
                report["capacity"] = {"steps": steps, "max_sustained_rps": max([s["rate"] for s in steps if s["ok"]], default=0)}
                report["http"] = steps[0]["result"]
            else:
                report["http"] = http_load(port, seeded, rate, duration, workers)
        finally:
            proc.terminate()
            proc.wait(10)
        report["breaches"] = gates(report["in_process"], report["http"], http_p99_ms)
        report["ok"] = not report["breaches"]
        if report_path:
            with open(report_path, "w") as f:
                json.dump(report, f, indent=1)
        return report
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description="UCP-TRUST load test")
    ap.add_argument("--users", type=int, default=2000)
    ap.add_argument("--reports", type=int, default=1500, help="direct reports of the super-node manager")
    ap.add_argument("--rate", type=float, default=100, help="requests per second (open loop)")
    ap.add_argument("--duration", type=float, default=20)
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--http-p99-ms", type=float, default=250, help="HTTP decision p99 gate (includes the network and the server's queue)")
    ap.add_argument("--find-capacity", action="store_true")
    ap.add_argument("--report", default="load-report.json")
    a = ap.parse_args()
    rep = run(a.users, a.reports, a.rate, a.duration, a.http_p99_ms, a.find_capacity, a.report, a.workers)
    ip = rep["in_process"]
    print(f"seeded {rep['users']} users in {rep['seed_s']} s")
    print(f"in-process decision   p50 {ip['decision']['p50_ms']} p99 {ip['decision']['p99_ms']} ms (budget 10)   outcomes {ip['decision']['outcomes']}")
    print(f"graph super-node      p50 {ip['graph_reports_to_super_node']['p50_ms']} p99 {ip['graph_reports_to_super_node']['p99_ms']} ms (budget 2)")
    h = rep["http"]
    print(f"HTTP {h['achieved_rps']}/{h['target_rps']} rps  errors {h['error_rate']:.3%}  decision p99 {h['decision']['p99_ms']} ms  "
          f"read p99 {h['read']['p99_ms']} ms  login p99 {h['login']['p99_ms']} ms")
    if "capacity" in rep:
        print(f"max sustained rate within SLOs: {rep['capacity']['max_sustained_rps']} rps")
    print("PASS" if rep["ok"] else f"FAIL: {rep['breaches']}")
    sys.exit(0 if rep["ok"] else 1)


if __name__ == "__main__":
    main()
