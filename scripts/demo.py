"""Narrated end-to-end demo against a real server on this machine.

  python3 scripts/demo.py                       # sqlite profile, data in ./demo-data (removed first), port 8090
  python3 scripts/demo.py --profile production  # PostgreSQL + Redis + SoftHSM   (python3 scripts/devinfra.py start; eval "$(... env)")
  python3 scripts/demo.py --profile alt         # MySQL + NATS JetStream + OpenBao (python3 scripts/devinfra.py start-alt; eval ...)
  python3 scripts/demo.py --keep-running        # leave the server up afterwards and print how to sign in to the console

Starts `modules/serve.py`, creates a tenant, onboards people through the HR connector, and walks through: just-in-time
elevation, break-glass with quorum and review, compliance posture and a signed report, an auditor engagement with a
self-verifying evidence package, a signed customer contract with derived entitlements and quota metering, schema
compatibility, a feature-flag rollout and kill switch, policy simulation and reverse queries, and finally verifies the
evidence ledger. Every step is an HTTP call a real client would make; nothing reaches into the server's internals.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "modules"))

import ucp  # noqa: E402,F401
from ucp.authentication import factors  # noqa: E402
from ucp.authentication.service import AuthenticationService  # noqa: E402
from ucp_kernel.crypto import ed25519  # noqa: E402

BOLD, DIM, GREEN, RED, CYAN, END = ("\033[1m", "\033[2m", "\033[32m", "\033[31m", "\033[36m", "\033[0m") if sys.stdout.isatty() else ("",) * 6


def say(title):
    print(f"\n{BOLD}{CYAN}== {title}{END}")


def ok(text):
    print(f"   {GREEN}✓{END} {text}")


def refused(text):
    print(f"   {RED}✗{END} {text}")


class Client:
    def __init__(self, base, tenant=None):
        self.base, self.tenant = base, tenant

    def call(self, method, path, body=None, token=None, client=None, platform=None, expect=None):
        h = {"Content-Type": "application/json", "X-Device-Id": "demo-laptop"}
        if self.tenant:
            h["X-Tenant"] = self.tenant
        if token:
            h["Authorization"] = f"Bearer {token}"
        if client:
            h["Authorization"] = f"Client {client['client_id']}:{client['client_secret']}"
        if platform:
            h["X-Platform-Key"] = platform
        req = urllib.request.Request(self.base + path, method=method, headers=h,
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                status, raw = r.status, r.read()
        except urllib.error.HTTPError as e:
            status, raw = e.code, e.read()
        try:
            out = json.loads(raw) if raw else {}
        except ValueError:
            out = raw.decode()
        if expect is not None and status != expect:
            raise SystemExit(f"{method} {path} -> {status}, expected {expect}: {json.dumps(out)[:500]}")
        return status, out


class Person:
    def __init__(self, name, email):
        self.name, self.email, self.sk, self.uid, self.token = name, email, secrets.token_bytes(32), None, None


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--profile", choices=["sqlite", "production", "alt"], default="sqlite")
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--data", default=os.path.join(ROOT, "demo-data"))
    ap.add_argument("--keep-running", action="store_true")
    args = ap.parse_args()

    platform_key, master_key = secrets.token_urlsafe(24), secrets.token_hex(32)
    origin = f"http://127.0.0.1:{args.port}"
    env = dict(os.environ, UCP_PLATFORM_KEY=platform_key, UCP_MASTER_KEY=master_key, UCP_PG_SCHEMA=f"demo_{int(time.time())}",
               UCP_MYSQL_SCHEMA=f"demo_{int(time.time())}")
    if args.profile == "sqlite":
        shutil.rmtree(args.data, ignore_errors=True)
    py = os.path.join(ROOT, ".venv", "bin", "python") if args.profile != "sqlite" else sys.executable
    log = open(os.path.join(ROOT, "demo-server.log"), "wb")
    proc = subprocess.Popen([py, os.path.join(ROOT, "modules", "serve.py"), "--profile", args.profile, "--data", args.data,
                             "--port", str(args.port), "--origin", origin], env=env, stdout=log, stderr=log)
    try:
        for _ in range(150):
            try:
                with urllib.request.urlopen(origin + "/v1/ready", timeout=1):
                    break
            except OSError:
                time.sleep(0.2)
        else:
            raise SystemExit("server did not start; see demo-server.log")
        run(origin, platform_key, args.profile)
        if args.keep_running:
            print(f"\n{BOLD}Server running at {origin}/ui/  (profile {args.profile}).{END} Sign in as ada@acme.demo with password "
                  f"'correct horse battery staple' and the authenticator secret printed above. Ctrl-C to stop.")
            proc.wait()
    except KeyboardInterrupt:
        pass
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            proc.wait(10)


def run(origin, platform_key, profile):
    say(f"1. A tenant on the {profile} profile")
    _, t = Client(origin).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
        {"email": "ada@acme.demo", "display_name": "Ada"}, {"email": "bo@acme.demo", "display_name": "Bo"},
        {"email": "cy@acme.demo", "display_name": "Cy"}]}, platform=platform_key, expect=201)
    cl = Client(origin, t["tenant"])
    hr, pep, root = t["clients"]["hr"], t["clients"]["pep"], t["root_scope"]
    ok(f"tenant {t['tenant']} with three root administrators, a root of authority and signing keys")

    def enroll(person, code, totp=False):
        cl.call("POST", "/v1/auth/enroll/password", {"enrollment_code": code, "password": "correct horse battery staple"}, expect=201)
        if totp:
            _, tt = cl.call("POST", "/v1/auth/enroll/totp", {"enrollment_code": code}, expect=201)
            person.totp = tt["secret_base32"]
        cl.call("POST", "/v1/auth/enroll/device-key", {"enrollment_code": code, "public_key": ed25519.public_key(person.sk).hex(),
                                                      "label": f"{person.name} laptop"}, expect=201)

    def sign_in(p):
        _, ch = cl.call("POST", "/v1/auth/device/challenge", {"username": p.email}, expect=200)
        msg = AuthenticationService.device_message(ch["txn_id"], ch["challenge"], origin)
        _, s = cl.call("POST", "/v1/auth/device/login", {"txn_id": ch["txn_id"], "signature": ed25519.sign(p.sk, msg).hex(),
                                                         "origin": origin}, expect=200)
        p.token = s["token"]
        return p.token

    ada, bo, cy = (Person(n, f"{n.lower()}@acme.demo") for n in ("Ada", "Bo", "Cy"))
    for p, a in zip((ada, bo, cy), t["admins"]):
        p.uid = a["principal"]
        enroll(p, a["enrollment_code"], totp=True)
        sign_in(p)
    ok("administrators enrolled a password, an authenticator app (Ada) and a device key; signed in with the device key")
    people = {}
    for emp, name in (("E-1", "Leo"), ("E-2", "Mia"), ("E-3", "Zoe"), ("X-9", "Kai")):
        p = Person(name, f"{name.lower()}@acme.demo")
        _, j = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": emp, "email": p.email, "display_name": name,
                                                 "department": "External Audit" if name == "Kai" else "Operations"}, client=hr, expect=200)
        p.uid = j["principal"]
        enroll(p, j["enrollment_code"], totp=True)
        sign_in(p)
        people[name] = p
    leo, mia, zoe, kai = (people[n] for n in ("Leo", "Mia", "Zoe", "Kai"))
    ok("Leo, Mia and Zoe (operations) and Kai (an external auditor) joined from HR and enrolled device keys")

    say("2. A critical database role nobody holds standing")
    for code, rt, crit in (("db:cluster.admin", "database", "CRITICAL"), ("chg:change.approve", "change", "HIGH")):
        cl.call("POST", "/v1/actions", {"code": code, "resource_types": [rt], "criticality": crit, "side_effect_class": "IRREVERSIBLE"},
                token=ada.token, expect=201)
    for name, act, rt, risk in (("db-admin", "db:cluster.admin", "database", "CRITICAL"), ("change-approver", "chg:change.approve", "change", "HIGH")):
        cl.call("POST", "/v1/roles", {"name": name, "permissions": [{"effect": "ALLOW", "actions": [act], "resource_types": [rt]}],
                                      "risk_rating": risk, "owner": bo.uid}, token=ada.token, expect=201)
    cl.call("POST", "/v1/sod-rules", {"name": "operate-vs-approve", "roles": ["db-admin", "change-approver"]}, token=ada.token, expect=201)
    cl.call("POST", "/v1/role-assignments", {"principal": mia.uid, "role": "change-approver", "scope": root, "justification": "change board"},
            token=ada.token, expect=201)
    db = {"type": "database", "scope": root, "uid": "urn:db:prod-1", "classification": "CONFIDENTIAL"}

    def decide(p, action="db:cluster.admin", resource=db, obligations=("RECORD_SESSION", "LOG_ENHANCED")):
        _, d = cl.call("POST", "/v1/decisions", {"session_token": p.token, "action": action, "resource": resource,
                                                 "context": {"device_id": "demo-laptop"}, "supported_obligations": list(obligations)},
                       client=pep, expect=200)
        return d
    d = decide(leo)
    refused(f"Leo asks to administer prod-1: {d['outcome']} — {d['explanation']['reasons'][0]}")

    say("3. Just-in-time elevation")
    cl.call("PUT", "/v1/pam/policies/db-admin", {"eligible": [leo.uid, mia.uid], "max_minutes": 60}, token=ada.token, expect=200)
    _, e = cl.call("POST", "/v1/me/elevations", {"role": "db-admin", "minutes": 30, "justification": "fix replication lag on prod-1",
                                                 "ticket": "CHG-1042"}, token=leo.token, expect=201)
    ok(f"Leo requests db-admin for 30 minutes (ticket CHG-1042): {e['state']}")
    s, err = cl.call("POST", "/v1/me/elevations", {"role": "db-admin", "minutes": 10, "justification": "covering for Leo today"}, token=mia.token)
    refused(f"Mia asks too: {err['error']['code']} — she approves changes, so operating the database would break segregation of duties")
    _, e = cl.call("POST", f"/v1/pam/elevations/{e['uid']}/approve", {}, token=ada.token, expect=200)
    ok(f"Ada approves; the grant expires by itself at {time.strftime('%H:%M', time.localtime(e['expires_at'] / 1e9))}")
    d = decide(leo)
    ok(f"Leo administers prod-1: {d['outcome']} with obligations {d['obligations']}")
    d = decide(leo, obligations=("LOG_ENHANCED",))
    refused(f"through a tool that cannot record the session: {d['outcome']} ({d['deciding_step']})")
    cl.call("POST", f"/v1/pam/elevations/{e['uid']}/end", {}, token=leo.token, expect=200)
    refused(f"Leo ends the elevation early; next attempt: {decide(leo)['outcome']}")

    say("4. Break-glass: quorum, notification, mandatory review")
    cl.call("POST", "/v1/break-glass/profiles", {"name": "db-emergency", "roles": [{"role": "db-admin"}], "custodians": [ada.uid, bo.uid, cy.uid],
                                                 "quorum": 2, "max_minutes": 60}, token=ada.token, expect=201)
    _, bg = cl.call("POST", "/v1/break-glass", {"profile": "db-emergency", "reason": "primary down, on-call DBA unreachable",
                                                "incident_ref": "INC-7"}, token=zoe.token, expect=201)
    ok("Zoe invokes db-emergency for incident INC-7")
    cl.call("POST", f"/v1/break-glass/{bg['uid']}/approve", {}, token=ada.token, expect=200)
    refused(f"after Ada's approval (1 of 2): {decide(zoe)['outcome']}")
    _, bg = cl.call("POST", f"/v1/break-glass/{bg['uid']}/approve", {}, token=bo.token, expect=200)
    ok(f"Bo approves (2 of 2): {bg['state']}; Zoe's access: {decide(zoe)['outcome']}")
    cl.call("POST", f"/v1/break-glass/{bg['uid']}/end", {}, token=zoe.token, expect=200)
    s, err = cl.call("POST", f"/v1/break-glass/{bg['uid']}/review", {"outcome": "APPROPRIATE", "findings": "fine"}, token=bo.token)
    refused(f"Bo cannot review access he approved: {err['error']['message']}")
    _, rv = cl.call("POST", f"/v1/break-glass/{bg['uid']}/review", {"outcome": "APPROPRIATE",
                                                                    "findings": "outage confirmed in INC-7; actions matched the runbook"},
                    token=cy.token, expect=200)
    ok(f"Cy, uninvolved, reviews it: {rv['state']}")

    say("5. Compliance posture from live state")
    _, prof = cl.call("PUT", "/v1/compliance/profile", {"jurisdictions": ["EU"], "industries": ["HEALTHCARE"],
                                                        "certifications": ["SOC2", "ISO27001"]}, token=ada.token, expect=200)
    ok(f"Acme operates in the EU, in healthcare, pursuing SOC 2 and ISO 27001 → regimes {', '.join(prof['regimes'])}")
    _, g = cl.call("POST", "/v1/role-assignments", {"principal": leo.uid, "role": "db-admin", "scope": root, "justification": "convenience"},
                   token=ada.token, expect=201)
    cl.call("POST", "/v1/evidence/seal", {}, token=ada.token, expect=200)
    _, run_ = cl.call("POST", "/v1/compliance/runs", {}, token=ada.token, expect=201)
    for r in run_["results"]:
        (ok if r["status"] == "PASS" else refused)(f"{r['control']} {r['title']}: {r['status']}" +
                                                   (f" — {r['failing'][0]}" if r["failing"] else ""))
    _, post = cl.call("GET", "/v1/compliance/posture", token=ada.token, expect=200)
    print("   " + " · ".join(f"{k} {v['status']} ({v['passing']}/{v['controls']})" for k, v in post["regimes"].items()))
    cl.call("POST", f"/v1/grants/{g['grant']}/revoke", {"reason": "no standing critical access"}, token=ada.token, expect=200)
    _, rep = cl.call("POST", "/v1/compliance/reports", {}, token=ada.token, expect=201)
    _, v = cl.call("POST", "/v1/compliance/reports/verify", {"report": rep}, token=ada.token, expect=200)
    ok("after revoking Leo's standing grant: " + " · ".join(f"{k} {x['status']}" for k, x in rep["body"]["posture"]["regimes"].items()) +
       f"; signed report verifies: {v['valid']}")

    say("6. An external auditor gets a scoped, time-boxed, self-verifying evidence package")
    now = time.time_ns()
    _, eng = cl.call("POST", "/v1/audit/engagements", {"auditor": kai.uid, "firm": "Example Assurance LLP", "classes": ["BREAK_GLASS", "PRIVILEGED"],
                                                       "period_from": now - 86400 * 10**9, "period_to": now + 86400 * 10**9, "days": 30},
                     token=ada.token, expect=201)
    cl.call("POST", f"/v1/audit/engagements/{eng['uid']}/approve", {}, token=bo.token, expect=200)
    time.sleep(1.5)                                       # let the outbox relay write the latest evidence
    cl.call("POST", "/v1/evidence/seal", {}, token=ada.token, expect=200)
    _, pkg = cl.call("POST", f"/v1/audit/engagements/{eng['uid']}/package", {}, token=kai.token, expect=200)
    _, ver = cl.call("POST", "/v1/audit/packages/verify", {"package": pkg}, token=kai.token, expect=200)
    ok(f"Kai exports {pkg['manifest']['records']} BREAK_GLASS/PRIVILEGED records; offline verification: {ver['ok']}")
    pkg["items"][0]["details"] = {"edited": True}
    _, ver = cl.call("POST", "/v1/audit/packages/verify", {"package": pkg}, token=kai.token, expect=200)
    refused(f"one record edited: {ver['problems'][0]}")

    say("7. A signed customer contract derives entitlements and meters usage")
    _, org = cl.call("POST", "/v1/organizations", {"name": "Globex"}, token=ada.token, expect=201)
    cl.call("POST", "/v1/plans", {"code": "enterprise", "name": "Enterprise", "features": ["sso", "audit-export"],
                                  "quotas": {"api-calls": {"limit": 3, "period": "MONTH"}}}, token=ada.token, expect=201)
    cfo = secrets.token_bytes(32)
    _, ct = cl.call("POST", "/v1/contracts", {"counterparty": org["principal"], "plan": "enterprise", "terms": "Globex licenses Enterprise for 12 months.",
                                              "effective_from": time.time_ns(), "signatories": [{"name": "Globex CFO",
                                                                                                  "public_key": ed25519.public_key(cfo).hex()}]},
                    token=ada.token, expect=201)
    cl.call("POST", f"/v1/contracts/{ct['uid']}/signatures", {"signatory": "Globex CFO",
                                                              "signature": ed25519.sign(cfo, bytes.fromhex(ct["terms_digest"])).hex()}, token=ada.token, expect=200)
    cl.call("POST", f"/v1/contracts/{ct['uid']}/approve", {}, token=bo.token, expect=200)
    _, ent = cl.call("GET", f"/v1/organizations/{org['principal']}/entitlements", token=ada.token, expect=200)
    ok(f"signed by Globex's CFO, approved by Bo and countersigned → features {ent['features']}, api-calls {ent['quotas']['api-calls']}")
    for i in range(4):
        s, q = cl.call("POST", f"/v1/organizations/{org['principal']}/quotas/api-calls/consume", {"amount": 1, "idempotency_key": f"req-{i}"},
                       token=ada.token)
        (ok if s == 200 else refused)(f"API call {i + 1}: {q.get('used', q.get('error', {}).get('code'))}")

    say("8. Schema evolution is checked before it can break consumers")
    sch = {"type": "object", "properties": {"request_ref": {"type": "string"}}, "required": ["request_ref"]}
    cl.call("PUT", "/v1/schemas/event.access_request.approved", {"schema": sch}, token=ada.token, expect=200)
    sch2 = json.loads(json.dumps(sch))
    sch2["properties"]["approver_ref"] = {"type": "string"}
    sch2["required"].append("approver_ref")
    s, err = cl.call("PUT", "/v1/schemas/event.access_request.approved", {"schema": sch2}, token=ada.token)
    refused(f"adding a required field: {err['error']['message']} ({err['error']['details']['issues'][0]})")

    say("9. A feature flag: second-person approval, gradual rollout, kill switch")
    _, ch = cl.call("POST", "/v1/config/changes", {"key": "new-console", "kind": "FLAG", "reason": "beta",
                                                   "value": {"enabled": True, "rollout_percent": 25, "allow": [leo.uid]}}, token=ada.token, expect=201)
    s, err = cl.call("POST", f"/v1/config/changes/{ch['uid']}/approve", {}, token=ada.token)
    refused(f"Ada approving her own change: {err['error']['message']}")
    cl.call("POST", f"/v1/config/changes/{ch['uid']}/approve", {}, token=bo.token, expect=200)
    _, f = cl.call("GET", "/v1/me/flags/new-console", token=leo.token, expect=200)
    ok(f"Leo (allow list): {f['enabled']}; 25 % of everyone else by a stable hash")
    cl.call("POST", "/v1/flags/new-console/kill", {"reason": "error spike"}, token=cy.token, expect=200)
    _, f = cl.call("GET", "/v1/me/flags/new-console", token=leo.token, expect=200)
    refused(f"Cy hits the kill switch (no approval needed to stop): {f['enabled']} ({f['reason']})")

    say("10. What would a change freeze do? Simulate before activating")
    src = 'cpl 1.0\npolicy "change-freeze" v1 layer=TENANT kind=ACCESS {\n  target: action.code == chg:change.approve\n  rule FREEZE DENY when true\n}\n'
    cl.call("PUT", "/v1/policies/change-freeze", {"layer": "TENANT", "source": src}, token=ada.token, expect=200)
    change = {"type": "change", "scope": root}
    _, sim = cl.call("POST", "/v1/policies/change-freeze/simulate", {"requests": [{"subject": mia.uid, "action": "chg:change.approve",
                                                                                    "resource": change}]}, token=ada.token, expect=200)
    r0 = sim["results"][0]
    ok(f"Mia approving a change: {r0['current']['outcome']} today → {r0['with_draft']['outcome']} with the draft; nothing activated")
    _, who = cl.call("POST", "/v1/decisions/who-can", {"action": "chg:change.approve", "resource": change}, token=ada.token, expect=200)
    ok(f"who can approve changes now: {[p.name for p in people.values() if p.uid in {s['principal'] for s in who['subjects']}]}")

    say("11. Everything above is evidence")
    time.sleep(1.5)
    _, v = cl.call("GET", "/v1/evidence/verify", token=ada.token, expect=200)
    ok(f"{v['records']} hash-chained records, {v['seals']} signed seals, chain intact: {v['chain_ok']}, seals valid: {v['seals_ok']}")
    creds = os.path.join(ROOT, "demo-credentials.txt")
    rows = [("Ada", "root administrator (approves, manages)"), ("Bo", "root administrator (second approver)"),
            ("Cy", "root administrator (uninvolved reviewer)"), ("Leo", "operations; eligible for db-admin elevation"),
            ("Mia", "operations; change-approver"), ("Zoe", "operations; break-glass requester"), ("Kai", "external auditor")]
    every = {"Ada": ada, "Bo": bo, "Cy": cy, **people}
    with open(os.open(creds, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write(f"Console: {origin}/ui/   tenant: {t['tenant']}\nPassword for everyone: correct horse battery staple\n"
                "Authenticator code: python3 scripts/totp.py <secret>  (or add the secret to any authenticator app)\n\n")
        for n, role in rows:
            f.write(f"{every[n].email:18} {every[n].totp}   {role}\n")
    print(f"\n   Credentials written to {os.path.relpath(creds, ROOT)}")


if __name__ == "__main__":
    main()
