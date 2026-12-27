"""Chaos and resilience (§29.4.1): provider faults never turn into a PERMIT; a stream outage or a full lane loses no
outbox entry, keeps per-subject order, never fails the request whose change was committed, and lets revocations
through on the priority lane; evidence is appended once even if the process stops between append and acknowledgement;
stream failover keeps committed records; clock skew and replays on signed requests are refused; an edge lock cut off
from its controller stops admitting people after its offline window (egress stays free) and catches up on reconnect,
revocations included; on the production profile, killed PostgreSQL backends and Redis connections are recovered
without a restart."""
import base64
import contextlib
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core import signed_request  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import ManualClock  # noqa: E402
from ucp.physical.edge import EdgeLock  # noqa: E402
from ucp_contracts import QuotaExceeded, Unavailable  # noqa: E402
from ucp_kernel.crypto import ed25519  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402
from tests.test_physical import Wallet  # noqa: E402

PROFILE = os.environ.get("UCP_PROFILE", "memory")


@contextlib.contextmanager
def fault(obj, method, exc=None, when=lambda *a, **k: True, times=None):
    """Makes obj.method raise while active (optionally only for matching calls, or only `times` times); counts hits."""
    orig = getattr(obj, method)
    hits = {"n": 0}

    def broken(*a, **k):
        if when(*a, **k) and (times is None or hits["n"] < times):
            hits["n"] += 1
            raise (exc or ConnectionError(f"chaos: {method} unavailable"))
        return orig(*a, **k)
    setattr(obj, method, broken)
    try:
        yield hits
    finally:
        setattr(obj, method, orig)


class Chaos(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock()
        cls.c = Container(profile=PROFILE, data_dir=os.environ.get("UCP_DATA_DIR"), clock=cls.clock, rp_origin=ORIGIN,
                          platform_key="pk", master_key=bytes(range(32)))
        cls.api = Api(cls.c)
        _, cls.t = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.pep, cls.hr, cls.secrets = cls.t["clients"]["pep"], cls.t["clients"]["hr"], {}
        cls.ctx = cls.c.ctx_for(cls.t["tenant"])
        ada, bo = cls.t["admins"]
        h = cls()
        h.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        h.enroll("bo", bo["enrollment_code"], "another long passphrase")

    def fresh(self):
        return self.admin_session("ada", "ada@acme.test")

    def decision(self, token):
        return self.cl.call("POST", "/v1/decisions", {"session_token": token, "action": "ucp:principal.read",
                                                       "resource": {"type": "tenant_admin", "scope": self.t["root_scope"]},
                                                       "context": {"ip": "10.1.2.3", "device_id": "laptop-1"},
                                                       "supported_obligations": ["RECORD_SESSION", "LOG_ENHANCED"]}, client=self.pep)

    def joiner(self, emp, email, name):
        return self.cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": emp, "email": email, "display_name": name,
                                                      "department": "Ops"}, client=self.hr)

    def test_1_fail_closed(self):
        c = self.c
        tok = self.fresh()
        s, out = self.decision(tok)
        self.assertEqual((s, out["outcome"]), (200, "PERMIT_WITH_OBLIGATIONS"))
        exercised = []
        for provider, method in (("aggregates", "load"), ("aggregates", "query"), ("ledger", "append"), ("ledger", "put_payload"),
                                 ("ledger", "head"), ("kms", "verify"), ("kms", "get_public"), ("graph", "check")):
            c.authority._verified.clear()                         # make the signature check reach the key manager
            c.policy._current.clear()
            c.decision_cache.invalidate_all()                     # a replayed decision would not touch the provider
            with fault(getattr(c, provider), method) as hits:
                s, out = self.decision(tok)
            if hits["n"]:
                exercised.append(f"{provider}.{method}")
                self.assertFalse(s == 200 and str(out.get("outcome", "")).startswith("PERMIT"),
                                 f"{provider}.{method} failing still produced {s} {out}")
        self.assertGreaterEqual(len(exercised), 6, exercised)
        self.assertEqual(self.decision(tok)[1]["outcome"], "PERMIT_WITH_OBLIGATIONS")         # recovered

    def test_2_outbox_survives_outages(self):
        c = self.c
        tok = self.fresh()
        before = c.evidence.verify(self.ctx)["records"]
        full_lane = lambda ctx, stream, *a: stream == "events.identity"           # noqa: E731
        with fault(c.stream, "publish", QuotaExceeded("lane at capacity"), when=full_lane) as hits:
            s, j = self.joiner("E-1", "leo@acme.test", "Leo")
            self.assertEqual(s, 200, j)                                            # the committed change is not reported as failed
            leo = j["principal"]
            s, _ = self.cl.call("POST", f"/v1/principals/{leo}/suspend", {"reason": "investigation"}, token=tok)
            if s == 404:                                                           # no admin route: suspend through the service
                c.identity.suspend(system_call(self.ctx, "chaos"), leo, "investigation")
                c.flush(self.ctx)
        self.assertGreater(hits["n"], 0)
        pending = c.relay.pending(self.ctx)
        self.assertGreater(pending, 0, "undelivered events stay in the outbox")
        self.assertGreater(c.evidence.verify(self.ctx)["records"], before, "evidence kept flowing while the event lane was full")
        p0 = c.relay.read_events(self.ctx, "p0", "edge-controller")
        self.assertIn("identity.principal.suspended", [e["event_type"] for e in p0 if e["subject_ref"] == leo])   # the revocation got through
        self.assertEqual([e for e in c.relay.read_events(self.ctx, "identity", "audit") if e["subject_ref"] == leo], [])
        c.flush(self.ctx)                                                          # outage over
        self.assertEqual(c.relay.pending(self.ctx), 0)
        evs = [e for e in c.relay.read_events(self.ctx, "identity", "audit") if e["subject_ref"] == leo]
        self.assertEqual(len({e["event_id"] for e in evs}), len(evs), "no duplicates")
        self.assertEqual([e["aggregate_version"] for e in evs], sorted(e["aggregate_version"] for e in evs), "per-subject order kept")
        self.assertEqual(evs[0]["event_type"], "identity.principal.created")
        self.assertIn("identity.principal.suspended", [e["event_type"] for e in evs])
        self.assertTrue(c.evidence.verify(self.ctx)["ok"])
        # the whole stream down: requests still succeed, everything is delivered afterwards
        with fault(c.stream, "publish", Unavailable("stream down")):
            s, j = self.joiner("E-2", "mia@acme.test", "Mia")
            self.assertEqual(s, 200)
        self.assertGreater(c.relay.pending(self.ctx), 0)
        c.flush(self.ctx)
        self.assertEqual(c.relay.pending(self.ctx), 0)
        self.assertIn(j["principal"], [e["subject_ref"] for e in c.relay.read_events(self.ctx, "identity", "audit")])

    def test_2b_one_subject_held_back(self):
        c = self.c
        sc = system_call(self.ctx, "chaos")
        c.flush(self.ctx)
        uid = c.identity.create_principal(sc, "PRN.HUM.EMPLOYEE", "Order", [{"namespace": "EMAIL", "value": "order@acme.test"}], verified_by="HR")
        other = c.identity.create_principal(sc, "PRN.HUM.EMPLOYEE", "Other", [{"namespace": "EMAIL", "value": "other@acme.test"}], verified_by="HR")
        c.identity.activate(sc, uid)
        created = next(e["entry"]["event"]["event_id"] for e in c.aggregates.read_outbox(self.ctx)
                       if e["entry"]["type"] == "event" and e["entry"]["event"]["subject_ref"] == uid)
        with fault(c.stream, "publish", Unavailable("partition leader moving"), when=lambda ctx, st, key, eid, p: eid == created, times=1):
            c.flush(self.ctx)
        seen = [e for e in c.relay.read_events(self.ctx, "identity", "order-reader") if e["subject_ref"] in (uid, other)]
        self.assertEqual([e["subject_ref"] for e in seen], [other], "the held-back subject's later events must wait")
        c.flush(self.ctx)
        later = [e["event_type"] for e in c.relay.read_events(self.ctx, "identity", "order-reader") if e["subject_ref"] == uid]
        self.assertEqual(later[0], "identity.principal.created")
        self.assertIn("identity.principal.activated", later)

    def test_3_evidence_once_after_crash(self):
        c = self.c
        sc = system_call(self.ctx, "chaos")
        c.identity.create_principal(sc, "PRN.HUM.EMPLOYEE", "Crash Test", [{"namespace": "EMAIL", "value": "crash@acme.test"}])
        evidence_ids = {e["id"] for e in c.aggregates.read_outbox(self.ctx) if e["entry"]["type"] == "evidence"}
        self.assertTrue(evidence_ids)
        with fault(c.aggregates, "ack_outbox", ConnectionError("process stopped"), when=lambda ctx, ids: set(ids) & evidence_ids):
            c.flush(self.ctx)                                                      # evidence appended, acknowledgements lost
        c.relay._recent.clear()                                                    # a restarted relay remembers nothing
        c.relay._streams.clear()
        c.flush(self.ctx)
        ids = [json.loads(r.data).get("outbox_id") for r in c.ledger.read(self.ctx, "evidence", 0, 100000)]
        ids = [i for i in ids if i]
        self.assertEqual(len(ids), len(set(ids)), "an outbox entry was appended to the evidence ledger twice")
        self.assertEqual(c.relay.pending(self.ctx), 0)
        self.assertTrue(c.evidence.verify(self.ctx)["ok"])

    def test_4_stream_failover(self):
        c = self.c
        sc = system_call(self.ctx, "chaos")
        for i in range(5):
            c.identity.create_principal(sc, "PRN.HUM.EMPLOYEE", f"F{i}", [{"namespace": "EMAIL", "value": f"f{i}@acme.test"}])
        c.flush(self.ctx)
        c.stream.failover(self.ctx, "events.identity")                            # the primary is lost
        names = {e["subject_ref"] for e in c.relay.read_events(self.ctx, "identity", "failover-reader")}
        created = set(c.aggregates.query(self.ctx, "principal", "display_name", "F0") + c.aggregates.query(self.ctx, "principal", "display_name", "F4"))
        self.assertTrue(created <= names, "committed events lost in failover")

    def test_5_clock_skew_and_replay(self):
        tok = self.fresh()
        sk = os.urandom(32)
        _, kc = self.cl.call("POST", "/v1/machine-clients", {"name": "skew-client", "actions": ["ucp:decision.evaluate"],
                                                             "public_key": ed25519.public_key(sk).hex()}, token=tok, expect=201)
        body = json.dumps({"session_token": tok, "action": "ucp:principal.read", "resource": {"type": "tenant_admin", "scope": self.t["root_scope"]},
                           "context": {"ip": "10.1.2.3", "device_id": "laptop-1"}, "supported_obligations": ["RECORD_SESSION", "LOG_ENHANCED"]}).encode()

        def send(ts):
            h = {"X-Tenant": self.t["tenant"], "Authorization": signed_request.sign(sk, "KeyClient", kc["client_id"], "POST", "/v1/decisions", body, ts)}
            return self.api.handle("POST", "/v1/decisions", h, body)[0]
        now = self.clock.now()
        self.assertEqual(send(now - 6 * 60 * 10**9), 401)                          # 6 minutes slow: outside the window
        self.assertEqual(send(now + 6 * 60 * 10**9), 401)                          # 6 minutes fast
        ts = self.clock.now() + 4 * 60 * 10**9
        self.assertEqual(send(ts), 200)                                            # 4 minutes fast: tolerated
        self.assertEqual(send(ts), 401)                                            # replay
        self.assertEqual(send(ts - 10**9), 401)                                    # older than the last accepted

    def test_6_edge_disconnect(self):
        cl, c = self.cl, self.c
        tok = self.fresh()
        ada, bo = self.t["admins"]
        _, site = cl.call("POST", "/v1/sites", {"name": "HQ", "timezone": "Europe/Berlin", "jurisdiction": "EU-GDPR", "networks": ["10.1.0.0/16"]},
                          token=tok, expect=201)
        sid, pub, outside = site["uid"], bytes.fromhex(site["site_public_key"]), site["outside_zone"]
        b = cl.call("POST", f"/v1/sites/{sid}/spaces", {"parent": sid, "node_type": "BUILDING", "name": "B"}, token=tok, expect=201)[1]
        lobby = cl.call("POST", f"/v1/sites/{sid}/spaces", {"parent": b["uid"], "node_type": "ZONE", "name": "Lobby", "security_level": 1},
                        token=tok, expect=201)[1]
        secret = os.urandom(32)
        door = cl.call("POST", f"/v1/sites/{sid}/portals", {"name": "Main", "from_zone": outside, "to_zone": lobby["uid"], "portal_type": "DOOR",
                                                            "egress_mode": "FREE_EGRESS", "fail_mode": "FAIL_SAFE", "lock_class": "NETWORKED",
                                                            "lock_public_key": ed25519.public_key(secret).hex(), "on_egress_route": True},
                       token=tok, expect=201)[1]
        cl.call("POST", f"/v1/sites/{sid}/commission", token=tok, expect=200)
        _, ctl = cl.call("POST", "/v1/machine-clients", {"legacy": True, "name": "door-ctl", "actions": ["ucp:physical.controller"]}, token=tok, expect=201)
        cl.call("POST", "/v1/roles", {"name": "badge", "permissions": [{"effect": "ALLOW", "actions": ["pac:portal.open"], "resource_types": ["portal"]}],
                                      "risk_rating": "LOW", "owner": bo["principal"], "requestable": False}, token=tok, expect=201)
        s, j = self.joiner("E-9", "kai@acme.test", "Kai")
        kai = j["principal"]
        self.enroll("kai", j["enrollment_code"], "amber lantern seventy two", device=False)
        cl.call("POST", "/v1/role-assignments", {"principal": kai, "role": "badge", "scope": lobby["uid"], "justification": "staff"}, token=tok, expect=201)
        kai_t = self.login("kai", "kai@acme.test")
        now = self.clock.now()
        key = cl.call("POST", "/v1/digital-keys", {"holder": kai, "targets": [door["uid"]], "not_before": now, "not_after": now + 30 * 86400 * 10**9},
                      token=tok, expect=201)[1]
        w = Wallet()
        _, k = cl.call("POST", f"/v1/me/keys/{key['uid']}/bind", {"public_key": w.pub, "device_id": "phone"}, token=kai_t, expect=200)
        w.keys[key["uid"]] = base64.b64decode(k["artifact"])
        lock = EdgeLock(door, pub, secret, self.clock)

        def sync():
            _, d = cl.call("GET", f"/v1/physical/key-list/{sid}?from_seq={lock.list_seq}", client=ctl, expect=200)
            return lock.sync_keys(base64.b64decode(d["delta"])) if d["delta"] else "UP_TO_DATE"

        def enter():
            ch = lock.challenge()
            return lock.present(ch, w.respond(ch, key["uid"]))
        self.assertEqual(sync(), "OK")
        self.assertEqual(enter()["outcome"], "GRANT")
        window = door["max_offline_window"]
        for _ in range(3):                                                          # connected, nothing changes: heartbeats keep it fresh
            self.clock.advance(window / 1e9 * 0.6)
            ctl_ok = sync()
            self.assertIn(ctl_ok, ("OK", "UP_TO_DATE"))
        self.assertEqual(enter()["outcome"], "GRANT")
        # a delta captured now and delivered after the window (held back by a compromised controller) does not refresh the lock
        self.clock.advance(61)
        _, held = cl.call("GET", f"/v1/physical/key-list/{sid}?from_seq={lock.list_seq}", client=ctl, expect=200)
        self.clock.advance(window / 1e9 + 60)
        self.assertEqual(lock.sync_keys(base64.b64decode(held["delta"])), "OK")
        self.assertIn("offline longer than allowed", enter()["reason"])
        self.assertEqual(sync(), "OK")
        self.assertEqual(enter()["outcome"], "GRANT")
        self.clock.advance(window / 1e9 + 60)                                       # the controller link is down for the whole window
        out = enter()
        self.assertEqual(out["outcome"], "DENY")
        self.assertIn("offline longer than allowed", out["reason"])
        self.assertEqual(lock.present(lock.challenge(), b"", "OUT")["outcome"], "GRANT")   # free egress never depends on the link
        tok = self.fresh()
        cl.call("POST", f"/v1/digital-keys/{key['uid']}/revoke", {"reason": "lost phone"}, token=tok)
        if c.digital_keys.keys.get(system_call(self.ctx, "x"), key["uid"])[0]["state"] != "REVOKED":
            c.digital_keys.revoke(system_call(self.ctx, "x"), key["uid"], "lost phone")
        self.assertEqual(sync(), "OK")                                              # reconnect: one delta with the revocation and a fresh stamp
        out = enter()
        self.assertEqual((out["outcome"], out["reason"]), ("DENY", "key revoked"))
        # a lock that cannot reach the controller cannot be kept alive with an old delta
        old = lock.synced_at
        self.clock.advance(window / 1e9 + 60)
        self.assertNotEqual(lock.synced_at, None)
        self.assertEqual(lock.synced_at, old)
        self.assertIn("offline longer than allowed", enter()["reason"])

    @unittest.skipUnless(PROFILE == "production", "needs the production profile")
    def test_7_real_infrastructure(self):
        import psycopg
        import redis
        c = self.c
        tok = self.fresh()
        self.assertEqual(self.decision(tok)[1]["outcome"], "PERMIT_WITH_OBLIGATIONS")
        admin = psycopg.connect(os.environ["UCP_PG_DSN"], autocommit=True)
        mine = admin.info.backend_pid

        def kill_pg():
            return admin.execute("SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE datname = current_database() "
                                 "AND pid <> %s AND backend_type = 'client backend' AND usename = current_user", (mine,)).fetchone()[0]
        self.assertGreater(kill_pg(), 0)
        time.sleep(5.5)                                                             # idle past the validation threshold
        s, out = self.decision(tok)
        self.assertEqual((s, out.get("outcome")), (200, "PERMIT_WITH_OBLIGATIONS"), "connections killed while idle are replaced")
        kill_pg()
        s, out = self.decision(tok)                                                 # killed and used at once: may fail (closed), never half-answers
        self.assertIn(s, (200, 500))
        if s == 200:
            self.assertEqual(out.get("outcome"), "PERMIT_WITH_OBLIGATIONS")
        for _ in range(3):
            s, out = self.decision(tok)
            if s == 200:
                break
        self.assertEqual((s, out.get("outcome")), (200, "PERMIT_WITH_OBLIGATIONS"), "recovered without a restart")
        self.assertTrue(c.readiness()["ready"])
        r = redis.Redis.from_url(os.environ["UCP_REDIS_URL"])
        r.execute_command("CLIENT", "KILL", "TYPE", "normal", "SKIPME", "yes")
        s, j = self.joiner("E-77", "redis@acme.test", "Redis Chaos")
        self.assertEqual(s, 200, j)
        c.flush(self.ctx)
        self.assertEqual(c.relay.pending(self.ctx), 0)
        self.assertTrue(c.readiness()["ready"])
        admin.close()


if __name__ == "__main__":
    unittest.main()
