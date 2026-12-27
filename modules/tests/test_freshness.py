"""Two properties that must hold under load: a cached decision never outlives the access it rests on, in any server
process, and the security-event exporter never blocks the request that produced the event."""
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import ucp  # noqa: E402,F401
from ucp_contracts import Ctx, Unavailable  # noqa: E402
from ucp_memory.siem import InMemorySecurityEventSink  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.store import Call, system_call  # noqa: E402
from ucp.core.util import SECOND  # noqa: E402
from ucp.ops.siem import SecurityEventExporter  # noqa: E402


class Clock:
    def __init__(self):
        self.t = time.time_ns()

    def now(self):
        return self.t


class DecisionFreshness(unittest.TestCase):
    """`a` answers decisions; `b` is a second server process on the same data that makes the changes. The clock stands
    still unless a test moves it, so nothing here passes because the cache's TTL ran out."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="ucp-fresh-")
        self.clock = Clock()
        self.a, self.b = (Container(profile="sqlite", data_dir=self.dir, master_key=bytes(range(32)), platform_key="pk", clock=self.clock)
                          for _ in range(2))
        t = self.a.bootstrap_tenant("F", "eu", [{"email": "a@f.test", "display_name": "A"}, {"email": "b@f.test", "display_name": "B"}])
        self.ctx, self.scope = self.a.ctx_for(t["tenant"]), t["root_scope"]
        self.sb = system_call(self.ctx, "test")
        self.user = self.b.identity.create_principal(self.sb, "PRN.HUM.WRK.EMPLOYEE", "U", [{"namespace": "EMAIL", "value": "u@f.test"}],
                                                     verified_by="TEST")
        self.b.identity.activate(self.sb, self.user)
        self.b.entitlements.register_action(self.sb, "doc:file.read", ["document"], "LOW", "READ_ONLY")
        self.b.entitlements.define_role(self.sb, "reader", [{"actions": ["doc:file.read"]}], "LOW", t["admins"][0]["principal"])
        self.iga = Call(ctx=self.ctx, actor=self.b.system(self.ctx)["iga_principal"])
        self.token = self.a.authn._new_session(system_call(self.ctx, "a"), self.user, "AAL2", ["pwd", "otp"], False, "d", "10.0.0.1")["token"]

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def grant(self, **kw):
        return self.b.entitlements.assign(self.iga, self.b.system(self.ctx)["iga_grant"], self.user, "reader", self.scope,
                                          justification="test", **kw)

    def decide(self, **resource):
        return self.a.decisions.decide(Call(ctx=self.ctx, actor="pep"), {
            "session_token": self.token, "action": "doc:file.read", "resource": {"type": "document", "scope": self.scope, **resource},
            "context": {"ip": "10.0.0.1", "device_id": "d", "purpose": "support"},
            "supported_obligations": ["LOG_ENHANCED", "RECORD_SESSION"]})

    def permitted_from_cache(self):
        self.assertTrue(self.decide()["outcome"].startswith("PERMIT"))
        again = self.decide()
        self.assertTrue(again["outcome"].startswith("PERMIT") and again.get("cached"), again)      # the cache is really in play

    def test_grant_and_revocation_apply_at_once(self):
        self.assertEqual(self.decide()["outcome"], "DENY")
        g = self.grant()
        self.permitted_from_cache()
        self.b.authority.revoke(self.iga, g, "test")
        self.assertEqual(self.decide()["outcome"], "DENY")

    def test_expiring_grant_ends_on_time(self):
        self.grant(valid_until=self.clock.now() + 2 * SECOND)
        self.permitted_from_cache()
        self.clock.t += 2 * SECOND + 1                                # well inside the 10 s TTL
        self.assertEqual(self.decide()["outcome"], "DENY")

    def test_suspended_person(self):
        self.grant()
        self.permitted_from_cache()
        self.b.identity.suspend(self.sb, self.user, "TEST")
        self.assertEqual(self.decide()["outcome"], "DENY")

    def test_ended_session(self):
        self.grant()
        self.permitted_from_cache()
        self.b.authn.revoke_all_sessions(self.sb, self.user, "TEST")
        self.assertEqual(self.decide()["outcome"], "DENY")

    def test_ceiling_change(self):
        self.grant()
        self.permitted_from_cache()
        self.b.tenancy.set_ceiling(self.sb, self.scope, ["ucp:*"])
        self.assertEqual(self.decide()["outcome"], "DENY")

    def test_personal_data_is_never_answered_from_cache(self):
        self.grant()
        for _ in range(2):
            self.assertFalse(self.decide(data_subject=self.user).get("cached"))

    def test_evidence_of_a_cached_decision_names_the_person(self):
        self.grant()
        self.permitted_from_cache()
        last = self.a.evidence.records(self.ctx)[-1]
        self.assertTrue(last["details"]["cached"])
        self.assertEqual((last["actor_ref"], last["subject_refs"]), (self.user, [self.user]))

    def test_session_strength_is_part_of_the_key(self):
        self.grant()
        self.permitted_from_cache()
        sid = self.a.authn.validate(self.sb, self.token)
        self.a.authn._raise_session(self.sb, sid, "AAL2", "hwk", True)
        self.assertFalse(self.decide().get("cached"))


class ExporterNeverBlocks(unittest.TestCase):
    def setUp(self):
        self.ctx = Ctx("t1", "eu")

    def emit(self, x, n, ctx=None):
        """Emits from a separate thread, so a lock-up fails the test instead of hanging it."""
        done = []
        th = threading.Thread(target=lambda: ([x._on_authn_failure(ctx or self.ctx, "192.0.2.1", "u") for _ in range(n)], done.append(1)), daemon=True)
        th.start()
        th.join(10)
        self.assertTrue(done, "emitting a security event blocked its request thread")

    def test_past_the_batch_size(self):
        x = SecurityEventExporter(InMemorySecurityEventSink(), Clock(), batch_size=500)
        self.emit(x, 1200)
        self.assertEqual(x.pending(), 1200)
        self.assertEqual((x.flush(), x.pending(), len(x.sink.events)), (1200, 0, 1200))

    def test_failure_keeps_events_in_order_and_bounded(self):
        x = SecurityEventExporter(InMemorySecurityEventSink(available=False), Clock(), max_buffer=30, batch_size=10)
        self.emit(x, 40)
        kept = [e["event_id"] for e in x._buffer]
        self.assertEqual((x.flush(), x.pending(), x.stats()["dropped_overflow"]), (0, 30, 10))
        self.assertEqual([e["event_id"] for e in x._buffer], kept)
        x.sink.available = True
        self.assertEqual(x.flush(), 30)
        self.assertEqual([e["event_id"] for e in x.sink.events], kept)

    def test_each_tenant_is_exported_under_its_own_context(self):
        seen = []

        class Sink:
            def export(self, ctx, events):
                seen.append((ctx.tenant, {e["tenant"] for e in events}, len(events)))
                return len(events)
        x = SecurityEventExporter(Sink(), Clock())
        self.emit(x, 3)
        self.emit(x, 2, Ctx("t2", "us"))
        x.flush(self.ctx)
        self.assertEqual(seen, [("t1", {"t1"}, 3), ("t2", {"t2"}, 2)])

    def test_background_thread_delivers_and_a_stuck_sink_delays_nobody(self):
        entered, release, got = threading.Event(), threading.Event(), []

        class Slow:
            def export(self, ctx, events):
                entered.set()
                if not release.wait(20):
                    raise Unavailable("never released")
                got.extend(events)
                return len(events)
        x, stop = SecurityEventExporter(Slow(), Clock(), batch_size=10), threading.Event()
        th = threading.Thread(target=x.run, args=(stop, 0.05), daemon=True)
        th.start()
        self.emit(x, 10)
        self.assertTrue(entered.wait(5))
        self.emit(x, 100)                                              # the sink is stuck; requests are not
        release.set()
        end = time.time() + 5
        while len(got) < 110 and time.time() < end:
            time.sleep(0.01)
        stop.set()
        x.wake()
        th.join(5)
        self.assertEqual((len(got), th.is_alive()), (110, False))

    def test_reference_sink_is_bounded(self):
        s = InMemorySecurityEventSink(max_events=5)
        s.export(self.ctx, [{"tenant": "t1", "category": "X", "n": i} for i in range(8)])
        self.assertEqual([e["n"] for e in s.for_tenant("t1")], [3, 4, 5, 6, 7])


if __name__ == "__main__":
    unittest.main()
