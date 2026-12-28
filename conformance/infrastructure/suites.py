"""Infrastructure conformance suites CT-AGG, CT-LED, CT-MSG, CT-SRCH, CT-GRF, CT-WFL, CT-KMS, CT-CMP
(architecture §25). Tests use providers only through the contracts in contracts/infrastructure.

Each test is a function taking a `factory(**kwargs)` that returns a fresh provider instance.
"""
from __future__ import annotations

import hashlib
import random
import threading

from ucp_contracts import (GENESIS, Conflict, Ctx, Edge, Invalid, NotFound, Permission, QuotaExceeded,
                           SimulatedCrash)

TESTS: dict[str, list] = {}
A, B = Ctx("tenant-a", "eu"), Ctx("tenant-b", "eu")
A_US = Ctx("tenant-a", "us")
PERMITTED = {"eu": {"eu-west-a", "eu-central-b"}, "us": {"us-east-a"}, "in": {"in-south-a"}}


class Fail(AssertionError):
    pass


def check(cond, msg):
    if not cond:
        raise Fail(msg)


def raises(exc, fn, *a, **kw):
    try:
        fn(*a, **kw)
    except exc:
        return
    except Exception as ex:   # noqa: BLE001
        raise Fail(f"expected {exc.__name__}, got {type(ex).__name__}: {ex}")
    raise Fail(f"expected {exc.__name__}, nothing raised")


def test(contract, cid):
    def deco(fn):
        TESTS.setdefault(contract, []).append((cid, fn))
        return fn
    return deco


class TestClock:
    def __init__(self, t=1_000_000):
        self.t = t

    def __call__(self):
        self.t += 10
        return self.t


# ======================= CT-AGG: Aggregate Store ================================================
@test("AGG", "CT-AGG-01 linearizable per-aggregate writes (no lost updates under concurrency)")
def agg_linear(factory):
    s = factory()
    s.save(A, "counter", "c1", 0, {"n": 0}, [])
    ok = []

    def worker():
        done = 0
        while done < 40:
            doc, v = s.load(A, "counter", "c1")
            try:
                s.save(A, "counter", "c1", v, {"n": doc["n"] + 1}, [])
                done += 1
                ok.append(1)
            except Conflict:
                pass
    ts = [threading.Thread(target=worker) for _ in range(6)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    doc, v = s.load(A, "counter", "c1")
    check(doc["n"] == 240 and len(ok) == 240, f"lost updates: n={doc['n']}, successful saves={len(ok)}")
    check(v == 241, f"version {v} != 241")


@test("AGG", "CT-AGG-01b optimistic concurrency conflicts")
def agg_conflicts(factory):
    s = factory()
    s.save(A, "k", "u1", 0, {"x": 1}, [])
    raises(Conflict, s.save, A, "k", "u1", 0, {"x": 2}, [])
    raises(Conflict, s.save, A, "k", "u1", 7, {"x": 2}, [])
    raises(Conflict, s.delete, A, "k", "u1", 9)
    check(s.save(A, "k", "u1", 1, {"x": 2}, []) == 2, "update did not return version 2")


@test("AGG", "CT-AGG-02 document and outbox are written atomically under crash injection")
def agg_outbox(factory):
    s = factory()
    s.inject_fault("after_document_write")
    raises(SimulatedCrash, s.save, A, "order", "o1", 0, {"total": 5}, [{"event": "created"}])
    raises(NotFound, s.load, A, "order", "o1")
    check(s.read_outbox(A) == [], "outbox entry visible without its document")
    check(s.save(A, "order", "o1", 0, {"total": 5}, [{"event": "created"}]) == 1, "create after crash failed")
    s.inject_fault("after_document_write")
    raises(SimulatedCrash, s.save, A, "order", "o1", 1, {"total": 9}, [{"event": "updated"}])
    doc, v = s.load(A, "order", "o1")
    check(doc == {"total": 5} and v == 1, "document changed although the transaction crashed")
    ob = s.read_outbox(A)
    check([e["entry"] for e in ob] == [{"event": "created"}], f"outbox after crash: {ob}")
    s.ack_outbox(A, [e["id"] for e in ob])
    check(s.read_outbox(A) == [], "ack did not remove entries")


@test("AGG", "CT-AGG-03 tenant and sovereign isolation (randomized against a model)")
def agg_isolation(factory):
    s = factory()
    rnd = random.Random(7)
    ctxs = [A, B, A_US, Ctx("tenant-c", "in")]
    model = {}
    for i in range(300):
        c = rnd.choice(ctxs)
        uid = f"u{rnd.randint(0, 9)}"
        key = (c, uid)
        if key in model:
            v = model[key][1]
            s.save(c, "doc", uid, v, {"val": i, "owner": c.tenant}, [{"i": i}])
            model[key] = ({"val": i, "owner": c.tenant}, v + 1)
        else:
            s.save(c, "doc", uid, 0, {"val": i, "owner": c.tenant}, [{"i": i}])
            model[key] = ({"val": i, "owner": c.tenant}, 1)
    for c in ctxs:
        for n in range(10):
            uid = f"u{n}"
            if (c, uid) in model:
                check(s.load(c, "doc", uid) == model[(c, uid)], f"{c} {uid} differs from model")
            else:
                raises(NotFound, s.load, c, "doc", uid)
        others = {t for (cc, _), (d, _) in model.items() for t in [d["owner"]] if cc == c}
        check(others <= {c.tenant}, "cross-tenant data visible")
        found = s.query(c, "doc", "owner", "tenant-b")
        check(not found or c == B, f"{c} can query tenant-b documents")


@test("AGG", "CT-AGG-04 as-of reads and tombstones")
def agg_asof(factory):
    clock = TestClock()
    s = factory(clock=clock)
    s.save(A, "p", "u", 0, {"v": 1}, [])
    t1 = clock.t
    s.save(A, "p", "u", 1, {"v": 2}, [])
    t2 = clock.t
    s.delete(A, "p", "u", 2)
    t3 = clock.t
    check(s.load_as_of(A, "p", "u", t1) == {"v": 1}, "as-of t1")
    check(s.load_as_of(A, "p", "u", t2) == {"v": 2}, "as-of t2")
    check(s.load_as_of(A, "p", "u", t2 + 5) == {"v": 2}, "between versions")
    raises(NotFound, s.load_as_of, A, "p", "u", t3)
    raises(NotFound, s.load_as_of, A, "p", "u", t1 - 5)
    raises(NotFound, s.load, A, "p", "u")
    check(s.save(A, "p", "u", 0, {"v": 3}, []) >= 1, "re-create after tombstone failed")


@test("AGG", "CT-AGG-05 residency: reported placement is inside the sovereign domain")
def agg_residency(factory):
    s = factory()
    for c in (A, A_US, Ctx("t", "in")):
        check(s.placement(c) in PERMITTED[c.sovereign], f"placement {s.placement(c)} outside {c.sovereign}")


def _jeq(a, b) -> bool:
    """JSON equality: true is not 1 (Python's True == 1 is not the contract), 1 equals 1.0."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    return a == b


@test("AGG", "CT-AGG-06 query equality matches a model through updates, tombstones and hard deletes")
def agg_query_model(factory):
    import random
    s, rnd = factory(), random.Random(42)
    values = ["a", "b", 1, 1.0, 2, True, False, None, ["a"], {"x": 1}]
    model, versions = {}, {}
    for step in range(400):
        uid = f"q{rnd.randrange(25)}"
        op = rnd.random()
        if uid not in model and op < 0.9:
            doc = {"state": rnd.choice(values), "owner": rnd.choice(values), "n": step}
            versions[uid] = s.save(A, "qdoc", uid, 0, doc, [])
            model[uid] = doc
        elif uid in model and op < 0.7:
            doc = dict(model[uid], state=rnd.choice(values), **({"extra": rnd.choice(values)} if rnd.random() < 0.3 else {}))
            if rnd.random() < 0.2:
                doc.pop("owner", None)
            versions[uid] = s.save(A, "qdoc", uid, versions[uid], doc, [])
            model[uid] = doc
        elif uid in model:
            s.delete(A, "qdoc", uid, versions[uid], "HARD" if rnd.random() < 0.5 else "TOMBSTONE")
            del model[uid]
            versions.pop(uid)
        if step % 20 == 0 or step == 399:
            for f in ("state", "owner", "extra"):
                for v in values:
                    want = sorted(u for u, d in model.items() if f in d and _jeq(d[f], v))
                    got = s.query(A, "qdoc", f, v)
                    check(got == want, f"step {step}: query({f}={v!r}) returned {got}, model says {want}")
    check(s.query(A_US, "qdoc", "state", "a") == [], "query crossed the sovereign boundary")


@test("AGG", "CT-AGG-07 NUL is rejected consistently (keys and document strings)")
def agg_nul(factory):
    s = factory()
    raises(Invalid, s.save, A, "doc", "a\x00b", 0, {"x": 1}, [])
    raises(Invalid, s.save, A, "doc", "ok", 0, {"x": "a\x00b"}, [])
    raises(Invalid, s.save, A, "doc", "ok", 0, {"x": {"y": ["\x00"]}}, [])
    raises(NotFound, s.load, A, "doc", "a\x00b")
    raises(NotFound, s.load, A, "doc", 42)                     # identifiers are text
    raises(NotFound, s.load, A, "doc", ["x"])
    check(s.query(A, "doc", "x", "a\x00b") == [], "query with NUL")
    s.save(A, "doc", "ok", 0, {"x": "fine"}, [])
    check(s.load(A, "doc", "ok")[0]["x"] == "fine", "normal documents still work")


@test("AGG", "CT-AGG-08 clean-up removes exactly what no permitted read can return")
def agg_cleanup(factory):
    clock = TestClock()
    s = factory(clock=clock)
    B = Ctx("tenant-b", A.sovereign)
    for i in range(4):
        s.save(A, "doc", "d", i, {"n": i}, [])
        s.save(B, "doc", "d", i, {"n": i}, [])
    s.save(A, "doc", "quiet", 0, {"n": 7}, [])
    cut = clock()
    before = s.load_as_of(A, "doc", "d", cut)
    v = s.save(A, "doc", "d", 4, {"n": 4}, [])
    check(s.prune_versions(A, cut) == 3, "wrong number of superseded versions removed")
    check(s.load_as_of(A, "doc", "d", cut) == before, "a view at the cut-off changed")
    check(s.load(A, "doc", "d") == ({"n": 4}, v) and s.load(A, "doc", "quiet")[0] == {"n": 7}, "a current version was removed")
    raises(NotFound, s.load_as_of, A, "doc", "d", cut - 1000)
    check(s.load_as_of(B, "doc", "d", cut) == {"n": 3} and s.prune_versions(A, cut) == 0, "another tenant was touched, or not finished")
    s.save(A, "session", "old", 0, {"st": "x"}, [])
    s.save(A, "session", "used", 0, {"st": "x"}, [])
    cut = clock()
    s.save(A, "session", "used", 1, {"st": "x"}, [])
    s.save(A, "session", "new", 0, {"st": "x"}, [])
    check(s.purge(A, "session", cut) == 1 and s.query(A, "session", "st", "x") == ["new", "used"], "purge took the wrong documents")
    raises(NotFound, s.load, A, "session", "old")
    raises(NotFound, s.load_as_of, A, "session", "old", clock())
    check(s.save(A, "session", "old", 0, {"st": "y"}, []) == 1, "a purged document cannot be created again")
    s.delete(A, "session", "old", 1)
    check(s.purge(A, None, clock()) == 1 and s.purge(A, None, clock()) == 0 and s.load(A, "session", "new")[1] == 1, "tombstones not removed once")
    for i in range(5):
        s.save(A, "many", f"m{i}", 0, {"st": "m"}, [])
    check([s.purge(A, "many", clock(), 2) for _ in range(4)] == [2, 2, 1, 0], "the batch size is not honoured")


# ======================= CT-LED: Ledger Store =================================================
def verify_chain(records):
    prev = GENESIS
    for r in records:
        if r.prev_hash != prev or hashlib.sha256(prev + r.data).digest() != r.record_hash:
            return r.position
        prev = r.record_hash
    return None


def fill(s, ctx, seg, n):
    h = s.head(ctx, seg)[1]
    for i in range(n):
        _, h = s.append(ctx, seg, f"record-{i}".encode(), h)
    return h


@test("LED", "CT-LED-01 tamper detection by chain verification")
def led_tamper(factory):
    s = factory()
    fill(s, A, "seg1", 20)
    check(verify_chain(s.read(A, "seg1")) is None, "fresh chain does not verify")
    s._tamper(A, "seg1", 7, b"forged")
    check(verify_chain(s.read(A, "seg1")) == 7, "tampering at position 7 not detected")


@test("LED", "CT-LED-02 WORM retention lock")
def led_worm(factory):
    s = factory()
    fill(s, A, "seg", 3)
    s.retention_lock(A, "seg", until_ns=1000)
    s.retention_lock(A, "seg", until_ns=500)       # cannot shorten
    raises(Permission, s.delete_segment, A, "seg", 999)
    check(len(s.read(A, "seg")) == 3, "records lost while locked")
    s.delete_segment(A, "seg", 1000)
    check(s.read(A, "seg") == [], "segment not deleted after lock expiry")


@test("LED", "CT-LED-03 crash consistency")
def led_crash(factory):
    s = factory()
    h = fill(s, A, "seg", 5)
    s.inject_fault("before_commit")
    raises(SimulatedCrash, s.append, A, "seg", b"lost", h)
    check(s.head(A, "seg") == (4, h), "head moved although append crashed")
    s.append(A, "seg", b"after", h)
    check(verify_chain(s.read(A, "seg")) is None and len(s.read(A, "seg")) == 6, "chain broken after crash")


@test("LED", "CT-LED-04 compare-and-append rejects stale writers")
def led_cas(factory):
    s = factory()
    h = fill(s, A, "seg", 2)
    s.append(A, "seg", b"writer-1", h)
    raises(Conflict, s.append, A, "seg", b"writer-2", h)
    check(len(s.read(A, "seg")) == 3, "stale writer appended")


@test("LED", "CT-LED-05 payload shredding leaves the chain verifiable")
def led_shred(factory):
    s = factory()
    ref = s.put_payload(A, b"personal data")
    h = s.head(A, "seg")[1]
    s.append(A, "seg", hashlib.sha256(b"personal data").digest() + ref.encode(), h)
    check(s.get_payload(A, ref) == b"personal data", "payload not stored")
    check(s.get_payload(B, ref) is None, "payload visible to another tenant")
    s.shred_payload(A, ref)
    check(s.get_payload(A, ref) is None, "payload survived shredding")
    check(verify_chain(s.read(A, "seg")) is None, "chain broken by shredding")


@test("LED", "CT-LED-06 seals and isolation")
def led_seal_iso(factory):
    s = factory()
    fill(s, A, "seg", 4)
    check(isinstance(s.seal(A, "seg", 3, b"sig"), str), "seal did not return a reference")
    raises(Invalid, s.seal, A, "seg", 10, b"sig")
    check(s.read(B, "seg") == [] and s.read(A_US, "seg") == [], "segment visible across tenant or sovereign")


@test("LED", "CT-LED-08 the search index: complete below its end, one indexer wins, gone with its segment")
def led_index(factory):
    s = factory()
    fill(s, A, "seg", 6)
    check(s.indexed_to(A, "seg") == 0 and s.find(A, "seg", "x") == [], "a new index is not empty")
    check(s.index(A, "seg", 0, 4, [("x", 0), ("y", 1), ("x", 3), ("x", 3)]) is True, "the first batch was refused")
    check(s.index(A, "seg", 0, 6, [("x", 5)]) is False and s.index(A, "seg", 5, 6, [("x", 5)]) is False, "a batch that repeats or leaves a gap was accepted")
    check(s.indexed_to(A, "seg") == 4 and s.find(A, "seg", "x") == [3, 0], "wrong positions")
    check(s.index(A, "seg", 4, 6, []) is True and s.index(A, "seg", 6, 6, []) is True and s.indexed_to(A, "seg") == 6, "an empty batch does not move the end")
    check(s.find(A, "seg", "x", 3) == [0] and s.find(A, "seg", "x", None, 1) == [3], "before or limit not honoured")
    check(s.find(B, "seg", "x") == [] and s.find(A_US, "seg", "x") == [] and s.find(A, "other", "x") == [], "index visible elsewhere")
    check([(r.position, r.data) for r in s.read_at(A, "seg", [3, 0, 99])] == [(0, b"record-0"), (3, b"record-3")] and s.read_at(A, "seg", []) == [], "read_at")
    won = []
    ths = [threading.Thread(target=lambda: won.append(s.index(A, "seg", 6, 7, [("z", 6)]))) for _ in range(6)]
    [t.start() for t in ths], [t.join() for t in ths]
    check(sorted(won) == [False] * 5 + [True], f"several indexers won: {won}")
    s.delete_segment(A, "seg", 1)
    check(s.indexed_to(A, "seg") == 0 and s.find(A, "seg", "x") == [], "the index outlived its segment")


@test("LED", "CT-LED-07 appending at the head: concurrent writers all succeed and the chain stays whole")
def led_at_head(factory):
    s, bad = factory(), []

    def work(w):
        for i in range(15):
            try:
                s.append(A, "busy", b"%d/%d" % (w, i), None)
            except Exception as ex:  # noqa: BLE001
                bad.append(repr(ex))
    ts = [threading.Thread(target=work, args=(w,)) for w in range(12)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    recs = s.read(A, "busy", 0, 1000)
    check(not bad and len(recs) == 180, f"{len(recs)} of 180 records, {bad[:2]}")
    check(len({r.data for r in recs}) == 180 and [r.position for r in recs] == list(range(180)), "records lost, doubled or out of place")
    verify_chain(recs)
    for w in range(12):
        mine = [r.data for r in recs if r.data.startswith(b"%d/" % w)]
        check(mine == [b"%d/%d" % (w, i) for i in range(15)], "one writer's records changed order")


# ======================= CT-MSG: Event Stream =====================================================
def drain(s, ctx, stream, group, ack=True):
    got = []
    while True:
        batch = s.poll(ctx, stream, group, 50)
        if not batch:
            return got
        for r in batch:
            got.append(r)
            if ack:
                s.ack(ctx, stream, group, r.partition, r.offset)


@test("MSG", "CT-MSG-01 per-key ordering and no loss across failover")
def msg_order(factory):
    s = factory()
    s.create_stream(A, "orders", 4)
    sent = {}
    for i in range(240):
        key = f"k{i % 12}"
        s.publish(A, "orders", key, f"e{i}", str(i).encode())
        sent.setdefault(key, []).append(i)
        if i == 120:
            s.failover(A, "orders")
    got = drain(s, A, "orders", "g1")
    per_key = {}
    for r in got:
        per_key.setdefault(r.key, []).append(int(r.payload))
    check(per_key == sent, "events lost, duplicated or reordered per key across failover")


@test("MSG", "CT-MSG-02 at-least-once redelivery of unacknowledged records")
def msg_redeliver(factory):
    s = factory()
    s.create_stream(A, "s", 1)
    for i in range(20):
        s.publish(A, "s", "same-key", f"e{i}", b"x")
    first = s.poll(A, "s", "g", 100)
    check([r.event_id for r in first] == [f"e{i}" for i in range(20)], "not all records delivered in order")
    for r in first[:8]:
        s.ack(A, "s", "g", r.partition, r.offset)
    check(s.poll(A, "s", "g", 100) == [], "records delivered twice without a restart")
    s.restart_consumer(A, "s", "g")
    again = drain(s, A, "s", "g")
    check([r.event_id for r in again] == [f"e{i}" for i in range(8, 20)],
          f"after restart expected exactly e8..e19 redelivered, got {[r.event_id for r in again]}")
    s.restart_consumer(A, "s", "g")
    check(s.poll(A, "s", "g", 100) == [], "acknowledged records redelivered")
    raises(Invalid, s.ack, A, "s", "g", 0, 10_000)


@test("MSG", "CT-MSG-03 priority lane keeps accepting while the normal lane is saturated")
def msg_p0(factory):
    s = factory()
    s.create_stream(A, "normal", 2, capacity=30)
    s.create_stream(A, "p0-safety", 1, priority_lane=True, capacity=30)
    for i in range(30):
        s.publish(A, "normal", f"k{i}", f"n{i}", b"x")
    raises(QuotaExceeded, s.publish, A, "normal", "k", "n-over", b"x")
    for i in range(10):
        s.publish(A, "p0-safety", "revocation", f"p{i}", b"revoke")
    got = drain(s, A, "normal", "g")
    check(len(got) == 30, "normal lane lost records")
    s.publish(A, "normal", "k", "n-after", b"x")   # capacity frees after acknowledgement


@test("MSG", "CT-MSG-04 idempotent publish by event_id")
def msg_idem(factory):
    s = factory()
    s.create_stream(A, "s", 3)
    a = s.publish(A, "s", "k", "same", b"1")
    b = s.publish(A, "s", "k", "same", b"1")
    check(a == b, "duplicate event id produced a second record")
    check(len(drain(s, A, "s", "g")) == 1, "duplicate delivered")


@test("MSG", "CT-MSG-05 streams are isolated per tenant and sovereign")
def msg_iso(factory):
    s = factory()
    s.create_stream(A, "s", 1)
    s.publish(A, "s", "k", "e", b"secret")
    raises(NotFound, s.poll, B, "s", "g")
    raises(NotFound, s.poll, A_US, "s", "g")


@test("MSG", "CT-MSG-06 trimming keeps the newest records, their offsets and the order")
def msg_trim(factory):
    s = factory()
    s.create_stream(A, "t", 1)
    where = [s.publish(A, "t", "k", f"e{i}", b"%d" % i) for i in range(10)]
    first = s.poll(A, "t", "early", 3)
    s.ack(A, "t", "early", 0, first[-1].offset)
    check(s.trim(A, "t", 4) == 6 and s.trim(A, "t", 4) == 0, "wrong number trimmed")
    check(s.publish(A, "t", "k", "e9", b"9") == where[9], "a kept event lost its idempotency")
    check(s.publish(A, "t", "k", "e10", b"10")[1] == 10, "offsets changed")
    for group in ("early", "late"):
        got = s.poll(A, "t", group, 100)
        check([r.event_id for r in got] == ["e6", "e7", "e8", "e9", "e10"] and [r.offset for r in got] == [6, 7, 8, 9, 10], f"{group}: {[r.event_id for r in got]}")
        s.ack(A, "t", group, 0, got[-1].offset)
    check(s.trim(A, "t", 0) == 4 and s.poll(A, "t", "fresh", 10)[0].event_id == "e10", "the newest record must stay")


# ======================= CT-SRCH: Search Index ======================================================
@test("SRCH", "CT-SRCH-01 purpose filter enforcement")
def srch_purpose(factory):
    s = factory()
    s.index(A, "people", "d1", {"name": "Alice Smith"}, "PERSONAL", {"SERVICE_DELIVERY"})
    s.index(A, "people", "d2", {"name": "Alice Jones"}, "PERSONAL", {"SERVICE_DELIVERY", "MARKETING"})
    check(s.search(A, "people", "alice", "MARKETING") == ["d2"], "purpose filter not applied")
    check(s.search(A, "people", "alice", "SERVICE_DELIVERY") == ["d1", "d2"], "wrong results for permitted purpose")
    raises(Invalid, s.search, A, "people", "alice", "")


@test("SRCH", "CT-SRCH-02 erasure propagates to search")
def srch_erasure(factory):
    s = factory()
    s.index(A, "people", "d1", {"name": "Bob Brown", "city": "Leeds"}, "PERSONAL", {"SERVICE_DELIVERY"})
    s.delete(A, "people", "d1")
    for q in ("bob", "brown", "leeds", "bob brown"):
        check(s.search(A, "people", q, "SERVICE_DELIVERY") == [], f"erased document returned for {q!r}")


@test("SRCH", "CT-SRCH-05 prefixes, every term, limits, re-indexing replaces")
def srch_prefix(factory):
    s = factory()
    s.index(A, "p", "a", {"name": "Maria Ivanova", "email": "maria@x.test"}, "PERSONAL", {"DIRECTORY"})
    s.index(A, "p", "b", {"name": "Marius Ivanov"}, "PERSONAL", {"DIRECTORY"})
    s.index(A, "p", "c", {"name": "Mark Twain"}, "PERSONAL", {"DIRECTORY"})
    check(s.search(A, "p", "mar", "DIRECTORY") == ["a", "b", "c"], "prefix")
    check(s.search(A, "p", "mar ivan", "DIRECTORY") == ["a", "b"], "every term must match")
    check(s.search(A, "p", "ivanova", "DIRECTORY") == ["a"], "longer term")
    check(s.search(A, "p", "maria x test", "DIRECTORY") == ["a"], "identifier tokens")
    check(s.search(A, "p", "mar", "DIRECTORY", limit=2) == ["a", "b"], "limit")
    check(s.search(A, "p", "!!!", "DIRECTORY") == [], "no terms, no results")
    s.index(A, "p", "c", {"name": "Samuel Clemens"}, "PERSONAL", {"DIRECTORY"})
    check(s.search(A, "p", "twain", "DIRECTORY") == [], "re-indexing must drop old tokens")
    check(s.search(A, "p", "clem", "DIRECTORY") == ["c"], "re-indexing adds new tokens")
    s.index(A, "p", "c", {"name": "Samuel Clemens"}, "PERSONAL", {"OTHER"})
    check(s.search(A, "p", "clem", "DIRECTORY") == [], "re-indexing replaces purposes")


@test("SRCH", "CT-SRCH-06 results match a brute-force model (randomized)")
def srch_model(factory):
    import random
    from ucp_kernel.text import normalize_tokens
    s, rnd = factory(), random.Random(9)
    words = ["anna", "annika", "ann", "bo", "bob", "bobby", "carl", "carla", "dmitri", "dmitry", "eve", "evelyn", "frank", "frankie"]
    docs = {}
    for i in range(120):
        d = f"d{i:03d}"
        text = " ".join(rnd.sample(words, rnd.randrange(1, 4)))
        purposes = set(rnd.sample(["A", "B"], rnd.randrange(1, 3)))
        s.index(A, "m", d, {"t": text}, "PERSONAL", purposes)
        docs[d] = (set(normalize_tokens(text)), purposes)
    for d in rnd.sample(sorted(docs), 20):
        s.delete(A, "m", d)
        del docs[d]
    for _ in range(80):
        q = " ".join(w[: rnd.randrange(1, len(w) + 1)] for w in rnd.sample(words, rnd.randrange(1, 3)))
        p = rnd.choice(["A", "B"])
        want = sorted(d for d, (toks, ps) in docs.items() if p in ps and all(any(t.startswith(w) for t in toks) for w in normalize_tokens(q)))
        got = s.search(A, "m", q, p)
        check(got == want, f"query {q!r}/{p}: {got[:5]}… vs {want[:5]}…")


CORPUS = [("Иван Петров", "ivan petrov", True), ("Müller", "muller", True), ("Ελένη Παπαδοπούλου", "eleni papadopoulou", True),
          ("José García", "jose garcia", True), ("Åsa Öberg", "asa oberg", True), ("Straße", "strasse", True),
          ("Петров", "petra", False), ("Anna", "hanna", False), ("ΣΩΚΡΑΤΗΣ", "sokratis", True)]


@test("SRCH", "CT-SRCH-03 cross-script and diacritic-insensitive matching corpus")
def srch_scripts(factory):
    s = factory()
    for i, (stored, _, _) in enumerate(CORPUS):
        s.index(A, "names", f"n{i}", {"name": stored}, "PERSONAL", {"SERVICE_DELIVERY"})
    for i, (stored, q, should) in enumerate(CORPUS):
        hit = f"n{i}" in s.search(A, "names", q, "SERVICE_DELIVERY")
        check(hit == should, f"{stored!r} vs query {q!r}: match={hit}, expected {should}")


@test("SRCH", "CT-SRCH-04 secrets are never indexed; tenants are isolated")
def srch_secret_iso(factory):
    s = factory()
    raises(Invalid, s.index, A, "c", "x", {"k": "hunter2"}, "SECRET", {"SERVICE_DELIVERY"})
    s.index(A, "c", "d", {"k": "visible"}, "INTERNAL", {"SERVICE_DELIVERY"})
    check(s.search(B, "c", "visible", "SERVICE_DELIVERY") == [], "document visible to another tenant")


# ======================= CT-GRF: Graph Store ========================================================
def E(i, t, a, b, **kw):
    return Edge(f"e{i}", t, a, b, **kw)


@test("GRF", "CT-GRF-01 consistency tokens prevent the new-enemy problem")
def grf_new_enemy(factory):
    g = factory()
    g.upsert_edge(A, E(1, "VIEWER", "bob", "doc"))
    for i in range(5):
        g.upsert_edge(A, E(100 + i, "VIEWER", f"x{i}", "other"))
    tok = g.remove_edge(A, "e1")
    res, seen = g.check(A, "bob", {"VIEWER"}, "doc", 1, token=tok)
    check(res is False and seen >= tok, "check with token observed a stale view (revoked access still visible)")
    tok2 = g.upsert_edge(A, E(2, "VIEWER", "carol", "doc"))
    check(g.check(A, "carol", {"VIEWER"}, "doc", 1, token=tok2)[0] is True, "check with token missed a new grant")
    raises(Invalid, g.check, A, "carol", {"VIEWER"}, "doc", 1, token=tok2 + 1000)


@test("GRF", "CT-GRF-02 depth and fan-out bounds")
def grf_bounds(factory):
    g = factory(max_fanout=50)
    raises(Invalid, g.check, A, "a", {"LINK"}, "b", 7)
    raises(Invalid, g.check, A, "a", {"LINK"}, "b", 0)
    for i in range(200):
        g.upsert_edge(A, E(i, "LINK", "hub", f"leaf{i}"))
    tok = g.upsert_edge(A, E(999, "LINK", "leaf199", "target"))
    res, _ = g.check(A, "hub", {"LINK"}, "target", 2, token=tok)
    check(res is None, f"fan-out bound not enforced (got {res})")


@test("GRF", "CT-GRF-03 temporal validity")
def grf_temporal(factory):
    g = factory()
    tok = g.upsert_edge(A, E(1, "LINK", "a", "b", valid_from=100, valid_until=200))
    check(g.check(A, "a", {"LINK"}, "b", 1, as_of=150, token=tok)[0] is True, "edge not valid inside window")
    check(g.check(A, "a", {"LINK"}, "b", 1, as_of=200, token=tok)[0] is False, "edge valid at valid_until")
    check(g.check(A, "a", {"LINK"}, "b", 1, as_of=99, token=tok)[0] is False, "edge valid before valid_from")


@test("GRF", "CT-GRF-04 negative edges and verification")
def grf_negative(factory):
    g = factory()
    g.upsert_edge(A, E(1, "LINK", "a", "m"))
    g.upsert_edge(A, E(2, "LINK", "m", "b"))
    tok = g.upsert_edge(A, E(3, "BLOCKED", "b", "a"))
    check(g.check(A, "a", {"LINK"}, "b", 3, token=tok)[0] is False, "BLOCKED edge did not override the path")
    tok = g.upsert_edge(A, E(4, "LINK", "a", "c", verified=False))
    check(g.check(A, "a", {"LINK"}, "c", 1, token=tok)[0] is False, "unverified edge used")


@test("GRF", "CT-GRF-05 exact depth semantics and isolation")
def grf_depth(factory):
    g = factory()
    g.upsert_edge(A, E(1, "LINK", "a", "b"))
    g.upsert_edge(A, E(2, "LINK", "b", "c"))
    tok = g.upsert_edge(A, E(3, "LINK", "c", "d"))
    check(g.check(A, "a", {"LINK"}, "d", 3, token=tok)[0] is True, "path of length 3 not found at depth 3")
    check(g.check(A, "a", {"LINK"}, "d", 2, token=tok)[0] is False, "path of length 3 found at depth 2")
    check(g.check(B, "a", {"LINK"}, "d", 3, token=tok)[0] is False, "edges visible to another tenant")


# ======================= CT-WFL: Workflow Engine ===================================================
class Effects:
    """Activities with idempotent side effects keyed by idempotency key."""

    def __init__(self, fail=None, retry_until=None):
        self.applied, self.calls, self.comp = {}, {}, []
        self.fail, self.retry_until = fail, retry_until or {}

    def act(self, name):
        def fn(c):
            from ucp_contracts import ActivityFatal as FatalError, ActivityRetryable as RetryableError
            self.calls[name] = self.calls.get(name, 0) + 1
            if self.fail == name:
                raise FatalError(f"{name} failed")
            if self.calls[name] <= self.retry_until.get(name, 0):
                raise RetryableError("try again")
            self.applied.setdefault(c["idempotency_key"], name)
            return {"done": name}
        return fn

    def compensate(self, name):
        def fn(c):
            self.comp.append(name)
        return fn

    def registry(self):
        reg = {n: self.act(n) for n in ("reserve", "charge", "ship", "notify")}
        reg.update({f"undo_{n}": self.compensate(n) for n in ("reserve", "charge", "ship")})
        return reg


ORDER = {"id": "order", "version": 1, "steps": [
    {"name": "reserve", "activity": "reserve", "compensation": "undo_reserve"},
    {"name": "charge", "activity": "charge", "compensation": "undo_charge"},
    {"name": "ship", "activity": "ship", "compensation": "undo_ship"}]}


@test("WFL", "CT-WFL-01 crash and resume with at-least-once activities")
def wfl_crash(factory):
    store, fx = {}, Effects()
    w = factory(store=store, activities=fx.registry())
    w.register(ORDER)
    w.start(A, "order", "i1", {"sku": "x"})
    w.crash_after_activity = ("i1", "charge")
    raises(SimulatedCrash, w.tick, 0)
    w2 = factory(store=store, activities=fx.registry())
    w2.tick(0)
    q = w2.query("i1")
    check(q["state"] == "COMPLETED", f"state {q['state']} after resume")
    check(fx.calls["charge"] == 2 and list(fx.applied.values()).count("charge") == 1,
          "activity not retried after crash, or its side effect applied twice despite the idempotency key")


@test("WFL", "CT-WFL-02 compensations run in reverse order")
def wfl_comp(factory):
    store, fx = {}, Effects(fail="ship")
    w = factory(store=store, activities=fx.registry())
    w.register(ORDER)
    w.start(A, "order", "i1", {})
    w.tick(0)
    check(fx.comp == ["charge", "reserve"], f"compensation order {fx.comp}")
    check(w.query("i1")["state"] == "COMPENSATED", "state not COMPENSATED")


@test("WFL", "CT-WFL-03 running instances stay pinned to their definition version")
def wfl_pin(factory):
    store, fx = {}, Effects()
    w = factory(store=store, activities=fx.registry())
    v1 = {"id": "flow", "version": 1, "steps": [{"name": "reserve", "activity": "reserve"},
                                               {"name": "wait", "type": "timer", "duration_ns": 100},
                                               {"name": "ship", "activity": "ship"}]}
    v2 = {"id": "flow", "version": 2, "steps": [{"name": "notify", "activity": "notify"}]}
    w.register(v1)
    w.start(A, "flow", "old", {})
    w.tick(0)
    w.register(v2)
    w.start(A, "flow", "new", {})
    w.tick(1000)
    old, new = w.query("old"), w.query("new")
    check(old["definition_version"] == 1 and old["completed"] == ["reserve", "wait", "ship"], f"old instance {old['completed']}")
    check(new["definition_version"] == 2 and new["completed"] == ["notify"], f"new instance {new['completed']}")
    raises(Conflict, w.register, v2)


@test("WFL", "CT-WFL-04 timers fire no earlier than their deadline")
def wfl_timer(factory):
    store, fx = {}, Effects()
    w = factory(store=store, activities=fx.registry())
    w.register({"id": "t", "version": 1, "steps": [{"name": "wait", "type": "timer", "duration_ns": 1000}, {"name": "notify", "activity": "notify"}]})
    w.start(A, "t", "i", {})
    w.tick(5000)
    w.tick(5999)
    check(w.query("i")["state"] == "WAITING", "timer fired early")
    w.tick(6000)
    check(w.query("i")["state"] == "COMPLETED", "timer did not fire at deadline")


@test("WFL", "CT-WFL-05 signals, retries, idempotent start and cancellation")
def wfl_misc(factory):
    store, fx = {}, Effects(retry_until={"notify": 2})
    w = factory(store=store, activities=fx.registry())
    w.register({"id": "s", "version": 1, "steps": [{"name": "approval", "type": "signal", "signal": "approved"}, {"name": "notify", "activity": "notify"}]})
    w.start(A, "s", "i", {})
    check(w.start(A, "s", "i", {}) == "i", "start not idempotent")
    w.tick(0)
    check(w.query("i")["state"] == "WAITING", "did not wait for signal")
    w.signal("i", "approved", {"by": "alice"})
    for t in range(3):
        w.tick(t)
    check(w.query("i")["state"] == "COMPLETED" and fx.calls["notify"] == 3, "retryable activity not retried to success")
    w.register(ORDER)
    w.start(A, "order", "c", {})
    w.cancel("c", "user cancelled")
    w.tick(0)
    check(w.query("c")["state"] == "CANCELLED", "cancel not honoured")
    raises(NotFound, w.query, "missing")


# ======================= CT-KMS: Key Manager =====================================================
RFC8032 = [("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
           ("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")]


@test("KMS", "CT-KMS-01 algorithm test vectors and round trips")
def kms_vectors(factory):
    k = factory()
    for pk, m, sig in RFC8032:
        check(k.verify(A, "ED25519", bytes.fromhex(pk), bytes.fromhex(m), bytes.fromhex(sig)), "RFC 8032 vector rejected")
        check(not k.verify(A, "ED25519", bytes.fromhex(pk), bytes.fromhex(m) + b"!", bytes.fromhex(sig)), "tampered message accepted")
    s = k.generate(A, "ED25519", {"SIGN"}, "SOFTWARE", "kd-eu")
    check(k.verify(A, "ED25519", k.get_public(A, s), b"hello", k.sign(A, s, b"hello")), "sign/verify round trip")
    e = k.generate(A, k.preferred_aead(), {"ENCRYPT", "DECRYPT"}, "SOFTWARE", "kd-eu")
    ct = k.encrypt(A, e, b"secret", b"aad")
    check(k.decrypt(A, e, ct, b"aad") == b"secret", "AEAD round trip")
    raises(Invalid, k.decrypt, A, e, ct[:-1] + bytes([ct[-1] ^ 1]), b"aad")
    raises(Invalid, k.decrypt, A, e, ct, b"other aad")


@test("KMS", "CT-KMS-02 non-exportability probe")
def kms_export(factory):
    k = factory()
    s = k.generate(A, "ED25519", {"SIGN"}, "SOFTWARE", "kd-eu")
    raises(Permission, k.export, A, s)
    x = k.generate(A, "ED25519", {"SIGN"}, "SOFTWARE", "kd-eu", exportable=True)
    check(len(k.export(A, x)) == 32, "exportable key not exported")
    check(any(e["op"] == "export" and not e["ok"] for e in k.audit_log(A)), "refused export not audited")


@test("KMS", "CT-KMS-03 threshold signing (k of n)")
def kms_threshold(factory):
    k = factory()
    keys = [k.generate(A, "ED25519", {"SIGN"}, "SOFTWARE", "kd-eu") for _ in range(3)]
    sigs = k.threshold_sign(A, keys, 2, b"seal")
    check(len(sigs) == 2 and len({p for p, _ in sigs}) == 2, "need two signatures from distinct keys")
    check(all(k.verify(A, "ED25519", p, b"seal", s) for p, s in sigs), "threshold signature invalid")
    k.set_state(A, keys[0], "SUSPENDED")
    k.set_state(A, keys[1], "SUSPENDED")
    raises(Conflict, k.threshold_sign, A, keys, 2, b"seal")


@test("KMS", "CT-KMS-04 key state enforcement")
def kms_state(factory):
    k = factory()
    s = k.generate(A, "ED25519", {"SIGN"}, "SOFTWARE", "kd-eu")
    new = k.rotate(A, s)
    raises(Conflict, k.sign, A, s, b"x")
    k.sign(A, new, b"x")
    e = k.generate(A, k.preferred_aead(), {"ENCRYPT", "DECRYPT"}, "SOFTWARE", "kd-eu")
    ct = k.encrypt(A, e, b"m")
    k.rotate(A, e)
    check(k.decrypt(A, e, ct) == b"m", "deactivated key cannot decrypt old data")
    raises(Conflict, k.encrypt, A, e, b"m")
    k.set_state(A, new, "SUSPENDED")
    raises(Conflict, k.sign, A, new, b"x")
    k.set_state(A, new, "ACTIVE")
    k.sign(A, new, b"x")
    k.set_state(A, e, "DESTROYED")
    raises(Conflict, k.decrypt, A, e, ct)
    raises(Conflict, k.set_state, A, e, "ACTIVE")


@test("KMS", "CT-KMS-05 algorithm agility rules")
def kms_agility(factory):
    k = factory()
    raises(Invalid, k.generate, A, "ROT13", {"SIGN"}, "SOFTWARE", "kd-eu")
    raises(Invalid, k.generate, A, "RSA-1024", {"SIGN"}, "SOFTWARE", "kd-eu")
    raises(Invalid, k.generate, A, "ED25519", {"ENCRYPT"}, "SOFTWARE", "kd-eu")
    raises(Invalid, k.verify, A, "ROT13", b"", b"", b"")


@test("KMS", "CT-KMS-06 key sovereignty and tenant isolation")
def kms_sovereignty(factory):
    k = factory()
    raises(Permission, k.generate, A, "ED25519", {"SIGN"}, "SOFTWARE", "kd-us")
    s = k.generate(A, "ED25519", {"SIGN"}, "SOFTWARE", "kd-eu")
    raises(Permission, k.sign, A_US, s, b"x")
    raises(NotFound, k.sign, B, s, b"x")
    check(all(e["tenant"] == "tenant-a" for e in k.audit_log(A)) and k.audit_log(B) == [], "audit log leaks across tenants")


@test("KMS", "CT-KMS-07 RSA-2048 signatures (where offered)")
def kms_rsa(factory):
    k = factory()
    if "RSA-2048" not in k.algorithms():
        return
    r = k.generate(A, "RSA-2048", {"SIGN"}, "SOFTWARE", "kd-eu")
    spki = k.get_public(A, r)
    sig = k.sign(A, r, b"saml assertion")
    check(len(sig) == 256 and k.verify(A, "RSA-2048", spki, b"saml assertion", sig), "RSA round trip")
    check(not k.verify(A, "RSA-2048", spki, b"saml assertioN", sig), "tampered message accepted")
    raises(Permission, k.export, A, r)


# ======================= CT-CMP: Compute Runtime =================================================
def _signer():
    from ucp_kernel.crypto import ed25519
    sk = bytes(range(64, 96))
    return sk, ed25519.public_key(sk)


def _signed(artifact, sk):
    from ucp_kernel.crypto import ed25519
    return ed25519.sign(sk, hashlib.sha256(artifact).digest())


@test("CMP", "CT-CMP-01 attestation evidence binds artifact, nonce and placement")
def cmp_attest(factory):
    from ucp_kernel import ucb
    from ucp_kernel.crypto import ed25519
    sk, pk = _signer()
    rt = factory(trusted_signers={"release": pk})
    art = b"service-binary-v1"
    d = rt.deploy(A, {"artifact": art, "signature": _signed(art, sk), "signer": "release", "placement": "eu-west-a"})
    nonce = b"n" * 16
    ev = rt.attest(d, nonce)
    check(ed25519.verify(rt.attestation_public_key(), ev["evidence"], ev["signature"]), "attestation signature invalid")
    m = ucb.decode(ev["evidence"])
    check(m[1].data == hashlib.sha256(art).digest() and m[2] == nonce and m[3] == "eu-west-a", "evidence content wrong")


@test("CMP", "CT-CMP-02 placement reporting and sovereign placement enforcement")
def cmp_place(factory):
    sk, pk = _signer()
    rt = factory(trusted_signers={"release": pk})
    art = b"a"
    d = rt.deploy(A, {"artifact": art, "signature": _signed(art, sk), "signer": "release", "placement": "eu-central-b"})
    check(rt.placement(d) in PERMITTED["eu"], "placement outside sovereign domain")
    raises(Permission, rt.deploy, A, {"artifact": art, "signature": _signed(art, sk), "signer": "release", "placement": "us-east-a"})


@test("CMP", "CT-CMP-03 unsigned, untrusted and tampered artifacts are rejected")
def cmp_reject(factory):
    sk, pk = _signer()
    rt = factory(trusted_signers={"release": pk})
    raises(Permission, rt.deploy, A, {"artifact": b"x", "placement": "eu-west-a"})
    raises(Permission, rt.deploy, A, {"artifact": b"x", "signature": _signed(b"x", sk), "signer": "someone", "placement": "eu-west-a"})
    raises(Invalid, rt.deploy, A, {"artifact": b"x2", "signature": _signed(b"x", sk), "signer": "release", "placement": "eu-west-a"})


@test("CMP", "CT-CMP-04 workload identities are short-lived")
def cmp_identity(factory):
    sk, pk = _signer()
    rt = factory(trusted_signers={"release": pk})
    d = rt.deploy(A, {"artifact": b"x", "signature": _signed(b"x", sk), "signer": "release", "placement": "eu-west-a"})
    cred = rt.identity(d, 1_000)
    check(1_000 < cred["not_after_ns"] <= 1_000 + 24 * 3_600_000_000_000, "credential lifetime above 24 h")


# ======================= CT-RL: Rate Limiter ==================================================
S_NS = 1_000_000_000


@test("RL", "CT-RL-01 burst, refill and retry-after")
def rl_bucket(factory):
    r = factory()
    t = 1_000 * S_NS
    for i in range(5):
        check(r.take("k1", 1.0, 5, t)[0], f"take {i} within the burst refused")
    ok, retry = r.take("k1", 1.0, 5, t)
    check(not ok and abs(retry - 1.0) < 0.01, f"empty bucket: allowed={ok} retry={retry}")
    check(not r.take("k1", 1.0, 5, t + S_NS // 2)[0], "refilled too fast")
    check(r.take("k1", 1.0, 5, t + S_NS + S_NS // 2)[0], "did not refill at the rate")
    check(abs(r.available("k1", 1.0, 5, t + S_NS + S_NS // 2) - 0.5) < 0.01, "available() should report the refilled tokens")
    check(abs(r.available("fresh", 1.0, 5, t) - 5) < 1e-9, "an unused bucket is full")
    check(r.take("k1", 1.0, 5, t + 100 * S_NS, cost=5)[0], "refill must cap at the burst, and a full bucket allows cost = burst")
    check(not r.take("k1", 1.0, 5, t + 100 * S_NS)[0], "cost was not taken")
    raises(Invalid, r.take, "k1", 1.0, 5, t, 6)
    raises(Invalid, r.take, "k1", 0, 5, t)


@test("RL", "CT-RL-02 keys are independent; time going backwards adds nothing")
def rl_keys(factory):
    r = factory()
    t = 2_000 * S_NS
    for _ in range(3):
        r.take("a", 1.0, 3, t)
    check(not r.take("a", 1.0, 3, t)[0], "a should be empty")
    check(r.take("b", 1.0, 3, t)[0], "b is affected by a")
    check(not r.take("a", 1.0, 3, t - 50 * S_NS)[0], "a clock going backwards refilled the bucket")
    check(not r.take("a", 1.0, 3, t)[0], "a lagging clock's take earned a refill for the next one")


@test("RL", "CT-RL-03 concurrent takes never exceed the burst")
def rl_concurrency(factory):
    import threading
    r = factory()
    t = 3_000 * S_NS
    granted = []
    lock = threading.Lock()

    def worker():
        for _ in range(20):
            ok, _ = r.take("hot", 0.001, 50, t)
            if ok:
                with lock:
                    granted.append(1)
    ths = [threading.Thread(target=worker) for _ in range(8)]
    for th in ths:
        th.start()
    for th in ths:
        th.join()
    check(len(granted) == 50, f"{len(granted)} granted from a burst of 50")
