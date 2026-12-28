"""In-memory reference providers: AggregateStore and LedgerStore (architecture §25.1)."""
from __future__ import annotations

import copy
import hashlib
import itertools
import threading
import uuid

from ucp_contracts import (GENESIS, AggregateStore, Conflict, Ctx, Invalid, LedgerRecord, LedgerStore, NotFound,
                           Permission, SimulatedCrash)
from ucp_contracts import has_nul


class Clock:
    """Deterministic monotonic clock (nanoseconds)."""

    def __init__(self, start=1_700_000_000_000_000_000, step=1_000):
        self._c = itertools.count(start, step)

    def __call__(self) -> int:
        return next(self._c)


class MemoryAggregateStore(AggregateStore):
    def __init__(self, placements: dict | None = None, clock=None):
        self._lock = threading.Lock()
        self._docs: dict = {}        # (tenant, sov, kind, uid) -> [ {version, doc, tx_ns, deleted} ]
        self._index: dict = {}       # (tenant, sov, kind, field, value) -> {uid}: equality index over latest scalar fields
        self._kinds: dict = {}       # (tenant, sov, kind) -> {uid} of live documents
        self._outbox: dict = {}      # (tenant, sov) -> [ {id, entry} ]
        self._fault = None
        self._placements = placements or {"eu": "eu-west-a", "us": "us-east-a", "in": "in-south-a"}
        self._clock = clock or Clock()

    def inject_fault(self, point):
        self._fault = point

    def _key(self, ctx, kind, uid):
        if not ctx.tenant:
            raise Invalid("tenant required")
        return (ctx.tenant, ctx.sovereign, kind, uid)

    def load(self, ctx, kind, uid):
        if not isinstance(uid, str) or has_nul(kind, uid):
            raise NotFound(repr(uid))
        with self._lock:
            hist = self._docs.get(self._key(ctx, kind, uid))
            if not hist or hist[-1]["deleted"]:
                raise NotFound(uid)
            h = hist[-1]
            return copy.deepcopy(h["doc"]), h["version"]

    def load_as_of(self, ctx, kind, uid, tx_time_ns):
        if not isinstance(uid, str) or has_nul(kind, uid):
            raise NotFound(repr(uid))
        with self._lock:
            hist = self._docs.get(self._key(ctx, kind, uid)) or []
            cands = [h for h in hist if h["tx_ns"] <= tx_time_ns]
            if not cands or cands[-1]["deleted"]:
                raise NotFound(uid)
            return copy.deepcopy(cands[-1]["doc"])

    def save(self, ctx, kind, uid, expected_version, document, outbox):
        if has_nul(kind, uid, document):
            raise Invalid("NUL characters are not allowed")
        with self._lock:
            key = self._key(ctx, kind, uid)
            hist = self._docs.get(key, [])
            current = hist[-1]["version"] if hist and not hist[-1]["deleted"] else (hist[-1]["version"] if hist else 0)
            live = bool(hist) and not hist[-1]["deleted"]
            if expected_version == 0 and live:
                raise Conflict("already exists")
            if expected_version != 0 and (not live or current != expected_version):
                raise Conflict(f"version {current} != expected {expected_version}")
            new_version = current + 1
            entry = {"version": new_version, "doc": copy.deepcopy(document), "tx_ns": self._clock(), "deleted": False}
            staged_outbox = [{"id": str(uuid.uuid4()), "entry": copy.deepcopy(o)} for o in outbox]
            if self._fault == "after_document_write":
                self._fault = None
                raise SimulatedCrash("crash between document and outbox write")
            # commit atomically
            if live:
                self._unindex(ctx, kind, uid, hist[-1]["doc"])
            self._docs.setdefault(key, []).append(entry)
            self._reindex(ctx, kind, uid, entry["doc"])
            self._outbox.setdefault((ctx.tenant, ctx.sovereign), []).extend(staged_outbox)
            return new_version

    def delete(self, ctx, kind, uid, expected_version, mode="TOMBSTONE"):
        with self._lock:
            key = self._key(ctx, kind, uid)
            hist = self._docs.get(key)
            if not hist or hist[-1]["deleted"]:
                raise NotFound(uid)
            if hist[-1]["version"] != expected_version:
                raise Conflict("version mismatch")
            self._unindex(ctx, kind, uid, hist[-1]["doc"])
            if mode == "HARD":
                self._docs[key] = [{"version": expected_version + 1, "doc": None, "tx_ns": self._clock(), "deleted": True}]
            else:
                hist.append({"version": expected_version + 1, "doc": None, "tx_ns": self._clock(), "deleted": True})

    @staticmethod
    def _ikey(value):
        if isinstance(value, bool) or value is None or isinstance(value, str):
            return (type(value).__name__, value)
        if isinstance(value, (int, float)):
            return ("num", float(value))        # 1 == 1.0, as a scan would compare
        return None

    def _reindex(self, ctx, kind, uid, doc):
        self._kinds.setdefault((ctx.tenant, ctx.sovereign, kind), set()).add(uid)
        for f, v in doc.items():
            k = self._ikey(v)
            if k is not None:
                self._index.setdefault((ctx.tenant, ctx.sovereign, kind, f, k), set()).add(uid)

    def _unindex(self, ctx, kind, uid, doc):
        self._kinds.get((ctx.tenant, ctx.sovereign, kind), set()).discard(uid)
        for f, v in (doc or {}).items():
            k = self._ikey(v)
            if k is not None:
                self._index.get((ctx.tenant, ctx.sovereign, kind, f, k), set()).discard(uid)

    def query(self, ctx, kind, field_name, value):
        if has_nul(kind, field_name, value):
            return []
        with self._lock:
            k = self._ikey(value)
            if k is not None:                   # indexed: scalar equality
                return sorted(self._index.get((ctx.tenant, ctx.sovereign, kind, field_name, k), ()))
            return sorted(uid for uid in self._kinds.get((ctx.tenant, ctx.sovereign, kind), ())
                          if self._docs[(ctx.tenant, ctx.sovereign, kind, uid)][-1]["doc"].get(field_name) == value)

    def read_outbox(self, ctx):
        with self._lock:
            return copy.deepcopy(self._outbox.get((ctx.tenant, ctx.sovereign), []))

    def ack_outbox(self, ctx, entry_ids):
        with self._lock:
            ids = set(entry_ids)
            k = (ctx.tenant, ctx.sovereign)
            self._outbox[k] = [e for e in self._outbox.get(k, []) if e["id"] not in ids]

    def prune_versions(self, ctx, before_ns, limit=5000):
        n = 0
        with self._lock:
            for k, hist in self._docs.items():
                while k[:2] == (ctx.tenant, ctx.sovereign) and n < limit and len(hist) > 1 and hist[1]["tx_ns"] <= before_ns:
                    hist.pop(0)
                    n += 1
        return n

    def purge(self, ctx, kind, before_ns, limit=5000):
        with self._lock:
            old = [k for k, h in self._docs.items() if k[:2] == (ctx.tenant, ctx.sovereign) and h[-1]["tx_ns"] < before_ns
                   and (h[-1]["deleted"] if kind is None else k[2] == kind)][:limit]
            for k in old:
                h = self._docs.pop(k)[-1]
                if not h["deleted"]:
                    self._unindex(ctx, k[2], k[3], h["doc"])
        return len(old)

    def placement(self, ctx):
        return self._placements[ctx.sovereign]


class MemoryLedgerStore(LedgerStore):
    def __init__(self):
        self._lock = threading.Lock()
        self._segs: dict = {}       # (tenant, sov, segment) -> [LedgerRecord]
        self._locks: dict = {}
        self._seals: dict = {}
        self._payloads: dict = {}
        self._index: dict = {}      # (tenant, sov, segment) -> [covered up to, {term: [positions]}]
        self._fault = None

    def inject_fault(self, point):
        self._fault = point

    def _k(self, ctx, segment):
        return (ctx.tenant, ctx.sovereign, segment)

    def append(self, ctx, segment, data, expected_prev_hash):
        with self._lock:
            recs = self._segs.setdefault(self._k(ctx, segment), [])
            head = recs[-1].record_hash if recs else GENESIS
            if expected_prev_hash is not None and expected_prev_hash != head:
                raise Conflict("expected_prev_hash does not match head")
            h = hashlib.sha256(head + data).digest()
            rec = LedgerRecord(len(recs), bytes(data), head, h)
            if self._fault == "before_commit":
                self._fault = None
                raise SimulatedCrash("crash before ledger commit")
            recs.append(rec)
            return rec.position, h

    def read(self, ctx, segment, from_position=0, limit=1000):
        with self._lock:
            recs = self._segs.get(self._k(ctx, segment), [])
            return [LedgerRecord(r.position, r.data, r.prev_hash, r.record_hash) for r in recs[from_position:from_position + limit]]

    def head(self, ctx, segment):
        with self._lock:
            recs = self._segs.get(self._k(ctx, segment), [])
            return (recs[-1].position, recs[-1].record_hash) if recs else (-1, GENESIS)

    def seal(self, ctx, segment, up_to_position, seal_bytes):
        with self._lock:
            recs = self._segs.get(self._k(ctx, segment), [])
            if up_to_position >= len(recs):
                raise Invalid("seal beyond head")
            ref = f"seal-{uuid.uuid4()}"
            self._seals[ref] = (self._k(ctx, segment), up_to_position, bytes(seal_bytes))
            return ref

    def retention_lock(self, ctx, segment, until_ns):
        with self._lock:
            k = self._k(ctx, segment)
            self._locks[k] = max(self._locks.get(k, 0), until_ns)

    def delete_segment(self, ctx, segment, now_ns):
        with self._lock:
            k = self._k(ctx, segment)
            if self._locks.get(k, 0) > now_ns:
                raise Permission("segment is under retention lock")
            self._segs.pop(k, None)
            self._index.pop(k, None)

    def indexed_to(self, ctx, segment):
        with self._lock:
            return self._index.get(self._k(ctx, segment), [0])[0]

    def index(self, ctx, segment, from_position, to_position, entries):
        with self._lock:
            mine = self._index.setdefault(self._k(ctx, segment), [0, {}])
            if mine[0] != from_position:
                return False
            for term, pos in sorted(set(entries), key=lambda e: e[1]):
                mine[1].setdefault(term, []).append(pos)
            mine[0] = to_position
            return True

    def find(self, ctx, segment, term, before=None, limit=1000):
        with self._lock:
            got = self._index.get(self._k(ctx, segment), [0, {}])[1].get(term, [])
            return [p for p in reversed(got) if before is None or p < before][:limit]

    def read_at(self, ctx, segment, positions):
        with self._lock:
            recs = self._segs.get(self._k(ctx, segment), [])
            return [LedgerRecord(r.position, r.data, r.prev_hash, r.record_hash) for r in (recs[p] for p in sorted(set(positions)) if 0 <= p < len(recs))]

    def put_payload(self, ctx, data):
        with self._lock:
            ref = f"payload-{uuid.uuid4()}"
            self._payloads[(ctx.tenant, ref)] = bytes(data)
            return ref

    def get_payload(self, ctx, ref):
        with self._lock:
            return self._payloads.get((ctx.tenant, ref))

    def shred_payload(self, ctx, ref):
        with self._lock:
            self._payloads.pop((ctx.tenant, ref), None)

    def _tamper(self, ctx, segment, position, data):
        recs = self._segs[self._k(ctx, segment)]
        r = recs[position]
        recs[position] = LedgerRecord(r.position, data, r.prev_hash, r.record_hash)
