"""In-memory reference provider: EventStream (architecture §25.3.1)."""
from __future__ import annotations

import copy
import hashlib
import threading

from ucp_contracts import Conflict, Ctx, EventStream, Invalid, NotFound, QuotaExceeded, StreamRecord


def partition_for(key: str, partitions: int) -> int:
    return int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big") % partitions


class MemoryEventStream(EventStream):
    """Each stream keeps a primary and a synchronously replicated secondary log; failover promotes the secondary."""

    def __init__(self):
        self._lock = threading.Lock()
        self._s: dict = {}

    def _get(self, ctx, stream):
        st = self._s.get((ctx.tenant, ctx.sovereign, stream))
        if st is None:
            raise NotFound(stream)
        return st

    def create_stream(self, ctx, stream, partitions, priority_lane=False, capacity=None):
        if partitions < 1:
            raise Invalid("partitions must be ≥ 1")
        with self._lock:
            k = (ctx.tenant, ctx.sovereign, stream)
            if k in self._s:
                raise Conflict("stream exists")
            self._s[k] = {"primary": [[] for _ in range(partitions)], "replica": [[] for _ in range(partitions)],
                          "ids": {}, "groups": {}, "capacity": capacity, "priority": priority_lane}

    def _pending(self, st):
        total = sum(len(p) for p in st["primary"])
        if not st["groups"]:
            return total
        return max(total - sum(g["committed"][i] for i in range(len(st["primary"]))) for g in st["groups"].values())

    def publish(self, ctx, stream, key, event_id, payload):
        with self._lock:
            st = self._get(ctx, stream)
            if event_id in st["ids"]:
                return st["ids"][event_id]
            if st["capacity"] is not None and self._pending(st) >= st["capacity"]:
                raise QuotaExceeded("lane at capacity")
            p = partition_for(key, len(st["primary"]))
            rec = StreamRecord(p, len(st["primary"][p]), key, event_id, bytes(payload))
            st["primary"][p].append(rec)
            st["replica"][p].append(copy.copy(rec))   # replicated before acknowledging
            st["ids"][event_id] = (p, rec.offset)
            return p, rec.offset

    def _group(self, st, group):
        n = len(st["primary"])
        return st["groups"].setdefault(group, {"committed": [0] * n, "delivered": [0] * n})

    def poll(self, ctx, stream, group, max_records=100):
        with self._lock:
            st = self._get(ctx, stream)
            g = self._group(st, group)
            out = []
            for p, log in enumerate(st["primary"]):
                while g["delivered"][p] < len(log) and len(out) < max_records:
                    if log[g["delivered"][p]] is not None:            # trimmed
                        out.append(copy.copy(log[g["delivered"][p]]))
                    g["delivered"][p] += 1
            return out

    def ack(self, ctx, stream, group, partition, offset):
        with self._lock:
            st = self._get(ctx, stream)
            g = self._group(st, group)
            if offset >= g["delivered"][partition]:
                raise Invalid("cannot acknowledge an undelivered offset")
            g["committed"][partition] = max(g["committed"][partition], offset + 1)

    def restart_consumer(self, ctx, stream, group):
        with self._lock:
            st = self._get(ctx, stream)
            g = self._group(st, group)
            g["delivered"] = list(g["committed"])

    def trim(self, ctx, stream, keep):
        n = 0
        with self._lock:
            st = self._get(ctx, stream)
            for p, log in enumerate(st["primary"]):
                for i in range(max(0, len(log) - max(1, keep))):       # offsets are list positions, so the place stays
                    if log[i] is not None:
                        st["ids"].pop(log[i].event_id, None)
                        log[i] = st["replica"][p][i] = None
                        n += 1
        return n

    def failover(self, ctx, stream):
        with self._lock:
            st = self._get(ctx, stream)
            st["primary"], st["replica"] = st["replica"], [list(map(copy.copy, p)) for p in st["replica"]]
