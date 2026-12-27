"""Redis Streams EventStream (architecture §25.3.1).

Mapping: each partition is a Redis stream; offset n is stored under entry ID 0-(n+1), so offsets are dense
and ordered. Consumer groups are Redis consumer groups. Acknowledgement is cumulative per partition
(like a committed offset) and a consumer restart rewinds the group to its committed position, so
unacknowledged records are redelivered (at-least-once).

Publishing runs as one server-side script: idempotency by event_id, the capacity check against the
slowest consumer group, offset assignment and the append are a single atomic step. All keys of a stream
share one hash tag, so the layout works on Redis Cluster.

Durability and failover: run Redis with AOF (appendfsync always or everysec) and replicas behind Sentinel
or Cluster. With `replicas` > 0 every publish waits until that many replicas hold the record before it is
acknowledged, which is what lets acknowledged events survive losing the primary.
"""
from __future__ import annotations

import hashlib

import redis

from ucp_contracts import Conflict, EventStream, Invalid, NotFound, QuotaExceeded, StreamRecord

PUBLISH = """
local meta, ids, csum, part = KEYS[1], KEYS[2], KEYS[3], KEYS[4]
local event_id, p, key, payload = ARGV[1], ARGV[2], ARGV[3], ARGV[4]
if redis.call('EXISTS', meta) == 0 then return redis.error_reply('NOTFOUND') end
local prev = redis.call('HGET', ids, event_id)
if prev then return {'dup', prev} end
local cap = redis.call('HGET', meta, 'capacity')
if cap and cap ~= '' then
  local published = tonumber(redis.call('HGET', meta, 'published') or '0')
  local slowest = nil
  local sums = redis.call('HVALS', csum)
  for _, v in ipairs(sums) do
    local n = tonumber(v)
    if slowest == nil or n < slowest then slowest = n end
  end
  if published - (slowest or 0) >= tonumber(cap) then return redis.error_reply('QUOTA') end
end
local off = redis.call('HINCRBY', meta, 'n:' .. p, 1) - 1
redis.call('XADD', part, '0-' .. (off + 1), 'k', key, 'e', event_id, 'p', payload)
redis.call('HINCRBY', meta, 'published', 1)
redis.call('HSET', ids, event_id, p .. ':' .. off)
return {'ok', p .. ':' .. off}
"""

ACK = """
local cpos, csum, dpos, part = KEYS[1], KEYS[2], KEYS[3], KEYS[4]
local group, field, offset = ARGV[1], ARGV[2], tonumber(ARGV[3])
local delivered = tonumber(redis.call('HGET', dpos, field) or '0')
if offset >= delivered then return redis.error_reply('UNDELIVERED') end
local committed = tonumber(redis.call('HGET', cpos, field) or '0')
if offset + 1 <= committed then return 0 end
for n = committed + 1, offset + 1 do redis.call('XACK', part, group, '0-' .. n) end
redis.call('HSET', cpos, field, offset + 1)
redis.call('HINCRBY', csum, group, offset + 1 - committed)
return offset + 1 - committed
"""


class RedisEventStream(EventStream):
    def __init__(self, url: str, prefix: str = "ucp", replicas: int = 0, replica_timeout_ms: int = 1000):
        self.r = redis.Redis.from_url(url)
        self.prefix, self.replicas, self.replica_timeout_ms = prefix, replicas, replica_timeout_ms
        self._publish = self.r.register_script(PUBLISH)
        self._ack = self.r.register_script(ACK)

    def _k(self, ctx, stream, suffix):
        return f"{self.prefix}:{{{ctx.tenant}/{ctx.sovereign}/{stream}}}:{suffix}"

    def _partitions(self, ctx, stream) -> int:
        n = self.r.hget(self._k(ctx, stream, "meta"), "partitions")
        if n is None:
            raise NotFound(stream)
        return int(n)

    def create_stream(self, ctx, stream, partitions, priority_lane=False, capacity=None):
        if partitions < 1:
            raise Invalid("partitions must be ≥ 1")
        meta = self._k(ctx, stream, "meta")
        if not self.r.hsetnx(meta, "partitions", partitions):
            raise Conflict("stream exists")
        self.r.hset(meta, mapping={"capacity": "" if capacity is None else capacity, "priority": int(priority_lane), "published": 0})

    def publish(self, ctx, stream, key, event_id, payload):
        parts = self._partitions(ctx, stream)
        p = int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big") % parts
        keys = [self._k(ctx, stream, s) for s in ("meta", "ids", "csum", f"p{p}")]
        try:
            status, where = self._publish(keys=keys, args=[event_id, p, key, payload])
        except redis.ResponseError as ex:
            if "QUOTA" in str(ex):
                raise QuotaExceeded("lane at capacity") from None
            if "NOTFOUND" in str(ex):
                raise NotFound(stream) from None
            raise
        if status == b"ok" and self.replicas:
            if self.r.wait(self.replicas, self.replica_timeout_ms) < self.replicas:
                raise Conflict("publish not confirmed by enough replicas; retry with the same event_id")
        part, off = where.decode().split(":")
        return int(part), int(off)

    def _ensure_group(self, ctx, stream, group, parts):
        for p in range(parts):
            try:
                self.r.xgroup_create(self._k(ctx, stream, f"p{p}"), group, id="0", mkstream=True)
            except redis.ResponseError as ex:
                if "BUSYGROUP" not in str(ex):
                    raise
        self.r.hsetnx(self._k(ctx, stream, "csum"), group, 0)

    def poll(self, ctx, stream, group, max_records=100):
        parts = self._partitions(ctx, stream)
        self._ensure_group(ctx, stream, group, parts)
        out = []
        for p in range(parts):
            if len(out) >= max_records:
                break
            res = self.r.xreadgroup(group, "ucp", {self._k(ctx, stream, f"p{p}"): ">"}, count=max_records - len(out))
            entries = res[0][1] if res else []
            for eid, f in entries:
                out.append(StreamRecord(p, int(eid.split(b"-")[1]) - 1, f[b"k"].decode(), f[b"e"].decode(), bytes(f[b"p"])))
            if entries:
                self.r.hset(self._k(ctx, stream, "dpos"), f"{group}|{p}", int(entries[-1][0].split(b"-")[1]))
        return out

    def ack(self, ctx, stream, group, partition, offset):
        parts = self._partitions(ctx, stream)
        self._ensure_group(ctx, stream, group, parts)
        keys = [self._k(ctx, stream, s) for s in ("cpos", "csum", "dpos", f"p{partition}")]
        try:
            self._ack(keys=keys, args=[group, f"{group}|{partition}", offset])
        except redis.ResponseError as ex:
            if "UNDELIVERED" in str(ex):
                raise Invalid("cannot acknowledge an undelivered offset") from None
            raise

    def restart_consumer(self, ctx, stream, group):
        parts = self._partitions(ctx, stream)
        self._ensure_group(ctx, stream, group, parts)
        for p in range(parts):
            field = f"{group}|{p}"
            committed = int(self.r.hget(self._k(ctx, stream, "cpos"), field) or 0)
            self.r.xgroup_setid(self._k(ctx, stream, f"p{p}"), group, id=f"0-{committed}" if committed else "0")
            self.r.hset(self._k(ctx, stream, "dpos"), field, committed)

    def failover(self, ctx, stream):
        """Failover is performed by Redis Sentinel or Cluster, not by the client. Acknowledged publishes
        survive it when `replicas` > 0 (each publish waited for replica confirmation)."""
        return None

    def trim(self, ctx, stream, keep):
        """The ids of removed events go as well, so the idempotency table does not outgrow the stream."""
        parts, ids, removed = self._partitions(ctx, stream), self._k(ctx, stream, "ids"), 0
        for p in range(parts):
            part = self._k(ctx, stream, f"p{p}")
            last = int(self.r.hget(self._k(ctx, stream, "meta"), f"n:{p}") or 0) - max(1, keep)
            while last > 0:
                batch = self.r.xrange(part, "-", f"0-{last}", count=1000)
                if not batch:
                    break
                self.r.hdel(ids, *[f[b"e"] for _, f in batch])
                removed += self.r.xdel(part, *[i for i, _ in batch])
        return removed
