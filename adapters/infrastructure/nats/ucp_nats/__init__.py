"""NATS JetStream EventStream (architecture §25.3.1): a second, independently developed message bus behind the contract
that the Redis Streams provider implements, qualified by the same CT-MSG suite.

Mapping:
- Each partition of a stream is one JetStream stream with file storage; a record's offset is its stream sequence − 1,
  so offsets are dense and ordered per partition. Keys hash to partitions, which gives per-key ordering.
- A consumer group is one durable pull consumer per partition with AckPolicy ALL, so acknowledgement is cumulative per
  partition like a committed offset. `ack_wait` is long, so nothing is redelivered behind the group's back; a consumer
  restart recreates the consumer at its acknowledgement floor, so unacknowledged records are redelivered (at least once).
- Stream metadata and the event-id index live in JetStream key-value buckets. A publish is deduplicated twice: by the
  index (permanently) and by JetStream's Nats-Msg-Id window (24 hours), which covers concurrent publishers of one id and
  a crash between the append and the index write.
- The capacity check compares records published with the slowest group's acknowledged position, as the other providers
  do. Concurrent publishers can overshoot it by at most their number; it bounds a lane, it is not an exact quota.

Durability and failover: run a three-node JetStream cluster and set `replicas=3`. A publish is acknowledged only after a
quorum of replicas holds it, so acknowledged events survive losing the leader; failover is performed by the cluster.

nats-py is asynchronous; this provider runs one event loop on a private thread and exposes the synchronous contract.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import threading

import nats
from nats.js import api
from nats.js.errors import KeyNotFoundError, KeyWrongLastSequenceError, NotFoundError

from ucp_contracts import Conflict, EventStream, Invalid, NotFound, QuotaExceeded, StreamRecord

_ACK_WAIT_S = 3600.0
_DUP_WINDOW_S = 86400.0


def _h(text: str, n: int = 24) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:n]


class NatsEventStream(EventStream):
    def __init__(self, url: str, prefix: str = "ucp", replicas: int = 1, timeout: float = 10.0):
        if not prefix.replace("_", "").replace("-", "").isalnum():
            raise Invalid("prefix must be letters, digits, '-' or '_'")
        self.prefix, self.replicas, self.timeout = prefix, max(1, replicas), timeout
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, name="ucp-nats", daemon=True)
        self._thread.start()
        self._lock = threading.Lock()
        self._subs: dict = {}           # (stream key, group, partition) -> pull subscription
        self._held: dict = {}           # (stream key, group, partition) -> {offset: msg} delivered, not yet acknowledged
        self._delivered: dict = {}      # (stream key, group, partition) -> next offset this consumer will receive
        self._nc = self._run(nats.connect(url, connect_timeout=timeout, max_reconnect_attempts=-1))
        self._js = self._nc.jetstream(timeout=timeout)
        self._meta = self._run(self._kv(f"{prefix}_meta"))
        self._ids = self._run(self._kv(f"{prefix}_ids"))

    # ---- plumbing ------------------------------------------------------------------------------------------
    def _run(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(self.timeout * 3)

    async def _kv(self, bucket):
        try:
            return await self._js.key_value(bucket)
        except Exception:  # noqa: BLE001 — bucket missing
            try:
                return await self._js.create_key_value(bucket=bucket, history=1, storage=api.StorageType.FILE, replicas=self.replicas)
            except Exception:  # noqa: BLE001 — created concurrently
                return await self._js.key_value(bucket)

    def _skey(self, ctx, stream) -> str:
        return _h(f"{ctx.tenant}\x1f{ctx.sovereign}\x1f{stream}")

    def _js_name(self, sk, p) -> str:
        return f"{self.prefix}_{sk}_p{p}"

    def _subject(self, sk, p) -> str:
        return f"{self.prefix}.{sk}.p{p}"

    def _durable(self, group) -> str:
        return "g_" + _h(group)

    async def _meta_of(self, sk) -> dict:
        try:
            return json.loads((await self._meta.get(sk)).value)
        except KeyNotFoundError:
            raise NotFound("stream") from None

    # ---- contract ----------------------------------------------------------------------------------------------
    def create_stream(self, ctx, stream, partitions, priority_lane=False, capacity=None):
        if partitions < 1:
            raise Invalid("partitions must be ≥ 1")
        sk = self._skey(ctx, stream)

        async def go():
            for p in range(partitions):
                await self._js.add_stream(api.StreamConfig(name=self._js_name(sk, p), subjects=[self._subject(sk, p)],
                                                           storage=api.StorageType.FILE, num_replicas=self.replicas,
                                                           duplicate_window=_DUP_WINDOW_S))
            try:
                await self._meta.create(sk, json.dumps({"partitions": partitions, "capacity": capacity,
                                                        "priority": bool(priority_lane)}).encode())
            except KeyWrongLastSequenceError:
                raise Conflict("stream exists") from None
        self._run(go())

    async def _published_and_slowest(self, sk, parts) -> tuple[int, int]:
        published, groups = 0, {}
        for p in range(parts):
            info = await self._js.stream_info(self._js_name(sk, p))
            published += info.state.last_seq
            for c in await self._js.consumers_info(self._js_name(sk, p)):
                groups[c.name] = groups.get(c.name, 0) + (c.ack_floor.stream_seq if c.ack_floor else 0)
        return published, min(groups.values()) if groups else 0

    def publish(self, ctx, stream, key, event_id, payload):
        sk = self._skey(ctx, stream)
        idkey = f"{sk}.{_h(event_id, 40)}"

        async def go():
            meta = await self._meta_of(sk)
            try:
                p, off = (await self._ids.get(idkey)).value.decode().split(":")
                return int(p), int(off)
            except KeyNotFoundError:
                pass
            parts = meta["partitions"]
            if meta["capacity"] is not None:
                published, slowest = await self._published_and_slowest(sk, parts)
                if published - slowest >= meta["capacity"]:
                    raise QuotaExceeded("lane at capacity")
            p = int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big") % parts
            body = json.dumps({"k": key, "e": event_id, "p": base64.b64encode(payload).decode()}).encode()
            ack = await self._js.publish(self._subject(sk, p), body, stream=self._js_name(sk, p),
                                         headers={"Nats-Msg-Id": _h(f"{sk}/{event_id}", 48)})
            await self._ids.put(idkey, f"{p}:{ack.seq - 1}".encode())
            return p, ack.seq - 1
        return self._run(go())

    async def _ensure_consumer(self, sk, group, p, start_seq=None):
        name = self._durable(group)
        js_name = self._js_name(sk, p)
        k = (sk, group, p)
        if k in self._subs and start_seq is None:
            return self._subs[k]
        try:
            info = await self._js.consumer_info(js_name, name)
        except NotFoundError:
            info = None
        if info is None or start_seq is not None:
            if info is not None:
                await self._js.delete_consumer(js_name, name)
            cfg = api.ConsumerConfig(durable_name=name, ack_policy=api.AckPolicy.ALL, ack_wait=_ACK_WAIT_S, max_ack_pending=100_000,
                                     filter_subject=self._subject(sk, p),
                                     deliver_policy=api.DeliverPolicy.BY_START_SEQUENCE if start_seq else api.DeliverPolicy.ALL,
                                     opt_start_seq=start_seq)
            await self._js.add_consumer(js_name, cfg)
            floor = (start_seq - 1) if start_seq else 0
        else:
            floor = info.ack_floor.stream_seq if info.ack_floor else 0
            floor = max(floor, info.delivered.stream_seq if info.delivered else 0)
        old = self._subs.pop(k, None)
        if old is not None:
            try:
                await old.unsubscribe()
            except Exception:  # noqa: BLE001
                pass
        sub = await self._js.pull_subscribe_bind(durable=name, stream=js_name)
        self._subs[k] = sub
        self._held[k] = {}
        self._delivered[k] = floor
        return sub

    def poll(self, ctx, stream, group, max_records=100):
        sk = self._skey(ctx, stream)

        async def go():
            parts = (await self._meta_of(sk))["partitions"]
            out = []
            for p in range(parts):
                if len(out) >= max_records:
                    break
                sub = await self._ensure_consumer(sk, group, p)
                info = await self._js.consumer_info(self._js_name(sk, p), self._durable(group))
                want = min(info.num_pending or 0, max_records - len(out))
                if want <= 0:
                    continue
                try:
                    msgs = await sub.fetch(want, timeout=self.timeout)
                except nats.errors.TimeoutError:
                    msgs = []
                k = (sk, group, p)
                for m in msgs:
                    off = m.metadata.sequence.stream - 1
                    env = json.loads(m.data)
                    self._held[k][off] = m
                    self._delivered[k] = max(self._delivered[k], off + 1)
                    out.append(StreamRecord(p, off, env["k"], env["e"], base64.b64decode(env["p"])))
            return out
        with self._lock:
            return self._run(go())

    def ack(self, ctx, stream, group, partition, offset):
        sk = self._skey(ctx, stream)

        async def go():
            await self._meta_of(sk)
            await self._ensure_consumer(sk, group, partition)
            k = (sk, group, partition)
            if offset >= self._delivered[k]:
                raise Invalid("cannot acknowledge an undelivered offset")
            held = self._held[k]
            m = held.get(offset)
            if m is None:
                return                                   # at or below the committed position already
            await m.ack_sync(timeout=self.timeout)       # AckPolicy ALL: acknowledges everything up to this offset
            for o in [o for o in held if o <= offset]:
                del held[o]
        with self._lock:
            self._run(go())

    def restart_consumer(self, ctx, stream, group):
        sk = self._skey(ctx, stream)

        async def go():
            parts = (await self._meta_of(sk))["partitions"]
            for p in range(parts):
                name = self._durable(group)
                try:
                    info = await self._js.consumer_info(self._js_name(sk, p), name)
                    committed = info.ack_floor.stream_seq if info.ack_floor else 0
                except NotFoundError:
                    committed = 0
                await self._ensure_consumer(sk, group, p, start_seq=committed + 1)
        with self._lock:
            self._run(go())

    def failover(self, ctx, stream):
        """Leader failover is performed by the JetStream cluster, not by the client. Acknowledged publishes survive it
        when the streams have replicas (each publish was acknowledged by a quorum)."""
        return None

    def trim(self, ctx, stream, keep):
        sk = self._skey(ctx, stream)

        async def go():
            n = 0
            for p in range((await self._meta_of(sk))["partitions"]):
                name = self._js_name(sk, p)
                st = (await self._js.stream_info(name)).state
                upto = min(st.last_seq - max(1, keep), st.first_seq + 999)          # at most 1000 a call and partition
                for seq in range(max(1, st.first_seq), upto + 1):
                    try:
                        env = json.loads((await self._js.get_msg(name, seq)).data)
                        await self._ids.purge(f"{sk}.{_h(env['e'], 40)}")
                    except NotFoundError:
                        continue
                    n += 1
                if upto >= st.first_seq:
                    await self._js.purge_stream(name, seq=upto + 1)
            return n
        return self._run(go())

    def close(self):
        try:
            self._run(self._nc.drain())
        finally:
            self._loop.call_soon_threadsafe(self._loop.stop)
