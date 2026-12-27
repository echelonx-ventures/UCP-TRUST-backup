"""Outbox relay (architecture §24.7.1, §18.6): moves committed outbox entries to the evidence ledger and the
event stream, then acknowledges them. Delivery is at-least-once; consumers deduplicate by event_id.

Resilience (§29.4 chaos):
- An entry that cannot be delivered (stream unavailable, lane at capacity) stays in the outbox, and later entries for
  the same subject wait behind it so per-subject order holds; entries for other subjects keep flowing. Nothing is lost
  and the request whose change was already committed does not fail; the next flush (request or scheduled job) retries.
- Revocations and safety events are also published to the priority lane `events.p0`, which consumers that enforce
  access (PEPs, edge controllers) read first, so a backlog on bulk lanes does not delay them.
- Evidence is appended at most once per outbox entry: if the process stopped after the append but before the
  acknowledgement, the relay finds the entry's outbox id at the ledger's tail and only acknowledges it.
- With several server processes, one relays a tenant's outbox at a time: a short lease, taken with a compare-and-set on
  the aggregate store, so two processes never append the same evidence. A process that dies holding it loses it at once if
  another one on the same machine notices (the operating system released the dead process's file lock), else after LEASE_NS.
"""
from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import threading
import time
import weakref
from collections import deque

try:
    import fcntl
except ImportError:                      # not on Windows
    pass

from ucp_contracts import Conflict, ContractError, Ctx, NotFound

log = logging.getLogger("ucp.relay")

P0_EVENTS = ("authn.session.revoked", "authority.grant.revoked", "authority.grant.orphaned", "key.digital.revoked",
             "key.digital.suspended", "identity.principal.suspended", "identity.principal.deactivated", "identity.principal.locked",
             "agent.killed", "ai_agent.run.killed", "physical.threat.declared", "physical.threat_level.changed", "device.compromised",
             "machine.credential.revoked", "machine.workload.revoked", "vc.credential.revoked", "vc.revoked")
SEGMENT = "evidence"
LEASE_NS = 10_000_000_000
TAIL = 500


class _Alive:
    """Shows other processes on this machine that this one still runs: a file it keeps locked. The operating system drops the
    lock when the process ends, however it ends. Without a writable temporary directory, or on another machine, nothing can
    be told and the lease simply runs out."""

    @staticmethod
    def path(instance: str) -> str:
        return os.path.join(tempfile.gettempdir(), f"ucp-relay-{instance}.lock")

    def __init__(self, instance: str):
        self.file = None
        try:
            self.file = open(self.path(instance), "x")
            fcntl.flock(self.file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            weakref.finalize(self, _unlink, self.path(instance), os.getpid(), self.file)
        except (OSError, NameError):
            pass

    @classmethod
    def ended(cls, instance: str) -> bool:
        if not re.fullmatch(r"[0-9a-f]{16}", str(instance)):
            return False
        try:
            with open(cls.path(instance)) as f:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                os.unlink(cls.path(instance))
                return True
        except (OSError, NameError):                 # held (it runs), or no such file (unknown)
            return False


def _unlink(path: str, pid: int, file) -> None:
    file.close()
    if os.getpid() == pid:
        try:
            os.unlink(path)
        except OSError:
            pass


class OutboxRelay:
    def __init__(self, aggregates, evidence, stream):
        self.aggregates = aggregates
        self.evidence = evidence
        self.stream = stream
        self._streams: set = set()
        self._recent: dict = {}              # ctx -> deque of outbox ids appended to the ledger (idempotent evidence)
        self.on_relayed = None               # fn(kind, domain): metrics
        self.on_deferred = None              # fn(kind, reason): metrics
        self.instance = os.urandom(8).hex()      # this process, for the relay lease
        self._alive: _Alive | None = None
        self.deferred_ctx: set = set()
        self._leases: dict = {}                  # tenant -> {"version", "renew_at"} while this process holds its lease
        self._locks: dict = {}                   # tenant -> lock: one relaying thread per tenant in this process
        self._guard = threading.Lock()           # tenants skipped because another process held the lease (retried by a ticker)

    def _ensure_stream(self, ctx: Ctx, name: str, priority: bool = False):
        key = (ctx.tenant, ctx.sovereign, name)
        if key in self._streams:
            return
        try:
            self.stream.create_stream(ctx, name, 4, priority_lane=priority)
        except Conflict:
            pass
        self._streams.add(key)

    def _recent_ids(self, ctx: Ctx) -> deque:
        k = (ctx.tenant, ctx.sovereign)
        if k not in self._recent:
            ids: deque = deque(maxlen=4 * TAIL)
            pos, _ = self.evidence.ledger.head(ctx, SEGMENT)
            for r in self.evidence.ledger.read(ctx, SEGMENT, max(0, pos - TAIL + 1), TAIL):
                try:
                    oid = json.loads(r.data).get("outbox_id")
                except ValueError:
                    continue
                if oid:
                    ids.append(oid)
            self._recent[k] = ids
        return self._recent[k]

    def _acquire(self, ctx: Ctx) -> int | None:
        now = time.time_ns()
        try:
            doc, v = self.aggregates.load(ctx, "relay_lease", "outbox")
        except NotFound:
            doc, v = None, 0
        if self._alive is None:
            self._alive = _Alive(self.instance)
        if doc and doc["owner"] != self.instance and doc["until"] > now and not _Alive.ended(doc["owner"]):
            return None
        try:
            return self.aggregates.save(ctx, "relay_lease", "outbox", v, {"owner": self.instance, "until": now + LEASE_NS}, [])
        except Conflict:
            return None

    def _release(self, ctx: Ctx, version: int) -> None:
        try:                                 # a hard delete keeps the lease to one row, however often it is taken
            self.aggregates.delete(ctx, "relay_lease", "outbox", version, "HARD")
        except (Conflict, NotFound):
            pass                             # it expired and someone else holds it now

    def process(self, ctx: Ctx) -> int:
        if not self.aggregates.read_outbox(ctx):
            return 0
        with self._guard:
            local = self._locks.setdefault((ctx.tenant, ctx.sovereign), threading.Lock())
        if not local.acquire(blocking=False):  # another request thread of this process is relaying this tenant
            self.deferred_ctx.add(ctx)
            return 0
        try:
            return self._process_leased(ctx)
        finally:
            if local.locked():
                local.release()

    def _process_leased(self, ctx: Ctx) -> int:
        lease = self._acquire(ctx)
        if lease is None:
            self.deferred_ctx.add(ctx)       # another process is relaying this tenant right now; try again shortly
            return 0
        self.deferred_ctx.discard(ctx)
        self._recent.pop((ctx.tenant, ctx.sovereign), None)     # re-read the ledger tail: the last holder may have appended
        k = (ctx.tenant, ctx.sovereign)
        self._leases[k] = {"version": lease, "renew_at": time.time_ns() + LEASE_NS // 3}
        try:
            return self._process(ctx)
        finally:
            self._release(ctx, self._leases.pop(k)["version"])

    def _still_holding(self, ctx: Ctx) -> bool:
        """Renews the lease during a long pass; False if it was lost (then this pass stops before touching another entry)."""
        k = (ctx.tenant, ctx.sovereign)
        held = self._leases[k]
        if time.time_ns() < held["renew_at"]:
            return True
        try:
            v = self.aggregates.save(ctx, "relay_lease", "outbox", held["version"],
                                     {"owner": self.instance, "until": time.time_ns() + LEASE_NS}, [])
        except (Conflict, NotFound):
            return False
        self._leases[k] = {"version": v, "renew_at": time.time_ns() + LEASE_NS // 3}
        return True

    def _process(self, ctx: Ctx) -> int:
        entries = self.aggregates.read_outbox(ctx)
        blocked: set = set()
        done = 0
        for e in entries:
            if not self._still_holding(ctx):
                log.warning("relay lease lost for %s; stopping this pass", ctx.tenant)
                break
            item = e["entry"]
            ref = (item.get("event") or item.get("evidence") or {}).get("subject_ref") or \
                ",".join((item.get("evidence") or {}).get("subject_refs", [])[:1])
            subject = (item["type"], ref) if ref else None          # events and evidence keep their own order; one never starves the other
            if item["type"] == "event" and item["event"]["event_type"] in P0_EVENTS:
                self._publish_p0(ctx, item["event"])               # revocations never wait behind a bulk backlog
            if subject and subject in blocked:
                continue                                         # keep per-subject order behind an undelivered entry
            try:
                if item["type"] == "evidence":
                    recent = self._recent_ids(ctx)
                    if e["id"] not in recent:
                        self.evidence.append(ctx, dict(item["evidence"], outbox_id=e["id"]))
                        recent.append(e["id"])
                elif item["type"] == "event":
                    ev = item["event"]
                    payload = json.dumps(ev, sort_keys=True).encode()
                    name = "events." + ev["event_type"].split(".")[0]
                    self._ensure_stream(ctx, name)
                    self.stream.publish(ctx, name, ev["subject_ref"], ev["event_id"], payload)
                self.aggregates.ack_outbox(ctx, [e["id"]])
            except (ContractError, OSError, ConnectionError) as ex:
                if subject:
                    blocked.add(subject)
                if self.on_deferred:
                    self.on_deferred(item["type"], type(ex).__name__)
                log.warning("outbox entry %s deferred: %s", e["id"], ex)
                continue
            done += 1
            if self.on_relayed:
                self.on_relayed(item["type"], item["event"]["event_type"].split(".")[0] if item["type"] == "event" else
                                item["evidence"].get("evidence_class", "?"))
        return done

    def _publish_p0(self, ctx: Ctx, ev: dict) -> None:
        """Best effort and idempotent (publish deduplicates by event_id): retried with the entry until it is acknowledged."""
        try:
            self._ensure_stream(ctx, "events.p0", priority=True)
            self.stream.publish(ctx, "events.p0", ev["subject_ref"], ev["event_id"], json.dumps(ev, sort_keys=True).encode())
        except (ContractError, OSError, ConnectionError) as ex:
            log.warning("priority lane publish deferred for %s: %s", ev["event_id"], ex)

    def retry_deferred(self) -> int:
        n = 0
        for ctx in list(self.deferred_ctx):
            n += self.process(ctx)
        return n

    def pending(self, ctx: Ctx) -> int:
        return len(self.aggregates.read_outbox(ctx))

    def read_events(self, ctx: Ctx, domain: str, group: str = "reader") -> list[dict]:
        name = "events." + domain
        self._ensure_stream(ctx, name, priority=domain == "p0")
        out = []
        while True:
            batch = self.stream.poll(ctx, name, group, 200)
            if not batch:
                return out
            for r in batch:
                out.append(json.loads(r.payload))
                self.stream.ack(ctx, name, group, r.partition, r.offset)
