"""Call context, state machines and the aggregate repository with transactional outbox (architecture §24.6–24.7).

Every state change is saved together with its domain event and its evidence draft in one atomic
AggregateStore.save (DM-03, LAW 5). The relay (ucp.app.relay) later appends evidence to the ledger
and publishes events to the stream.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from ucp_contracts import Conflict as StoreConflict
from ucp_contracts import Ctx
from ucp_contracts import NotFound as StoreNotFound

from .errors import AlreadyExists, ConflictVersion, IllegalTransition, NotFound
from .telemetry import current_trace_id
from .util import local_id


@dataclass
class Call:
    """CallContext (§24.6.3): who is acting, for whom, in which tenant and sovereign domain."""
    ctx: Ctx
    actor: str                      # principal UID, or a system principal for platform-initiated actions
    on_behalf_of: str | None = None
    session: str | None = None
    correlation_id: str = field(default_factory=lambda: current_trace_id() or local_id())   # links events to the trace
    purpose: str = "SERVICE_DELIVERY"


def system_call(ctx: Ctx, domain: str) -> Call:
    return Call(ctx=ctx, actor=f"urn:ucp:system:{ctx.sovereign}:{ctx.tenant}:{domain}")


class StateMachine:
    def __init__(self, name: str, transitions: dict[tuple[str, str], str]):
        self.name = name
        self.transitions = transitions

    def next(self, state: str, event: str) -> str:
        nxt = self.transitions.get((state, event))
        if nxt is None:
            raise IllegalTransition(f"{self.name}: '{event}' is not allowed from {state}", state=state, event=event)
        return nxt


class Repository:
    """Aggregate repository for one object kind."""

    def __init__(self, store, kind: str, clock, on_write=None):
        self.store = store
        self.kind = kind
        self.clock = clock
        self.on_write = on_write          # fn(call) after every committed write (e.g. bump a cache generation)

    def also_on_write(self, fn) -> None:
        """Adds a hook without replacing the one the repository already has."""
        first = self.on_write
        self.on_write = fn if first is None else lambda call: (first(call), fn(call))

    def _written(self, call: Call) -> None:
        if self.on_write is not None:
            self.on_write(call)

    def get(self, call: Call, uid: str) -> tuple[dict, int]:
        if not isinstance(uid, str):                 # identifiers are text; a number or list from a request names nothing
            raise NotFound(f"{self.kind} {uid!r} not found")
        try:
            return self.store.load(call.ctx, self.kind, uid)
        except StoreNotFound:
            raise NotFound(f"{self.kind} {uid} not found") from None

    def find(self, call: Call, field_name: str, value) -> list[str]:
        return self.store.query(call.ctx, self.kind, field_name, value)

    def _outbox(self, call: Call, uid: str, version: int, event_type: str, payload: dict, evidence: dict | None) -> list[dict]:
        now = self.clock.now()
        event = {"event_id": local_id(now), "event_type": event_type, "occurred_at": now, "tenant": call.ctx.tenant,
                 "sovereign_domain": call.ctx.sovereign, "subject_ref": uid, "aggregate_version": version,
                 "actor_ref": call.actor, "on_behalf_of_ref": call.on_behalf_of, "correlation_id": call.correlation_id,
                 "payload": payload}
        ev = {"evidence_class": "ADMIN_CHANGE", "action": event_type, "actor_ref": call.actor, "on_behalf_of_ref": call.on_behalf_of,
              "subject_refs": [uid], "outcome": "COMMITTED", "occurred_at": now, "aggregate_version": version,
              "correlation_id": call.correlation_id, "details": payload}
        if evidence:
            ev.update(evidence)
        return [{"type": "event", "event": event}, {"type": "evidence", "evidence": ev}]

    def create(self, call: Call, uid: str, doc: dict, event_type: str, payload: dict | None = None, evidence: dict | None = None) -> int:
        try:
            v = self.store.save(call.ctx, self.kind, uid, 0, doc, self._outbox(call, uid, 1, event_type, payload or {}, evidence))
        except StoreConflict:
            raise AlreadyExists(f"{self.kind} {uid} already exists") from None
        self._written(call)
        return v

    def update(self, call: Call, uid: str, version: int, doc: dict, event_type: str, payload: dict | None = None, evidence: dict | None = None) -> int:
        try:
            v = self.store.save(call.ctx, self.kind, uid, version, doc, self._outbox(call, uid, version + 1, event_type, payload or {}, evidence))
        except StoreConflict:
            raise ConflictVersion(f"{self.kind} {uid} changed concurrently; reload and retry") from None
        self._written(call)
        return v

    def transition(self, call: Call, uid: str, machine: StateMachine, event: str, event_type: str,
                   mutate=None, payload: dict | None = None, evidence: dict | None = None) -> dict:
        """Load, apply a state-machine transition (and optional field changes), save atomically."""
        for _ in range(5):
            doc, version = self.get(call, uid)
            doc["state"] = machine.next(doc["state"], event)
            if mutate:
                mutate(doc)
            try:
                self.update(call, uid, version, doc, event_type, payload, evidence)
                return doc
            except ConflictVersion:
                continue
        raise ConflictVersion(f"{self.kind} {uid}: too much contention")


class Generation:
    """A per-tenant change counter kept in the aggregate store, so every process sees it. Writers bump it after a
    change; readers compare it to decide whether a cached derivation (such as the compiled policy bundle) is current."""

    def __init__(self, store, name: str, clock):
        self.repo = Repository(store, "generation", clock)
        self.name = name

    def current(self, call: Call) -> int:
        try:
            return self.repo.get(call, self.name)[0]["gen"]
        except NotFound:
            return 0

    def bump(self, call: Call) -> None:
        sys_call = Call(ctx=call.ctx, actor=call.actor, correlation_id=call.correlation_id)
        for _ in range(10):
            try:
                doc, v = self.repo.get(sys_call, self.name)
                self.repo.store.save(call.ctx, "generation", self.name, v, {**doc, "gen": doc["gen"] + 1}, [])
                return
            except NotFound:
                try:
                    self.repo.store.save(call.ctx, "generation", self.name, 0, {"uid": self.name, "gen": 1}, [])
                    return
                except StoreConflict:
                    continue
            except StoreConflict:
                continue
