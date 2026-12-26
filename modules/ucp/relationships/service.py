"""Relationships (architecture §05.11, §10): typed edges such as REPORTS_TO, held in the aggregate store
as the system of record and mirrored to the GraphStore contract for path checks with consistency tokens."""
from __future__ import annotations

from ucp_contracts import Edge

from ..core.store import Call, Repository, StateMachine
from ..core.util import new_uid

REL_SM = StateMachine("Relationship", {("ACTIVE", "end"): "ENDED"})
TYPES = {"REPORTS_TO", "MEMBER_OF", "DELEGATE_OF", "GUARDIAN_OF", "FAMILY_OF", "ATTORNEY_FOR", "STEWARD_OF", "SUCCESSOR_OF"}


class RelationshipService:
    def __init__(self, store, graph, clock):
        self.graph = graph
        self.clock = clock
        self.rels = Repository(store, "relationship", clock)
        self._tokens: dict = {}

    def add(self, call: Call, rtype: str, src: str, dst: str, verified_by: str) -> str:
        if rtype not in TYPES:
            raise ValueError(f"unsupported relationship type {rtype}")
        uid = new_uid("relationship", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        self.rels.create(call, uid, {"uid": uid, "type": rtype, "src": src, "dst": dst, "state": "ACTIVE", "verified_by": verified_by},
                         "relationship.activated", {"relationship_ref": uid, "type": rtype, "source_ref": src, "target_ref": dst})
        self._tokens[(call.ctx.tenant, call.ctx.sovereign)] = self.graph.upsert_edge(call.ctx, Edge(uid, rtype, src, dst))
        return uid

    def end(self, call: Call, uid: str) -> None:
        self.rels.transition(call, uid, REL_SM, "end", "relationship.ended", payload={"relationship_ref": uid})
        self._tokens[(call.ctx.tenant, call.ctx.sovereign)] = self.graph.remove_edge(call.ctx, uid)

    def outgoing(self, call: Call, src: str, rtype: str) -> list[dict]:
        out = []
        for uid in self.rels.find(call, "src", src):
            d = self.rels.get(call, uid)[0]
            if d["type"] == rtype and d["state"] == "ACTIVE":
                out.append(d)
        return out

    def set_manager(self, call: Call, employee: str, manager: str | None) -> None:
        for d in self.outgoing(call, employee, "REPORTS_TO"):
            if d["dst"] != manager:
                self.end(call, d["uid"])
        if manager and not any(d["dst"] == manager for d in self.outgoing(call, employee, "REPORTS_TO")):
            self.add(call, "REPORTS_TO", employee, manager, "HR_AUTHORITATIVE")

    def manager_of(self, call: Call, employee: str) -> str | None:
        rels = self.outgoing(call, employee, "REPORTS_TO")
        return rels[0]["dst"] if rels else None

    def reports_to(self, call: Call, employee: str, manager: str) -> bool:
        """Consistency-token read: always reflects every relationship write made through this service."""
        token = self._tokens.get((call.ctx.tenant, call.ctx.sovereign))
        result, _ = self.graph.check(call.ctx, employee, {"REPORTS_TO"}, manager, 1, token=token)
        return result is True

    def edges_for(self, call: Call, principals: list[str]) -> list[dict]:
        out = []
        for p in principals:
            for uid in self.rels.find(call, "src", p):
                d = self.rels.get(call, uid)[0]
                if d["state"] == "ACTIVE":
                    out.append({"type": d["type"], "from": d["src"], "to": d["dst"], "attrs": {}})
        return out
