"""Households (architecture §24.4.2 Relationship Service: household manager; §05.11, §10).

A household groups people who share an account relationship (a family plan, a home, a dependant arrangement):
- It has one head. Members are HEAD, ADULT, MINOR or DEPENDANT, each a MEMBER_OF edge to the household.
- Every minor and dependant has at least one guardian among the household's adults, recorded as a GUARDIAN_OF edge.
  Removing the last guardian of a minor is refused; removing a member ends their edges.
- Changes are made by the head (or an administrator acting through the API's authorization); the head cannot remove
  themselves while others remain, and passing headship is explicit.
- `may_act_for` answers the question decisions ask: is the actor a guardian of the subject? It reads the graph with the
  service's consistency token, so a guardian removed a moment ago is never answered from a stale view.
"""
from __future__ import annotations

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository
from ..core.util import new_uid

ROLES = ("HEAD", "ADULT", "MINOR", "DEPENDANT")
CARED_FOR = ("MINOR", "DEPENDANT")


class HouseholdService:
    def __init__(self, store, identity, relationships, clock):
        self.identity, self.relationships, self.clock = identity, relationships, clock
        self.households = Repository(store, "household", clock)

    def create(self, call: Call, name: str, head: str) -> dict:
        if not name or len(name) > 100:
            raise InvalidRequest("name is required")
        if self.identity.get(call, head)["state"] != "ACTIVE":
            raise GuardFailed("the head must be an active principal")
        uid = new_uid("household", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        edge = self.relationships.add(call, "MEMBER_OF", head, uid, "HOUSEHOLD")
        doc = {"uid": uid, "name": name, "head": head, "members": [{"principal": head, "role": "HEAD", "edge": edge, "guardians": []}],
               "state": "ACTIVE"}
        self.households.create(call, uid, doc, "household.created", {"household_ref": uid, "head_ref": head},
                               evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid, head]})
        return doc

    def get(self, call: Call, uid: str) -> dict:
        return self.households.get(call, uid)[0]

    def _member(self, doc: dict, principal: str) -> dict | None:
        return next((m for m in doc["members"] if m["principal"] == principal), None)

    def _require_head(self, call: Call, doc: dict, admin: bool) -> None:
        if not admin and call.actor != doc["head"]:
            raise GuardFailed("only the head of the household can change it")

    def add_member(self, call: Call, uid: str, principal: str, role: str, guardians: list[str] | None = None, admin: bool = False) -> dict:
        doc, v = self.households.get(call, uid)
        self._require_head(call, doc, admin)
        if role not in ROLES or role == "HEAD":
            raise InvalidRequest("role must be ADULT, MINOR or DEPENDANT (headship is passed with transfer_head)")
        if self._member(doc, principal):
            raise GuardFailed("already a member")
        if self.identity.get(call, principal)["state"] != "ACTIVE":
            raise GuardFailed("members must be active principals")
        guardians = sorted(set(guardians or []))
        if role in CARED_FOR:
            if not guardians:
                raise InvalidRequest("minors and dependants need at least one guardian")
            for g in guardians:
                m = self._member(doc, g)
                if m is None or m["role"] not in ("HEAD", "ADULT"):
                    raise GuardFailed(f"guardian {g} must be an adult member of the household")
        elif guardians:
            raise InvalidRequest("only minors and dependants have guardians")
        edge = self.relationships.add(call, "MEMBER_OF", principal, uid, "HOUSEHOLD")
        g_edges = [{"guardian": g, "edge": self.relationships.add(call, "GUARDIAN_OF", g, principal, "HOUSEHOLD_HEAD")} for g in guardians]
        doc["members"].append({"principal": principal, "role": role, "edge": edge, "guardians": g_edges})
        self.households.update(call, uid, v, doc, "household.member_added", {"household_ref": uid, "member_ref": principal, "role": role},
                               evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid, principal]})
        return doc

    def remove_member(self, call: Call, uid: str, principal: str, admin: bool = False) -> dict:
        doc, v = self.households.get(call, uid)
        self._require_head(call, doc, admin)
        m = self._member(doc, principal)
        if m is None:
            raise NotFound("not a member")
        if m["role"] == "HEAD":
            raise GuardFailed("pass headship to another adult before the head leaves")
        for other in doc["members"]:
            if other["role"] in CARED_FOR and other["principal"] != principal:
                left = [g for g in other["guardians"] if g["guardian"] != principal]
                if not left:
                    raise GuardFailed(f"{principal} is the only guardian of {other['principal']}")
        for other in doc["members"]:
            keep = []
            for g in other["guardians"]:
                if g["guardian"] == principal:
                    self.relationships.end(call, g["edge"])
                else:
                    keep.append(g)
            other["guardians"] = keep
        for g in m["guardians"]:
            self.relationships.end(call, g["edge"])
        self.relationships.end(call, m["edge"])
        doc["members"] = [x for x in doc["members"] if x["principal"] != principal]
        self.households.update(call, uid, v, doc, "household.member_removed", {"household_ref": uid, "member_ref": principal},
                               evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid, principal]})
        return doc

    def transfer_head(self, call: Call, uid: str, new_head: str, admin: bool = False) -> dict:
        doc, v = self.households.get(call, uid)
        self._require_head(call, doc, admin)
        m = self._member(doc, new_head)
        if m is None or m["role"] != "ADULT":
            raise GuardFailed("headship passes to an adult member")
        for x in doc["members"]:
            if x["principal"] == doc["head"]:
                x["role"] = "ADULT"
        m["role"] = "HEAD"
        old = doc["head"]
        doc["head"] = new_head
        self.households.update(call, uid, v, doc, "household.head_changed", {"household_ref": uid, "from_ref": old, "to_ref": new_head},
                               evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid, old, new_head]})
        return doc

    def may_act_for(self, call: Call, actor: str, subject: str) -> bool:
        token = self.relationships._tokens.get((call.ctx.tenant, call.ctx.sovereign))
        result, _ = self.relationships.graph.check(call.ctx, actor, {"GUARDIAN_OF"}, subject, 1, token=token)
        return result is True

    def of(self, call: Call, principal: str) -> list[dict]:
        out = []
        for r in self.relationships.outgoing(call, principal, "MEMBER_OF"):
            try:
                out.append(self.households.get(call, r["dst"])[0])
            except NotFound:
                continue
        return out
