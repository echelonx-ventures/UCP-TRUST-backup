"""Who administers an organization (architecture §02.3, §05.6; LAW 10): making someone an administrator and removing one.

- Both need two people: one administrator proposes, another one who is not the person concerned approves.
- An administrator's authority comes from the organization itself (its root of authority), not from the colleague who proposed
  them, so it does not disappear when that colleague leaves.
- At least MIN_ADMINS administrators remain: with one, a lost phone would lock the organization out.
- Roles the removed administrator had given to other people stay with those people: they are issued again by the organization
  before the administrator's grant, and with it everything under it, is revoked. Administrative rights they had passed on end.
"""
from __future__ import annotations

from ..core.errors import GuardFailed, IllegalTransition, InvalidRequest
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import new_uid

MIN_ADMINS = 2
CHANGE_SM = StateMachine("AdministratorChange", {("PENDING_APPROVAL", "approve"): "DONE", ("PENDING_APPROVAL", "reject"): "REJECTED",
                                                 ("DONE", "undo"): "PENDING_APPROVAL"})


class AdministratorService:
    def __init__(self, store, identity, authority, tenancy, clock, system):
        self.identity, self.authority, self.tenancy, self.clock, self.system = identity, authority, tenancy, clock, system
        self.changes = Repository(store, "administrator_change", clock)

    def _full(self, call: Call, uid: str) -> list[dict]:
        root = self.system(call.ctx)["root_scope"]
        return [g for g in self.authority.grants_of(call, uid, "ADMIN_AUTHORITY") if "ucp:*" in g["payload"]["actions"] and g["scope"] == root]

    def list(self, call: Call) -> list[dict]:
        """People with administrative authority: all of it, or parts passed on to them."""
        holders = {self.authority.grants.get(call, u)[0]["grantee"] for u in self.authority.grants.find(call, "grant_type", "ADMIN_AUTHORITY")}
        out = []
        for uid in sorted(holders):
            p = self.identity.get(call, uid)
            grants = self.authority.grants_of(call, uid, "ADMIN_AUTHORITY") if p["principal_type"].startswith("PRN.HUM.") else []
            if grants:
                full = self._full(call, uid)
                out.append({"principal": uid, "name": p["display_name"], "email": next((i["value"] for i in p["identifiers"] if i["namespace"] == "EMAIL"), None),
                            "state": p["state"], "full": bool(full), "actions": sorted({a for g in grants for a in g["payload"]["actions"]}),
                            "since": min(g["issued_at"] for g in full or grants)})
        return out

    def _check(self, call: Call, principal: str, make: bool) -> dict:
        p = self.identity.get(call, principal)
        if make:
            if not p["principal_type"].startswith("PRN.HUM.WRK."):
                raise GuardFailed("only people who work in the organization can be administrators; invite them first")
            if p["state"] != "ACTIVE":
                raise GuardFailed(f"the account is {p['state'].lower()}")
            if self._full(call, principal):
                raise GuardFailed("this person is an administrator already")
        else:
            now = {a["principal"] for a in self.list(call)}
            if principal not in now:
                raise GuardFailed("this person is not an administrator")
            left = [a for a in self.list(call) if a["full"] and a["principal"] != principal and a["state"] in ("ACTIVE", "LOCKED")]
            if len(left) < MIN_ADMINS:
                raise GuardFailed(f"at least {MIN_ADMINS} administrators must remain; add another one first")
        return p

    def propose(self, call: Call, principal: str, make: bool, reason: str) -> dict:
        if not reason:
            raise InvalidRequest("a reason is required")
        p = self._check(call, principal, make)
        if any(d["principal"] == principal for d in self.pending(call)):
            raise GuardFailed("a change for this person is already waiting for approval")
        uid = new_uid("administrator_change", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "principal": principal, "name": p["display_name"], "make": make, "reason": reason, "requested_by": call.actor,
               "requested_at": self.clock.now(), "approved_by": None, "state": "PENDING_APPROVAL"}
        self.changes.create(call, uid, doc, "governance.administrator_change.requested", {"change_ref": uid, "principal_ref": principal, "make": make},
                            evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid, principal]})
        return doc

    def pending(self, call: Call) -> list[dict]:
        return [self.changes.get(call, u)[0] for u in self.changes.find(call, "state", "PENDING_APPROVAL")]

    def approve(self, call: Call, uid: str) -> dict:
        d, _ = self.changes.get(call, uid)
        if d["state"] != "PENDING_APPROVAL":
            raise IllegalTransition(f"the change is {d['state']}")
        if call.actor in (d["requested_by"], d["principal"]):
            raise GuardFailed("this needs another administrator, who is not the person concerned")
        self._check(call, d["principal"], d["make"])
        payload = {"change_ref": uid, "principal_ref": d["principal"], "make": d["make"]}
        out = self.changes.transition(call, uid, CHANGE_SM, "approve", "governance.administrator_change.approved",          # one winner
                                      mutate=lambda x: x.update(approved_by=call.actor), payload=payload,
                                      evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid, d["principal"]]})
        try:
            (self._make if d["make"] else self._remove)(call, d)
        except Exception:
            self.changes.transition(call, uid, CHANGE_SM, "undo", "governance.administrator_change.failed", mutate=lambda x: x.update(approved_by=None), payload=payload)
            raise
        return out

    def reject(self, call: Call, uid: str) -> dict:
        return self.changes.transition(call, uid, CHANGE_SM, "reject", "governance.administrator_change.rejected",
                                       mutate=lambda x: x.update(rejected_by=call.actor), payload={"change_ref": uid})

    def _root_admins(self, ctx, change) -> None:
        self.tenancy.annotate(ctx.sovereign, ctx.tenant, lambda t: {"root_admins": change(t.get("root_admins", []))})

    def _make(self, call: Call, d: dict) -> None:
        s, sc = self.system(call.ctx), system_call(call.ctx, "administration")
        self.authority.issue(sc, s["root"], d["principal"], "ADMIN_AUTHORITY", {"actions": ["ucp:*"]}, s["root_scope"], redelegable=True, max_depth=2,
                             justification=d["reason"], approvals=[d["requested_by"], call.actor])
        self._root_admins(call.ctx, lambda a: a + [d["principal"]] if d["principal"] not in a else a)

    def _under(self, call: Call, grant: str) -> list[dict]:
        out = []
        for u in self.authority.grants.find(call, "parent", grant):
            g = self.authority.grants.get(call, u)[0]
            if g["state"] == "ACTIVE":
                out += [g] if g["grant_type"] == "ROLE_ASSIGNMENT" else self._under(call, u)
        return out

    def _remove(self, call: Call, d: dict) -> None:
        s, sc, now = self.system(call.ctx), system_call(call.ctx, "administration"), self.clock.now()
        self._root_admins(call.ctx, lambda a: [x for x in a if x != d["principal"]])
        for g in self.authority.grants_of(call, d["principal"], "ADMIN_AUTHORITY", valid_only=False):
            if g["state"] not in ("ACTIVE", "SUSPENDED"):
                continue
            for r in self._under(call, g["uid"]):
                if self.identity.get(call, r["grantee"])["state"] == "ACTIVE" and (r["valid_until"] is None or r["valid_until"] > now):
                    self.authority.issue(sc, s["root"], r["grantee"], "ROLE_ASSIGNMENT", r["payload"], r["scope"], valid_until=r["valid_until"],
                                         justification=r["justification"], source=r["source"], approvals=r["approvals"])
            self.authority.revoke(sc, g["uid"], "ADMINISTRATOR_REMOVED")
