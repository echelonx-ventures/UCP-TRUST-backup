"""Privileged access (architecture §24.4.2 Governance Service: PAM broker and break-glass vault; §19.4; LAW 10).

Just-in-time elevation
- A privileged role (risk HIGH or CRITICAL) gets an elevation policy: who may ask for it, for how long at most, and how
  many approvals it needs. Nobody holds such a role standing; they ask for it for minutes or hours.
- The requester cannot approve their own request, an approver approves once, and segregation of duties is checked
  before anyone is asked. On the last approval the IGA authority issues a role assignment that expires by itself, so
  nothing has to remember to take it away. Every elevated session carries the RECORD_SESSION obligation.
- Ending early revokes the grant; `expire_due` closes elevations whose grant has lapsed.

Break-glass
- An emergency profile names the roles it opens, its custodians and a quorum (at least two). Any active person can ask
  for it, citing an incident; it opens only when `quorum` custodians other than the requester approve.
- Opening assigns the roles to the requester (segregation of duties is waived and the waiver recorded) for a bounded
  time, notifies every custodian, and writes BREAK_GLASS evidence. When it ends or lapses it waits for a review by
  someone who neither used it nor approved it; reviews are due within 72 hours and overdue ones are reported.
"""
from __future__ import annotations

from ..core.errors import GuardFailed, InvalidRequest, NotFound, SodViolation
from ..core.store import Call, Repository, StateMachine
from ..core.util import HOUR, new_uid

MINUTE = 60_000_000_000
ELEVATION_SM = StateMachine("Elevation", {
    ("PENDING", "approve_step"): "PENDING", ("PENDING", "approve"): "ACTIVE", ("PENDING", "reject"): "REJECTED",
    ("PENDING", "cancel"): "CANCELLED", ("ACTIVE", "end"): "ENDED", ("ACTIVE", "expire"): "EXPIRED",
})
BREAK_GLASS_SM = StateMachine("BreakGlass", {
    ("REQUESTED", "approve_step"): "REQUESTED", ("REQUESTED", "open"): "ACTIVE", ("REQUESTED", "cancel"): "CANCELLED",
    ("ACTIVE", "end"): "PENDING_REVIEW", ("ACTIVE", "expire"): "PENDING_REVIEW", ("PENDING_REVIEW", "review"): "CLOSED",
})
MAX_ELEVATION_MINUTES = 8 * 60
MAX_BREAK_GLASS_MINUTES = 4 * 60
REVIEW_WITHIN = 72 * HOUR


class PrivilegedAccessService:
    def __init__(self, store, identity, entitlements, authority, notifications, clock, system):
        self.identity = identity
        self.entitlements = entitlements
        self.authority = authority
        self.notifications = notifications
        self.clock = clock
        self.system = system
        self.policies = Repository(store, "elevation_policy", clock)
        self.elevations = Repository(store, "elevation", clock)
        self.profiles = Repository(store, "break_glass_profile", clock)
        self.activations = Repository(store, "break_glass", clock)
        self.security_observers: list = []     # fn({ctx, action, severity, outcome, …}): the SIEM exporter subscribes

    def _security(self, call: Call, action: str, severity: str, outcome: str, **details) -> None:
        for fn in self.security_observers:
            fn({"ctx": call.ctx, "action": action, "severity": severity, "outcome": outcome, **details})

    def _iga(self, call: Call) -> tuple[Call, str]:
        s = self.system(call.ctx)
        return Call(ctx=call.ctx, actor=s["iga_principal"], correlation_id=call.correlation_id), s["iga_grant"]

    def _scope(self, call: Call, scope: str | None) -> str:
        return scope or self.system(call.ctx)["root_scope"]

    # ---- just-in-time elevation ----------------------------------------------------------------------------
    def set_policy(self, call: Call, role: str, eligible: list[str], max_minutes: int = 60, approvals: int = 1) -> dict:
        r = self.entitlements.role(call, role)
        if r["risk_rating"] not in ("HIGH", "CRITICAL"):
            raise InvalidRequest("just-in-time elevation is for privileged roles (risk HIGH or CRITICAL)")
        if not isinstance(eligible, list) or not eligible:
            raise InvalidRequest("eligible must list at least one principal")
        for p in eligible:
            self.identity.get(call, p)
        if not 5 <= int(max_minutes) <= MAX_ELEVATION_MINUTES:
            raise InvalidRequest(f"max_minutes must be 5–{MAX_ELEVATION_MINUTES}")
        if not 1 <= int(approvals) <= 3:
            raise InvalidRequest("approvals must be 1–3")
        doc = {"role": role, "eligible": sorted(set(eligible)), "max_minutes": int(max_minutes), "approvals": int(approvals),
               "state": "ACTIVE", "set_by": call.actor}
        try:
            _, v = self.policies.get(call, role)
            self.policies.update(call, role, v, doc, "pam.policy.changed", {"role": role}, evidence={"evidence_class": "GOVERNANCE"})
        except NotFound:
            self.policies.create(call, role, doc, "pam.policy.defined", {"role": role}, evidence={"evidence_class": "GOVERNANCE"})
        return doc

    def request_elevation(self, call: Call, role: str, minutes: int, justification: str, scope: str | None = None,
                          ticket: str | None = None) -> dict:
        try:
            pol = self.policies.get(call, role)[0]
        except NotFound:
            raise GuardFailed(f"role {role} has no elevation policy") from None
        if call.actor not in pol["eligible"]:
            raise GuardFailed("you are not eligible to elevate to this role")
        if not justification or len(justification) < 10:
            raise InvalidRequest("a justification of at least 10 characters is required")
        if not 1 <= int(minutes) <= pol["max_minutes"]:
            raise InvalidRequest(f"minutes must be 1–{pol['max_minutes']} for this role")
        scope = self._scope(call, scope)
        if any(r["role"] == role and r["scope"] == scope for r in self.entitlements.effective_roles(call, call.actor)):
            raise GuardFailed("you already hold this role")
        conflicts = self.entitlements.sod_violations(call, call.actor, role)
        if conflicts:
            raise SodViolation("elevation would violate segregation of duties", violations=conflicts)
        now = self.clock.now()
        uid = new_uid("elevation", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "principal": call.actor, "role": role, "scope": scope, "minutes": int(minutes), "justification": justification,
               "ticket": ticket, "approvals_needed": pol["approvals"], "approvals": [], "state": "PENDING", "requested_at": now,
               "grant": None, "expires_at": None, "obligations": ["RECORD_SESSION"]}
        self.elevations.create(call, uid, doc, "pam.elevation.requested", {"elevation_ref": uid, "role": role, "minutes": int(minutes)},
                               evidence={"evidence_class": "PRIVILEGED", "subject_refs": [uid, call.actor]})
        return doc

    def approve_elevation(self, call: Call, uid: str) -> dict:
        doc = self.elevations.get(call, uid)[0]
        if doc["state"] != "PENDING":
            raise GuardFailed(f"elevation is {doc['state']}")
        if call.actor == doc["principal"]:
            raise GuardFailed("you cannot approve your own elevation (LAW 10)")
        if any(a["approver"] == call.actor for a in doc["approvals"]):
            raise GuardFailed("you have already approved this elevation")
        approval = {"approver": call.actor, "at": self.clock.now()}
        last = len(doc["approvals"]) + 1 >= doc["approvals_needed"]
        if not last:
            return self.elevations.transition(call, uid, ELEVATION_SM, "approve_step", "pam.elevation.step_approved",
                                              mutate=lambda d: d["approvals"].append(approval), payload={"elevation_ref": uid})
        iga, iga_grant = self._iga(call)
        until = self.clock.now() + doc["minutes"] * MINUTE
        grant = self.entitlements.assign(iga, iga_grant, doc["principal"], doc["role"], doc["scope"], valid_until=until, source="JIT",
                                         justification=f"elevation {uid}: {doc['justification']}",
                                         approvals=[*doc["approvals"], approval])

        def opened(d):
            d["approvals"].append(approval)
            d.update(grant=grant, expires_at=until, opened_at=self.clock.now())
        out = self.elevations.transition(call, uid, ELEVATION_SM, "approve", "pam.elevation.opened", mutate=opened,
                                         payload={"elevation_ref": uid, "grant_ref": grant, "expires_at": until},
                                         evidence={"evidence_class": "PRIVILEGED", "subject_refs": [uid, doc["principal"], grant]})
        self._security(call, "pam.elevation.opened", "HIGH", "GRANTED", role=doc["role"], minutes=doc["minutes"])
        return out

    def reject_elevation(self, call: Call, uid: str, reason: str) -> dict:
        doc = self.elevations.get(call, uid)[0]
        if call.actor == doc["principal"]:
            return self.elevations.transition(call, uid, ELEVATION_SM, "cancel", "pam.elevation.cancelled", payload={"elevation_ref": uid})
        return self.elevations.transition(call, uid, ELEVATION_SM, "reject", "pam.elevation.rejected",
                                          mutate=lambda d: d.update(rejected_by=call.actor, reason=reason),
                                          payload={"elevation_ref": uid, "reason": reason})

    def end_elevation(self, call: Call, uid: str, reason: str = "ENDED_BY_USER") -> dict:
        doc = self.elevations.get(call, uid)[0]
        if doc["state"] != "ACTIVE":
            raise GuardFailed(f"elevation is {doc['state']}")
        iga, _ = self._iga(call)
        self.authority.revoke(iga, doc["grant"], f"ELEVATION_{reason}")
        return self.elevations.transition(call, uid, ELEVATION_SM, "end", "pam.elevation.ended",
                                          mutate=lambda d: d.update(ended_at=self.clock.now(), ended_by=call.actor),
                                          payload={"elevation_ref": uid, "reason": reason},
                                          evidence={"evidence_class": "PRIVILEGED", "subject_refs": [uid, doc["principal"]]})

    def get_elevation(self, call: Call, uid: str) -> dict:
        return self.elevations.get(call, uid)[0]

    def elevations_in(self, call: Call, state: str) -> list[dict]:
        return [self.elevations.get(call, u)[0] for u in self.elevations.find(call, "state", state)]

    # ---- break-glass --------------------------------------------------------------------------------------
    def define_break_glass(self, call: Call, name: str, roles: list[dict], custodians: list[str], quorum: int = 2,
                           max_minutes: int = 60) -> dict:
        if not name or len(name) > 64:
            raise InvalidRequest("name is required (at most 64 characters)")
        if not isinstance(roles, list) or not roles or not all(isinstance(r, dict) and r.get("role") for r in roles):
            raise InvalidRequest("roles must be a list of {role, scope?}")
        roles = [{"role": r["role"], "scope": self._scope(call, r.get("scope"))} for r in roles]
        for r in roles:
            self.entitlements.role(call, r["role"])
        custodians = sorted(set(custodians or []))
        if int(quorum) < 2:
            raise InvalidRequest("break-glass needs a quorum of at least two custodians")
        if len(custodians) < int(quorum):
            raise InvalidRequest("there must be at least as many custodians as the quorum")
        for c in custodians:
            if self.identity.get(call, c)["state"] != "ACTIVE":
                raise GuardFailed(f"custodian {c} is not active")
        if not 5 <= int(max_minutes) <= MAX_BREAK_GLASS_MINUTES:
            raise InvalidRequest(f"max_minutes must be 5–{MAX_BREAK_GLASS_MINUTES}")
        doc = {"name": name, "roles": roles, "custodians": custodians, "quorum": int(quorum), "max_minutes": int(max_minutes),
               "state": "ACTIVE", "defined_by": call.actor}
        self.profiles.create(call, name, doc, "break_glass.profile.defined", {"profile": name, "quorum": int(quorum)},
                             evidence={"evidence_class": "GOVERNANCE"})
        return doc

    def request_break_glass(self, call: Call, name: str, reason: str, incident_ref: str) -> dict:
        p = self.profiles.get(call, name)[0]
        if not reason or not incident_ref:
            raise InvalidRequest("a reason and an incident reference are required")
        if self.identity.get(call, call.actor)["state"] != "ACTIVE":
            raise GuardFailed("only active principals can request break-glass access")
        now = self.clock.now()
        uid = new_uid("break_glass", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "profile": name, "requester": call.actor, "reason": reason, "incident_ref": incident_ref, "approvals": [],
               "quorum": p["quorum"], "state": "REQUESTED", "requested_at": now, "grants": [], "expires_at": None, "review": None}
        self.activations.create(call, uid, doc, "break_glass.requested", {"activation_ref": uid, "profile": name, "incident_ref": incident_ref},
                                evidence={"evidence_class": "BREAK_GLASS", "subject_refs": [uid, call.actor]})
        return doc

    def approve_break_glass(self, call: Call, uid: str) -> dict:
        doc = self.activations.get(call, uid)[0]
        p = self.profiles.get(call, doc["profile"])[0]
        if doc["state"] != "REQUESTED":
            raise GuardFailed(f"activation is {doc['state']}")
        if call.actor not in p["custodians"]:
            raise GuardFailed("only a custodian of this profile can approve")
        if call.actor == doc["requester"]:
            raise GuardFailed("the requester cannot approve their own break-glass access (LAW 10)")
        if any(a["approver"] == call.actor for a in doc["approvals"]):
            raise GuardFailed("you have already approved this activation")
        approval = {"approver": call.actor, "at": self.clock.now()}
        if len(doc["approvals"]) + 1 < doc["quorum"]:
            return self.activations.transition(call, uid, BREAK_GLASS_SM, "approve_step", "break_glass.approved",
                                               mutate=lambda d: d["approvals"].append(approval),
                                               payload={"activation_ref": uid, "approver_ref": call.actor},
                                               evidence={"evidence_class": "BREAK_GLASS", "subject_refs": [uid]})
        iga, iga_grant = self._iga(call)
        until = self.clock.now() + p["max_minutes"] * MINUTE
        grants, held = [], {(r["role"], r["scope"]) for r in self.entitlements.effective_roles(call, doc["requester"])}
        for r in p["roles"]:
            if (r["role"], r["scope"]) in held:
                continue
            grants.append(self.entitlements.assign(iga, iga_grant, doc["requester"], r["role"], r["scope"], valid_until=until,
                                                   source="BREAK_GLASS", justification=f"break-glass {uid}: {doc['reason']}",
                                                   approvals=[*doc["approvals"], approval], sod_exception=f"break-glass:{uid}"))

        def opened(d):
            d["approvals"].append(approval)
            d.update(grants=grants, expires_at=until, opened_at=self.clock.now())
        out = self.activations.transition(call, uid, BREAK_GLASS_SM, "open", "break_glass.opened", mutate=opened,
                                          payload={"activation_ref": uid, "requester_ref": doc["requester"], "roles": [r["role"] for r in p["roles"]],
                                                   "expires_at": until, "incident_ref": doc["incident_ref"]},
                                          evidence={"evidence_class": "BREAK_GLASS", "subject_refs": [uid, doc["requester"], *grants]})
        who = self.identity.get(call, doc["requester"])["display_name"]
        for c in p["custodians"]:
            try:
                self.notifications.notify(call, c, "break_glass_opened", {"profile": doc["profile"], "who": who, "incident": doc["incident_ref"]},
                                          idempotency_key=f"{uid}:{c}")
            except Exception:  # noqa: BLE001 — a custodian without a verified endpoint must not block an emergency
                pass
        self._security(call, "break_glass.opened", "CRITICAL", "GRANTED", profile=doc["profile"],
                       roles=[r["role"] for r in p["roles"]], minutes=p["max_minutes"])
        return out

    def end_break_glass(self, call: Call, uid: str) -> dict:
        doc = self.activations.get(call, uid)[0]
        p = self.profiles.get(call, doc["profile"])[0]
        if doc["state"] != "ACTIVE":
            raise GuardFailed(f"activation is {doc['state']}")
        if call.actor not in (doc["requester"], *p["custodians"]):
            raise GuardFailed("only the requester or a custodian can end break-glass access")
        return self._close_window(call, doc, "end", f"ended by {call.actor}")

    def _close_window(self, call: Call, doc: dict, event: str, why: str) -> dict:
        iga, _ = self._iga(call)
        for g in doc["grants"]:
            self.authority.revoke(iga, g, "BREAK_GLASS_CLOSED")
        due = self.clock.now() + REVIEW_WITHIN
        return self.activations.transition(call, doc["uid"], BREAK_GLASS_SM, event, "break_glass.closed",
                                           mutate=lambda d: d.update(closed_at=self.clock.now(), closed_reason=why, review_due=due),
                                           payload={"activation_ref": doc["uid"], "review_due": due},
                                           evidence={"evidence_class": "BREAK_GLASS", "subject_refs": [doc["uid"], doc["requester"]]})

    def review_break_glass(self, call: Call, uid: str, outcome: str, findings: str) -> dict:
        doc = self.activations.get(call, uid)[0]
        if doc["state"] != "PENDING_REVIEW":
            raise GuardFailed(f"activation is {doc['state']}; only closed activations are reviewed")
        if outcome not in ("APPROPRIATE", "INAPPROPRIATE"):
            raise InvalidRequest("outcome must be APPROPRIATE or INAPPROPRIATE")
        if not findings:
            raise InvalidRequest("findings are required")
        if call.actor == doc["requester"] or any(a["approver"] == call.actor for a in doc["approvals"]):
            raise GuardFailed("the reviewer must not have used or approved this access")
        review = {"reviewer": call.actor, "outcome": outcome, "findings": findings, "at": self.clock.now()}
        return self.activations.transition(call, uid, BREAK_GLASS_SM, "review", "break_glass.reviewed", mutate=lambda d: d.update(review=review),
                                           payload={"activation_ref": uid, "outcome": outcome},
                                           evidence={"evidence_class": "BREAK_GLASS", "subject_refs": [uid, doc["requester"]]})

    def get_break_glass(self, call: Call, uid: str) -> dict:
        return self.activations.get(call, uid)[0]

    def activations_in(self, call: Call, state: str) -> list[dict]:
        return [self.activations.get(call, u)[0] for u in self.activations.find(call, "state", state)]

    def overdue_reviews(self, call: Call) -> list[dict]:
        now = self.clock.now()
        return [d for d in self.activations_in(call, "PENDING_REVIEW") if d["review_due"] < now]

    # ---- housekeeping (scheduled job) ---------------------------------------------------------------------------
    def expire_due(self, call: Call) -> dict:
        now, n_elev, n_bg = self.clock.now(), 0, 0
        for d in self.elevations_in(call, "ACTIVE"):
            if d["expires_at"] <= now:
                self.elevations.transition(call, d["uid"], ELEVATION_SM, "expire", "pam.elevation.expired", payload={"elevation_ref": d["uid"]})
                n_elev += 1
        for d in self.activations_in(call, "ACTIVE"):
            if d["expires_at"] <= now:
                self._close_window(call, d, "expire", "time limit reached")
                n_bg += 1
        return {"elevations_expired": n_elev, "break_glass_closed": n_bg}
