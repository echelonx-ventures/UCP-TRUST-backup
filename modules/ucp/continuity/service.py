"""Business continuity for identity-critical roles (architecture §05.38).

ContinuityPlan: DRAFT → ACTIVE (approved by someone other than its author) → RETIRED.
- Every critical role has min_coverage ≥ 2 (no single point of failure) and an ordered successor list.
- `assess` counts the active holders of each critical role; a gap raises `continuity.coverage_gap` and tells the
  plan owner. Nobody is counted twice and suspended or locked holders do not count.
- `activate` covers an absence: it assigns the role to the first eligible successor (active, not the absent person,
  not already a holder, no segregation-of-duties conflict) for at most 30 days, through the IGA authority so it is
  revocable and expires by itself.
- Plans must be exercised: test_interval_days ≤ 365; `overdue_tests` lists plans past their next test.
"""
from __future__ import annotations

from ..core.errors import GuardFailed, InvalidRequest, NotFound, SodViolation
from ..core.store import Call, Repository, StateMachine
from ..core.util import DAY, new_uid

PLAN_SM = StateMachine("ContinuityPlan", {("DRAFT", "approve"): "ACTIVE", ("ACTIVE", "retire"): "RETIRED", ("ACTIVE", "update"): "ACTIVE"})
MAX_ACTIVATION_DAYS = 30


class ContinuityService:
    def __init__(self, store, identity, entitlements, authority, notifications, clock, system):
        self.identity, self.entitlements, self.authority, self.notifications = identity, entitlements, authority, notifications
        self.clock, self.system = clock, system
        self.plans = Repository(store, "continuity_plan", clock)

    def create(self, call: Call, name: str, owner: str, critical_roles: list[dict], test_interval_days: int = 365) -> dict:
        """critical_roles: [{role, scope?, min_coverage, successors: [principal, ...]}]."""
        if not critical_roles:
            raise InvalidRequest("a plan covers at least one critical role")
        if not 1 <= test_interval_days <= 365:
            raise InvalidRequest("plans are tested at least once a year")
        self.identity.get(call, owner)
        roles = []
        for r in critical_roles:
            self.entitlements.role(call, r["role"])
            need = int(r.get("min_coverage", 2))
            if need < 2:
                raise InvalidRequest(f"{r['role']}: min_coverage must be at least 2")
            succ = list(r.get("successors") or [])
            if not succ or len(set(succ)) != len(succ):
                raise InvalidRequest(f"{r['role']}: an ordered list of distinct successors is required")
            for s in succ:
                self.identity.get(call, s)
            roles.append({"role": r["role"], "scope": r.get("scope") or self.system(call.ctx)["root_scope"], "min_coverage": need,
                          "successors": succ})
        now = self.clock.now()
        uid = new_uid("continuity_plan", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "name": name, "owner": owner, "author": call.actor, "critical_roles": roles, "test_interval_days": test_interval_days,
               "last_tested_at": None, "next_test_due": now + test_interval_days * DAY, "activations": [], "last_assessment": None,
               "state": "DRAFT"}
        self.plans.create(call, uid, doc, "continuity.plan.created", {"plan_ref": uid, "roles": [r["role"] for r in roles]})
        return doc

    def approve(self, call: Call, uid: str) -> dict:
        d, _ = self.plans.get(call, uid)
        if call.actor == d["author"]:
            raise GuardFailed("a continuity plan is approved by someone other than its author")
        return self.plans.transition(call, uid, PLAN_SM, "approve", "continuity.plan.approved",
                                     mutate=lambda x: x.update(approved_by=call.actor), payload={"plan_ref": uid},
                                     evidence={"evidence_class": "COMPLIANCE", "subject_refs": [uid]})

    def get(self, call: Call, uid: str) -> dict:
        return self.plans.get(call, uid)[0]

    def holders(self, call: Call, role: str, scope: str) -> list[str]:
        out = set()
        for u in self.authority.grants.find(call, "grant_type", "ROLE_ASSIGNMENT"):
            g = self.authority.grants.get(call, u)[0]
            if g["payload"].get("role") != role or g["scope"] != scope or not self.authority.is_valid(call, g):
                continue
            try:
                if self.identity.get(call, g["grantee"])["state"] == "ACTIVE":
                    out.add(g["grantee"])
            except NotFound:
                continue
        return sorted(out)

    def assess(self, call: Call, uid: str) -> dict:
        d, _ = self.plans.get(call, uid)
        if d["state"] != "ACTIVE":
            raise GuardFailed("only an active plan is assessed")
        rows, gaps = [], []
        for r in d["critical_roles"]:
            h = self.holders(call, r["role"], r["scope"])
            row = {"role": r["role"], "scope": r["scope"], "have": len(h), "need": r["min_coverage"], "holders": h, "gap": len(h) < r["min_coverage"]}
            rows.append(row)
            if row["gap"]:
                gaps.append(row)
        result = {"assessed_at": self.clock.now(), "roles": rows, "gaps": len(gaps)}
        self.plans.transition(call, uid, PLAN_SM, "update", "continuity.coverage_gap" if gaps else "continuity.assessed",
                              mutate=lambda x: x.update(last_assessment=result),
                              payload={"plan_ref": uid, "gaps": [{"role": g["role"], "have": g["have"], "need": g["need"]} for g in gaps]})
        for g in gaps:
            self.notifications.notify(call, d["owner"], "continuity_gap", {"plan": d["name"], "role": g["role"], "have": g["have"], "need": g["need"]},
                                      idempotency_key=f"{uid}:{g['role']}:{result['assessed_at']}")
        return result

    def activate(self, call: Call, uid: str, role: str, absent: str, reason: str, days: int = 7) -> dict:
        d, _ = self.plans.get(call, uid)
        if d["state"] != "ACTIVE":
            raise GuardFailed("the plan is not active")
        if not reason:
            raise InvalidRequest("a reason is required")
        if not 1 <= days <= MAX_ACTIVATION_DAYS:
            raise InvalidRequest(f"cover lasts 1–{MAX_ACTIVATION_DAYS} days; longer absences go through access review")
        if call.actor == absent:
            raise GuardFailed("the absent person cannot activate their own cover")
        r = next((x for x in d["critical_roles"] if x["role"] == role), None)
        if r is None:
            raise NotFound(f"{role} is not a critical role in this plan")
        current = set(self.holders(call, role, r["scope"]))
        skipped = []
        sysinfo = self.system(call.ctx)
        iga = Call(ctx=call.ctx, actor=sysinfo["iga_principal"], correlation_id=call.correlation_id)
        until = self.clock.now() + days * DAY
        for s in r["successors"]:
            why = None
            if s == absent:
                why = "ABSENT"
            elif s in current:
                why = "ALREADY_HOLDS"
            elif self.identity.get(call, s)["state"] != "ACTIVE":
                why = "NOT_ACTIVE"
            if why:
                skipped.append({"successor": s, "reason": why})
                continue
            try:
                grant = self.entitlements.assign(iga, sysinfo["iga_grant"], s, role, r["scope"], valid_until=until, source="CONTINUITY",
                                                 justification=f"continuity plan {uid}: {reason}")
            except SodViolation:
                skipped.append({"successor": s, "reason": "SOD_CONFLICT"})
                continue
            act = {"role": role, "absent": absent, "successor": s, "grant": grant, "until": until, "reason": reason, "by": call.actor,
                   "at": self.clock.now(), "skipped": skipped}
            self.plans.transition(call, uid, PLAN_SM, "update", "continuity.successor_activated",
                                  mutate=lambda x: x["activations"].append(act),
                                  payload={"plan_ref": uid, "role": role, "successor_ref": s, "absent_ref": absent, "until": until},
                                  evidence={"evidence_class": "ACCESS", "subject_refs": [uid, s, absent]})
            return act
        raise GuardFailed("no eligible successor", skipped=skipped)

    def record_test(self, call: Call, uid: str, outcome: str, findings: str = "") -> dict:
        if outcome not in ("PASS", "FAIL"):
            raise InvalidRequest("outcome is PASS or FAIL")
        d, _ = self.plans.get(call, uid)
        if call.actor == d["owner"]:
            raise GuardFailed("an exercise is recorded by someone other than the plan owner")
        now = self.clock.now()
        return self.plans.transition(call, uid, PLAN_SM, "update", "continuity.tested",
                                     mutate=lambda x: x.update(last_tested_at=now, last_test={"outcome": outcome, "findings": findings, "by": call.actor},
                                                               next_test_due=now + x["test_interval_days"] * DAY),
                                     payload={"plan_ref": uid, "outcome": outcome}, evidence={"evidence_class": "COMPLIANCE", "subject_refs": [uid]})

    def overdue_tests(self, call: Call) -> list[dict]:
        now = self.clock.now()
        return [{"plan": d["uid"], "name": d["name"], "due": d["next_test_due"]} for d in
                (self.plans.get(call, u)[0] for u in self.plans.find(call, "state", "ACTIVE")) if d["next_test_due"] < now]

