"""Identity governance (architecture §05.13, §16.6, §08.2): joiner/mover/leaver from the HR source of
truth, access requests with approval workflows, and certification items (micro-certifications).
"""
from __future__ import annotations

from ucp_contracts import ActivityFatal, Conflict, Ctx

from ..core.errors import GuardFailed, IllegalTransition, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine
from ..core.util import DAY, local_id, new_uid

REQUEST_SM = StateMachine("AccessRequest", {
    ("PENDING_APPROVAL", "approve_step"): "PENDING_APPROVAL", ("PENDING_APPROVAL", "approve"): "APPROVED",
    ("PENDING_APPROVAL", "reject"): "REJECTED", ("PENDING_APPROVAL", "cancel"): "CANCELLED",
    ("APPROVED", "fulfill"): "FULFILLED", ("APPROVED", "fail"): "FULFILLMENT_FAILED",
})
ITEM_SM = StateMachine("CertificationItem", {("OPEN", "certify"): "CERTIFIED", ("OPEN", "revoke"): "REVOKED"})
WORKFLOWS = [
    {"id": "access_request.standard", "version": 1, "steps": [
        {"name": "manager", "type": "signal", "signal": "manager"}, {"name": "fulfill", "activity": "fulfill_access"}]},
    {"id": "access_request.elevated", "version": 1, "steps": [
        {"name": "manager", "type": "signal", "signal": "manager"}, {"name": "owner", "type": "signal", "signal": "owner"},
        {"name": "fulfill", "activity": "fulfill_access"}]},
]
INVITE_TTL = 7 * DAY
WORKER_TYPES = {"EMPLOYEE": "PRN.HUM.WRK.EMPLOYEE", "CONTRACTOR": "PRN.HUM.WRK.CONTRACTOR", "INTERN": "PRN.HUM.WRK.INTERN"}


class GovernanceService:
    def __init__(self, store, identity, authentication, authority, entitlements, relationships, workflow_factory, clock, system):
        self.identity = identity
        self.authn = authentication
        self.authority = authority
        self.entitlements = entitlements
        self.relationships = relationships
        self.clock = clock
        self.system = system                     # ctx -> {"iga_principal": uid, "iga_grant": uid, "root_scope": uid}
        self.before_joiner: list = []            # fn(ctx): may refuse another person (the plan's limit)
        self.requests = Repository(store, "access_request", clock)
        self.items = Repository(store, "certification_item", clock)
        self.workflow = workflow_factory({"fulfill_access": self._fulfill_activity})
        for d in WORKFLOWS:
            try:
                self.workflow.register(d)
            except Conflict:
                pass        # registered by an earlier run of a durable engine; changed definitions get a new version

    def _iga(self, ctx: Ctx) -> Call:
        s = self.system(ctx)
        return Call(ctx=ctx, actor=s["iga_principal"])

    # ---- joiner / mover / leaver ----------------------------------------------------------------
    def hr_event(self, call: Call, event: dict) -> dict:
        kind = event.get("type")
        if kind == "JOINER":
            return self._joiner(call, event)
        if kind == "MOVER":
            return self._mover(call, event)
        if kind == "LEAVER":
            return self._leaver(call, event)
        raise InvalidRequest("type must be JOINER, MOVER or LEAVER")

    def _by_employee_no(self, call: Call, emp: str) -> str:
        return self.identity.resolve(call, "EMPLOYEE_NO", emp)

    def _joiner(self, call: Call, e: dict) -> dict:
        for f in ("employee_no", "email", "display_name", "department"):
            if not e.get(f):
                raise InvalidRequest(f"{f} is required for a joiner")
        ptype = WORKER_TYPES.get(e.get("employment_type", "EMPLOYEE"))
        if not ptype:
            raise InvalidRequest("employment_type must be EMPLOYEE, CONTRACTOR or INTERN")
        for fn in self.before_joiner:
            fn(call.ctx)
        uid = self.identity.create_principal(call, ptype, e["display_name"],
                                             [{"namespace": "EMAIL", "value": e["email"]}, {"namespace": "EMPLOYEE_NO", "value": e["employee_no"]}],
                                             {"department": e["department"], "title": e.get("title"), "employment_type": e.get("employment_type", "EMPLOYEE")},
                                             verified_by="HR_AUTHORITATIVE")
        self.identity.activate(call, uid)
        if e.get("manager_employee_no"):
            self.relationships.set_manager(call, uid, self._by_employee_no(call, e["manager_employee_no"]))
        granted = self._apply_birthright(call.ctx, uid, e["department"])
        code = self.authn.issue_enrollment(call, uid)
        return {"principal": uid, "enrollment_code": code, "birthright_grants": granted}

    def apply_birthright(self, call: Call, uid: str, department: str) -> list[str]:
        return self._apply_birthright(call.ctx, uid, department)

    def _apply_birthright(self, ctx: Ctx, uid: str, department: str) -> list[str]:
        iga = self._iga(ctx)
        want = {(r["role"], r.get("scope") or self.system(ctx)["root_scope"]) for r in self.entitlements.birthright_for(iga, department)}
        held = {(r["role"], r["scope"]): r for r in self.entitlements.effective_roles(iga, uid)}
        for key, r in held.items():
            if r["source"] == "BIRTHRIGHT" and key not in want:
                self.authority.revoke(iga, r["grant"], "BIRTHRIGHT_NO_LONGER_APPLIES")
        granted = []
        for role, scope in sorted(want):
            if (role, scope) not in held:
                granted.append(self.entitlements.assign(iga, self.system(ctx)["iga_grant"], uid, role, scope, source="BIRTHRIGHT",
                                                        justification=f"birthright for department {department}"))
        return granted

    def _mover(self, call: Call, e: dict) -> dict:
        uid = self._by_employee_no(call, e["employee_no"])
        before = self.identity.get(call, uid)
        changes = {k: e[k] for k in ("department", "title") if e.get(k)}
        if changes:
            self.identity.set_attributes(call, uid, changes, "HR_AUTHORITATIVE")
        if "manager_employee_no" in e:
            self.relationships.set_manager(call, uid, self._by_employee_no(call, e["manager_employee_no"]) if e["manager_employee_no"] else None)
        review = []
        if "department" in changes and changes["department"] != self.identity.attr(before, "department"):
            self._apply_birthright(call.ctx, uid, changes["department"])
            iga = self._iga(call.ctx)
            for r in self.entitlements.effective_roles(iga, uid):
                if r["source"] != "BIRTHRIGHT":
                    review.append(self._open_item(iga, uid, r, "MOVER"))
        return {"principal": uid, "review_items": review}

    def _leaver(self, call: Call, e: dict) -> dict:
        start = self.clock.now()
        return self._remove(call, self._by_employee_no(call, e["employee_no"]), e.get("reason", "LEAVER"), start)

    # ---- by hand: organizations without an HR connection -----------------------------------------
    def invite(self, call: Call, name: str, email: str, department: str, manager: str | None = None, **more) -> tuple[str, str]:
        """A joiner entered by an administrator, who is the manager unless another is named (someone has to approve the person's
        access requests). Returns the principal and an enrollment code for the caller to mail, never to show."""
        boss = manager or call.actor
        if self.identity.get(call, boss)["state"] != "ACTIVE":
            raise GuardFailed("the manager is not active")
        uid = self._joiner(call, {"employee_no": more.pop("employee_no", None) or f"INV-{local_id(self.clock.now())}", "email": email, "display_name": name,
                                  "department": department, **more})["principal"]
        self.relationships.set_manager(call, uid, boss)
        self.authn.void_enrollments(call, self.authn.open_enrollments(call, uid))          # the joiner's one-day code
        return uid, self.authn.issue_enrollment(call, uid, INVITE_TTL)

    def remove(self, call: Call, uid: str, reason: str) -> dict:
        """The leaver process, started by an administrator. Administrators lose their administrative grants first, on purpose."""
        if not reason:
            raise InvalidRequest("a reason is required")
        if uid == call.actor:
            raise GuardFailed("ask another administrator to remove you")
        if not self.identity.get(call, uid)["principal_type"].startswith("PRN.HUM.WRK."):
            raise GuardFailed("only people who work here can be removed this way")
        if self.authority.grants_of(call, uid, "ADMIN_AUTHORITY"):
            raise GuardFailed("this person is an administrator; end that first, under Administrators")
        return self._remove(call, uid, reason, self.clock.now())

    def _remove(self, call: Call, uid: str, reason: str, start: int) -> dict:
        self.identity.deactivate(call, uid, reason)
        sessions = self.authn.revoke_all_sessions(call, uid, "PRINCIPAL_DEACTIVATED")
        grants = self.authority.revoke_all_for(self._iga(call.ctx), uid, "LEAVER")
        authenticators = self.authn.revoke_all_authenticators(call, uid, "LEAVER")
        cancelled = 0
        for rid in self.requests.find(call, "beneficiary", uid):
            if self.requests.get(call, rid)[0]["state"] == "PENDING_APPROVAL":
                self._close_request(call, rid, "cancel", "BENEFICIARY_LEFT")
                cancelled += 1
        return {"principal": uid, "sessions_revoked": sessions, "grants_revoked": grants, "authenticators_revoked": authenticators,
                "requests_cancelled": cancelled, "completed_in_ms": round((self.clock.now() - start) / 1e6, 3)}

    # ---- access requests -----------------------------------------------------------------------
    def submit(self, call: Call, role: str, scope: str, justification: str, duration_days: int | None,
               beneficiary: str | None = None) -> dict:
        beneficiary = beneficiary or call.actor
        r = self.entitlements.role(call, role)
        if not r["requestable"] or r["state"] != "ACTIVE":
            raise GuardFailed("this role cannot be requested")
        if not justification or len(justification) < 10:
            raise InvalidRequest("a justification of at least 10 characters is required")
        if self.identity.get(call, beneficiary)["state"] != "ACTIVE":
            raise GuardFailed("beneficiary is not active")
        if duration_days is not None and not 1 <= duration_days <= 365:
            raise InvalidRequest("duration_days must be between 1 and 365")
        violations = self.entitlements.sod_violations(call, beneficiary, role)
        manager = self.relationships.manager_of(call, beneficiary)
        if manager is None:
            raise GuardFailed("the beneficiary has no manager on record to approve the request")
        steps = [{"step": "manager", "approver": manager}]
        if r["risk_rating"] in ("HIGH", "CRITICAL"):
            steps.append({"step": "owner", "approver": r["owner"]})
        for s in steps:
            if s["approver"] in (call.actor, beneficiary):
                raise GuardFailed(f"the {s['step']} approver would be the requester or beneficiary; ask an administrator to route this request")
        uid = new_uid("access_request", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "requester": call.actor, "beneficiary": beneficiary, "role": role, "scope": scope,
               "justification": justification, "duration_days": duration_days, "state": "PENDING_APPROVAL",
               "steps": steps, "approvals": [], "sod_violations": violations, "grant": None,
               "workflow": "access_request.elevated" if len(steps) == 2 else "access_request.standard"}
        if violations:
            doc["state"] = "REJECTED"
            doc["rejection"] = "SOD_VIOLATION"
            self.requests.create(call, uid, doc, "governance.access_request.rejected",
                                 {"request_ref": uid, "reason": "SOD_VIOLATION", "violations": violations})
            return doc
        self.requests.create(call, uid, doc, "governance.access_request.submitted",
                             {"request_ref": uid, "beneficiary_ref": beneficiary, "role": role, "steps": [s["step"] for s in steps]})
        self.workflow.start(call.ctx, doc["workflow"], uid, {"tenant": call.ctx.tenant, "sovereign": call.ctx.sovereign, "request": uid})
        self.workflow.tick(self.clock.now())
        return doc

    def decide(self, call: Call, request_uid: str, decision: str, comment: str = "") -> dict:
        doc, _ = self.requests.get(call, request_uid)
        if doc["state"] != "PENDING_APPROVAL":
            raise IllegalTransition(f"request is {doc['state']}")
        done = {a["step"] for a in doc["approvals"]}
        pending = next(s for s in doc["steps"] if s["step"] not in done)
        if call.actor in (doc["requester"], doc["beneficiary"]):
            raise GuardFailed("requesters and beneficiaries cannot approve their own request (LAW 10)")
        if pending["step"] == "manager" and not self.relationships.reports_to(call, doc["beneficiary"], call.actor):
            raise GuardFailed("only the beneficiary's manager can approve this step")
        if pending["step"] == "owner" and call.actor != self.entitlements.role(call, doc["role"])["owner"]:
            raise GuardFailed("only the role owner can approve this step")
        if decision == "REJECT":
            self.workflow.cancel(request_uid, "rejected")
            self.workflow.tick(self.clock.now())
            return self._close_request(call, request_uid, "reject", comment or "rejected", by=call.actor)
        if decision != "APPROVE":
            raise InvalidRequest("decision must be APPROVE or REJECT")
        approval = {"step": pending["step"], "approver": call.actor, "at": self.clock.now(), "comment": comment}
        last = len(done) + 1 == len(doc["steps"])

        def add(d):
            d["approvals"].append(approval)
        self.requests.transition(call, request_uid, REQUEST_SM, "approve" if last else "approve_step",
                                 "governance.access_request.approved" if last else "governance.access_request.step_approved",
                                 mutate=add, payload={"request_ref": request_uid, "step": pending["step"], "approver_ref": call.actor},
                                 evidence={"evidence_class": "GOVERNANCE", "subject_refs": [request_uid, doc["beneficiary"]]})
        self.workflow.signal(request_uid, pending["step"], {"approver": call.actor})
        self.workflow.tick(self.clock.now())
        return self.requests.get(call, request_uid)[0]

    def _fulfill_activity(self, c: dict) -> dict:
        ctx = Ctx(c["input"]["tenant"], c["input"]["sovereign"])
        iga = self._iga(ctx)
        doc, _ = self.requests.get(iga, c["input"]["request"])
        if doc["grant"]:
            return {"grant": doc["grant"]}                 # idempotent on retry
        valid_until = self.clock.now() + doc["duration_days"] * DAY if doc["duration_days"] else None
        try:
            grant = self.entitlements.assign(iga, self.system(ctx)["iga_grant"], doc["beneficiary"], doc["role"], doc["scope"],
                                             valid_until=valid_until, source="ACCESS_REQUEST", justification=doc["justification"],
                                             approvals=doc["approvals"])
        except Exception as ex:  # noqa: BLE001 — record the failure on the request, then stop the workflow
            self.requests.transition(iga, doc["uid"], REQUEST_SM, "fail", "governance.access_request.fulfillment_failed",
                                     mutate=lambda d: d.update(failure=str(ex)), payload={"request_ref": doc["uid"], "error": str(ex)})
            raise ActivityFatal(str(ex)) from ex
        self.requests.transition(iga, doc["uid"], REQUEST_SM, "fulfill", "governance.access_request.fulfilled",
                                 mutate=lambda d: d.update(grant=grant, fulfilled_at=self.clock.now()),
                                 payload={"request_ref": doc["uid"], "grant_ref": grant})
        return {"grant": grant}

    def _close_request(self, call: Call, uid: str, event: str, reason: str, by: str | None = None) -> dict:
        return self.requests.transition(call, uid, REQUEST_SM, event, f"governance.access_request.{'rejected' if event == 'reject' else 'cancelled'}",
                                        mutate=lambda d: d.update(closed_reason=reason, closed_by=by),
                                        payload={"request_ref": uid, "reason": reason})

    def get_request(self, call: Call, uid: str) -> dict:
        return self.requests.get(call, uid)[0]

    def pending_for(self, call: Call, approver: str) -> list[dict]:
        out = []
        for rid in self.requests.find(call, "state", "PENDING_APPROVAL"):
            d = self.requests.get(call, rid)[0]
            done = {a["step"] for a in d["approvals"]}
            nxt = next((s for s in d["steps"] if s["step"] not in done), None)
            if nxt and nxt["approver"] == approver:
                out.append(d)
        return out

    # ---- certification items ---------------------------------------------------------------------
    def _open_item(self, call: Call, principal: str, role: dict, reason: str) -> str:
        uid = new_uid("certification_item", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        reviewer = self.relationships.manager_of(call, principal)
        self.items.create(call, uid, {"uid": uid, "principal": principal, "grant": role["grant"], "role": role["role"],
                                      "reviewer": reviewer, "reason": reason, "state": "OPEN", "opened_at": self.clock.now()},
                          "governance.certification.item_opened", {"item_ref": uid, "principal_ref": principal, "role": role["role"]})
        return uid

    def items_for(self, call: Call, reviewer: str) -> list[dict]:
        return [d for d in (self.items.get(call, u)[0] for u in self.items.find(call, "reviewer", reviewer)) if d["state"] == "OPEN"]

    def decide_item(self, call: Call, item_uid: str, decision: str) -> dict:
        item = self.items.get(call, item_uid)[0]
        if call.actor != item["reviewer"]:
            raise GuardFailed("only the assigned reviewer can decide this item")
        if call.actor == item["principal"]:
            raise GuardFailed("nobody may certify their own access")
        if decision == "REVOKE":
            self.authority.revoke(self._iga(call.ctx), item["grant"], "CERTIFICATION_REVOKED")
        elif decision != "CERTIFY":
            raise InvalidRequest("decision must be CERTIFY or REVOKE")
        return self.items.transition(call, item_uid, ITEM_SM, decision.lower(), "governance.certification.item_decided",
                                     payload={"item_ref": item_uid, "decision": decision, "reviewer_ref": call.actor})
