"""HTTP/JSON routes for privileged access, compliance, audit, contracts and quotas, the registry, configuration and
feature flags, households, and decision simulation (architecture §17, §24.4). Mixed into `Api`; every handler authorizes
its operation through the decision service before calling the domain service, like the rest of the API."""
from __future__ import annotations

from ..core.errors import InvalidRequest, NotFound


class GovernanceRoutes:
    def _governance_routes(self, r):
        # privileged access: just-in-time elevation and break-glass
        r("PUT", r"/v1/pam/policies/(?P<role>[^/]+)", self.pam_policy, auth="session")
        r("POST", r"/v1/me/elevations", self.pam_request, auth="session")
        r("GET", r"/v1/pam/elevations", self.pam_list, auth="session")
        r("GET", r"/v1/pam/elevations/(?P<uid>[^/]+)", self.pam_get, auth="session")
        r("POST", r"/v1/pam/elevations/(?P<uid>[^/]+)/(?P<op>approve|reject|end)", self.pam_op, auth="session")
        r("POST", r"/v1/break-glass/profiles", self.bg_profile, auth="session")
        r("POST", r"/v1/break-glass", self.bg_request, auth="session")
        r("GET", r"/v1/break-glass/overdue-reviews", self.bg_overdue, auth="session")
        r("GET", r"/v1/break-glass/(?P<uid>[^/]+)", self.bg_get, auth="session")
        r("POST", r"/v1/break-glass/(?P<uid>[^/]+)/(?P<op>approve|end)", self.bg_op, auth="session")
        r("POST", r"/v1/break-glass/(?P<uid>[^/]+)/review", self.bg_review, auth="session")
        # compliance
        r("PUT", r"/v1/compliance/profile", self.cmp_profile, auth="session")
        r("GET", r"/v1/compliance/library", self.cmp_library, auth="session")
        r("POST", r"/v1/compliance/runs", self.cmp_run, auth="session")
        r("GET", r"/v1/compliance/posture", self.cmp_posture, auth="session")
        r("POST", r"/v1/compliance/reports", self.cmp_report, auth="session")
        r("POST", r"/v1/compliance/reports/verify", self.cmp_verify, auth="session")
        # audit
        r("POST", r"/v1/audit/engagements", self.aud_propose, auth="session")
        r("POST", r"/v1/audit/engagements/(?P<uid>[^/]+)/(?P<op>approve|end)", self.aud_op, auth="session")
        r("GET", r"/v1/audit/engagements/(?P<uid>[^/]+)/records", self.aud_records, auth="session")
        r("POST", r"/v1/audit/engagements/(?P<uid>[^/]+)/package", self.aud_package, auth="session")
        r("POST", r"/v1/audit/packages/verify", self.aud_verify, auth="session")
        r("POST", r"/v1/audit/rules", self.aud_rule, auth="session")
        r("POST", r"/v1/audit/rules/evaluate", self.aud_evaluate, auth="session")
        r("GET", r"/v1/audit/findings", self.aud_findings, auth="session")
        r("POST", r"/v1/audit/findings/(?P<uid>[^/]+)/close", self.aud_close, auth="session")
        # contracts, plans, derived entitlements and quotas
        r("POST", r"/v1/organizations", self.ct_org, auth="session")
        r("POST", r"/v1/plans", self.ct_plan, auth="session")
        r("POST", r"/v1/contracts", self.ct_register, auth="session")
        r("GET", r"/v1/contracts/(?P<uid>[^/]+)", self.ct_get, auth="session")
        r("GET", r"/v1/contracts/(?P<uid>[^/]+)/verify", self.ct_verify, auth="session")
        r("POST", r"/v1/contracts/(?P<uid>[^/]+)/signatures", self.ct_sign, auth="session")
        r("POST", r"/v1/contracts/(?P<uid>[^/]+)/(?P<op>approve|terminate)", self.ct_op, auth="session")
        r("GET", r"/v1/organizations/(?P<uid>[^/]+)/entitlements", self.ct_entitlements, auth="any")
        r("POST", r"/v1/organizations/(?P<uid>[^/]+)/quotas/(?P<meter>[^/]+)/consume", self.ct_consume, auth="any")
        # registry
        r("PUT", r"/v1/schemas/(?P<subject>[^/]+)", self.rg_register, auth="session")
        r("GET", r"/v1/schemas/(?P<subject>[^/]+)", self.rg_get, auth="any")
        r("POST", r"/v1/schemas/(?P<subject>[^/]+)/validate", self.rg_validate, auth="any")
        r("POST", r"/v1/registry/snapshots", self.rg_snapshot, auth="session")
        r("GET", r"/v1/registry/snapshots/(?P<a>[^/]+)/diff/(?P<b>[^/]+)", self.rg_diff, auth="session")
        # configuration and feature flags
        r("POST", r"/v1/config/changes", self.cfg_propose, auth="session")
        r("GET", r"/v1/config/changes", self.cfg_pending, auth="session")
        r("POST", r"/v1/config/changes/(?P<uid>[^/]+)/(?P<op>approve|reject)", self.cfg_op, auth="session")
        r("GET", r"/v1/config/entries/(?P<key>[^/]+)", self.cfg_get, auth="session")
        r("POST", r"/v1/config/entries/(?P<key>[^/]+)/rollback", self.cfg_rollback, auth="session")
        r("POST", r"/v1/flags/(?P<key>[^/]+)/kill", self.flag_kill, auth="session")
        r("GET", r"/v1/flags/(?P<key>[^/]+)", self.flag_eval, auth="any")
        r("GET", r"/v1/me/flags/(?P<key>[^/]+)", self.flag_mine, auth="session")
        # households
        r("POST", r"/v1/households", self.hh_create, auth="session")
        r("GET", r"/v1/households/(?P<uid>[^/]+)", self.hh_get, auth="session")
        r("POST", r"/v1/households/(?P<uid>[^/]+)/members", self.hh_add, auth="session")
        r("POST", r"/v1/households/(?P<uid>[^/]+)/members/(?P<principal>[^/]+)/remove", self.hh_remove, auth="session")
        r("POST", r"/v1/households/(?P<uid>[^/]+)/transfer-head", self.hh_transfer, auth="session")
        r("GET", r"/v1/me/may-act-for/(?P<subject>[^/]+)", self.hh_may_act, auth="session")
        # independent review sign-off (counsel, security assessors)
        r("POST", r"/v1/reviews/reviewers", self.rv_register, auth="session")
        r("POST", r"/v1/reviews/reviewers/(?P<uid>[^/]+)/approve", self.rv_approve, auth="session")
        r("POST", r"/v1/reviews/packages", self.rv_open, auth="session")
        r("GET", r"/v1/reviews/packages/(?P<uid>[^/]+)", self.rv_status, auth="session")
        r("GET", r"/v1/reviews/packages/(?P<uid>[^/]+)/sheet", self.rv_sheet, auth="session")
        r("GET", r"/v1/reviews/packages/(?P<uid>[^/]+)/verify", self.rv_verify, auth="session")
        r("POST", r"/v1/reviews/packages/(?P<uid>[^/]+)/decisions", self.rv_decide, auth="session")
        # decision simulation and reverse queries
        r("POST", r"/v1/policies/(?P<name>[^/]+)/simulate", self.pdp_simulate, auth="session")
        r("POST", r"/v1/decisions/who-can", self.pdp_who_can, auth="session")
        r("POST", r"/v1/decisions/actions-for", self.pdp_actions_for, auth="session")

    # ---- privileged access ------------------------------------------------------------------------------------------
    def pam_policy(self, req):
        (eligible,) = req.need("eligible")
        self._authz(req, "ucp:pam.manage")
        return 200, self.c.privileged.set_policy(req.call, req.params["role"], eligible, int(req.json.get("max_minutes", 60)),
                                                 int(req.json.get("approvals", 1)))

    def pam_request(self, req):
        role, minutes, why = req.need("role", "minutes", "justification")
        self._authz(req, "ucp:self.elevate")
        return 201, self.c.privileged.request_elevation(req.call, role, int(minutes), why, req.opt_text("scope"), req.opt_text("ticket"))

    def pam_list(self, req):
        self._authz(req, "ucp:pam.approve")
        state = req.query.get("state", "PENDING")
        return 200, {"elevations": self.c.privileged.elevations_in(req.call, state)}

    def pam_get(self, req):
        doc = self.c.privileged.get_elevation(req.call, req.params["uid"])
        self._authz(req, "ucp:self.elevate" if doc["principal"] == req.call.actor else "ucp:pam.approve")
        return 200, doc

    def pam_op(self, req):
        uid, op = req.params["uid"], req.params["op"]
        doc = self.c.privileged.get_elevation(req.call, uid)
        own = doc["principal"] == req.call.actor
        if op == "approve":
            self._authz(req, "ucp:pam.approve")
            return 200, self.c.privileged.approve_elevation(req.call, uid)
        self._authz(req, "ucp:self.elevate" if own else "ucp:pam.approve")
        if op == "reject":
            return 200, self.c.privileged.reject_elevation(req.call, uid, req.opt_text("reason") or "")
        return 200, self.c.privileged.end_elevation(req.call, uid, "ENDED_BY_USER" if own else "ENDED_BY_ADMIN")

    def bg_profile(self, req):
        name, roles, custodians = req.need("name", "roles", "custodians")
        self._authz(req, "ucp:break_glass.manage")
        return 201, self.c.privileged.define_break_glass(req.call, name, roles, custodians, int(req.json.get("quorum", 2)),
                                                         int(req.json.get("max_minutes", 60)))

    def bg_request(self, req):
        profile, reason, incident = req.text("profile", "reason", "incident_ref")
        self._authz(req, "ucp:self.break_glass")
        return 201, self.c.privileged.request_break_glass(req.call, profile, reason, incident)

    def bg_get(self, req):
        doc = self.c.privileged.get_break_glass(req.call, req.params["uid"])
        self._authz(req, "ucp:self.break_glass" if doc["requester"] == req.call.actor else "ucp:break_glass.review")
        return 200, doc

    def bg_op(self, req):
        self._authz(req, "ucp:self.break_glass")
        uid = req.params["uid"]
        if req.params["op"] == "approve":
            return 200, self.c.privileged.approve_break_glass(req.call, uid)
        return 200, self.c.privileged.end_break_glass(req.call, uid)

    def bg_review(self, req):
        outcome, findings = req.text("outcome", "findings")
        self._authz(req, "ucp:break_glass.review")
        return 200, self.c.privileged.review_break_glass(req.call, req.params["uid"], outcome, findings)

    def bg_overdue(self, req):
        self._authz(req, "ucp:break_glass.review")
        return 200, {"overdue": self.c.privileged.overdue_reviews(req.call)}

    # ---- compliance ------------------------------------------------------------------------------------------------------
    def cmp_profile(self, req):
        (jur,) = req.need("jurisdictions")
        self._authz(req, "ucp:compliance.manage")
        return 200, self.c.compliance.set_profile(req.call, jur, req.json.get("industries"), req.json.get("certifications"))

    def cmp_library(self, req):
        self._authz(req, "ucp:compliance.read")
        return 200, {"controls": self.c.compliance.library(), "profile": self.c.compliance.profile(req.call)}

    def cmp_run(self, req):
        self._authz(req, "ucp:compliance.manage")
        return 201, self.c.compliance.run_tests(req.call, req.json.get("controls"))

    def cmp_posture(self, req):
        self._authz(req, "ucp:compliance.read")
        return 200, self.c.compliance.posture(req.call)

    def cmp_report(self, req):
        self._authz(req, "ucp:compliance.manage")
        return 201, self.c.compliance.report(req.call)

    def cmp_verify(self, req):
        (report,) = req.need("report")
        self._authz(req, "ucp:compliance.read")
        return 200, {"valid": self.c.compliance.verify_report(req.call, report)}

    # ---- audit ----------------------------------------------------------------------------------------------------------
    def aud_propose(self, req):
        auditor, firm, classes, pf, pt = req.need("auditor", "firm", "classes", "period_from", "period_to")
        self._authz(req, "ucp:audit.manage")
        return 201, self.c.audit.propose(req.call, auditor, firm, classes, pf, pt, int(req.json.get("days", 30)))

    def aud_op(self, req):
        self._authz(req, "ucp:audit.manage")
        fn = self.c.audit.approve if req.params["op"] == "approve" else self.c.audit.end
        return 200, fn(req.call, req.params["uid"])

    def aud_records(self, req):
        self._authz(req, "ucp:self.audit")
        return 200, {"records": self.c.audit.records(req.call, req.params["uid"], req.query.get("action_prefix"))}

    def aud_package(self, req):
        self._authz(req, "ucp:self.audit")
        return 200, self.c.audit.package(req.call, req.params["uid"])

    def aud_verify(self, req):
        (pkg,) = req.need("package")
        self._authz(req, "ucp:self.audit")
        return 200, self.c.audit.verify_package(pkg)

    def aud_rule(self, req):
        name, threshold, window = req.need("name", "threshold", "window_minutes")
        self._authz(req, "ucp:audit.manage")
        return 201, self.c.audit.define_rule(req.call, name, req.opt_text("evidence_class"), req.opt_text("action_prefix"),
                                             req.opt_text("outcome"), int(threshold), int(window), req.json.get("severity", "MEDIUM"))

    def aud_evaluate(self, req):
        self._authz(req, "ucp:audit.manage")
        return 200, {"new_findings": self.c.audit.evaluate(req.call)}

    def aud_findings(self, req):
        self._authz(req, "ucp:audit.manage")
        return 200, {"findings": self.c.audit.open_findings(req.call)}

    def aud_close(self, req):
        (resolution,) = req.text("resolution")
        self._authz(req, "ucp:audit.manage")
        return 200, self.c.audit.close_finding(req.call, req.params["uid"], resolution)

    # ---- contracts and quotas ----------------------------------------------------------------------------------------------
    def ct_org(self, req):
        (name,) = req.text("name")
        self._authz(req, "ucp:contract.manage")
        ident = [{"namespace": "USERNAME", "value": f"org-{name.casefold().replace(' ', '-')}"}]
        attrs = {"registration_no": req.opt_text("registration_no")} if req.opt_text("registration_no") else None
        uid = self.c.identity.create_principal(req.call, "PRN.ORG.CUSTOMER", name, ident, attrs, verified_by="CONTRACT_REGISTRATION")
        self.c.identity.activate(req.call, uid)
        return 201, {"principal": uid, "name": name}

    def ct_plan(self, req):
        code, name, features = req.need("code", "name", "features")
        self._authz(req, "ucp:contract.manage")
        return 201, self.c.agreements.define_plan(req.call, code, name, features, req.json.get("quotas"))

    def ct_register(self, req):
        cp, plan, terms, frm, sigs = req.need("counterparty", "plan", "terms", "effective_from", "signatories")
        self._authz(req, "ucp:contract.manage")
        return 201, self.c.agreements.register(req.call, cp, plan, terms, frm, req.json.get("effective_until"), sigs)

    def ct_get(self, req):
        self._authz(req, "ucp:contract.manage")
        return 200, self.c.agreements.get(req.call, req.params["uid"])

    def ct_verify(self, req):
        self._authz(req, "ucp:contract.manage")
        return 200, self.c.agreements.verify(req.call, req.params["uid"])

    def ct_sign(self, req):
        who, sig = req.text("signatory", "signature")
        self._authz(req, "ucp:contract.manage")
        return 200, self.c.agreements.sign(req.call, req.params["uid"], who, sig)

    def ct_op(self, req):
        if req.params["op"] == "approve":
            self._authz(req, "ucp:contract.approve")
            return 200, self.c.agreements.approve(req.call, req.params["uid"])
        (reason,) = req.text("reason")
        self._authz(req, "ucp:contract.manage")
        return 200, self.c.agreements.terminate(req.call, req.params["uid"], reason)

    def ct_entitlements(self, req):
        self._authz(req, "ucp:quota.consume")
        return 200, self.c.agreements.entitlements_of(req.call, req.params["uid"])

    def ct_consume(self, req):
        self._authz(req, "ucp:quota.consume")
        amount = req.json.get("amount", 1)
        if not isinstance(amount, int) or isinstance(amount, bool):
            raise InvalidRequest("amount must be an integer")
        return 200, self.c.agreements.consume(req.call, req.params["uid"], req.params["meter"], amount, req.opt_text("idempotency_key"))

    # ---- registry -----------------------------------------------------------------------------------------------------------
    def rg_register(self, req):
        (schema,) = req.need("schema")
        self._authz(req, "ucp:registry.manage")
        return 200, self.c.registry.register_schema(req.call, req.params["subject"], schema, req.opt_text("compatibility"))

    def rg_get(self, req):
        self._authz(req, "ucp:registry.read")
        v = req.query.get("version")
        return 200, self.c.registry.schema(req.call, req.params["subject"], int(v) if v else None)

    def rg_validate(self, req):
        if "payload" not in req.json:
            raise InvalidRequest("missing field(s): payload")
        self._authz(req, "ucp:registry.read")
        v = req.json.get("version")
        return 200, self.c.registry.validate(req.call, req.params["subject"], req.json["payload"], int(v) if v is not None else None)

    def rg_snapshot(self, req):
        self._authz(req, "ucp:registry.manage")
        return 201, self.c.registry.snapshot(req.call, req.opt_text("label") or "")

    def rg_diff(self, req):
        self._authz(req, "ucp:registry.read")
        return 200, {"diff": self.c.registry.diff(req.call, req.params["a"], req.params["b"])}

    # ---- configuration and flags ----------------------------------------------------------------------------------------------
    def cfg_propose(self, req):
        key, reason = req.text("key", "reason")
        if "value" not in req.json:
            raise InvalidRequest("missing field(s): value")
        self._authz(req, "ucp:config.propose")
        return 201, self.c.config.propose(req.call, key, req.json["value"], req.json.get("kind", "SETTING"), reason)

    def cfg_pending(self, req):
        self._authz(req, "ucp:config.read")
        return 200, {"pending": self.c.config.pending(req.call)}

    def cfg_op(self, req):
        if req.params["op"] == "approve":
            self._authz(req, "ucp:config.approve")
            return 200, self.c.config.approve(req.call, req.params["uid"])
        self._authz(req, "ucp:config.propose")
        return 200, self.c.config.reject(req.call, req.params["uid"], req.opt_text("reason") or "")

    def cfg_get(self, req):
        self._authz(req, "ucp:config.read")
        return 200, self.c.config.get(req.call, req.params["key"])

    def cfg_rollback(self, req):
        (reason,) = req.text("reason")
        self._authz(req, "ucp:config.propose")
        return 201, self.c.config.propose_rollback(req.call, req.params["key"], reason)

    def flag_kill(self, req):
        (reason,) = req.text("reason")
        self._authz(req, "ucp:config.kill")
        return 200, self.c.config.kill(req.call, req.params["key"], reason)

    def flag_eval(self, req):
        self._authz(req, "ucp:config.read")
        return 200, self.c.config.enabled(req.call, req.params["key"], req.query.get("principal"))

    def flag_mine(self, req):
        self._authz(req, "ucp:self.read")
        return 200, self.c.config.enabled(req.call, req.params["key"], req.call.actor)

    # ---- households --------------------------------------------------------------------------------------------------------
    def hh_create(self, req):
        (name,) = req.text("name")
        self._authz(req, "ucp:self.household")
        return 201, self.c.households.create(req.call, name, req.call.actor)

    def hh_get(self, req):
        self._authz(req, "ucp:self.household")
        doc = self.c.households.get(req.call, req.params["uid"])
        if not any(m["principal"] == req.call.actor for m in doc["members"]):
            raise NotFound("no such household")
        return 200, doc

    def hh_add(self, req):
        principal, role = req.text("principal", "role")
        self._authz(req, "ucp:self.household")
        return 200, self.c.households.add_member(req.call, req.params["uid"], principal, role, req.json.get("guardians"))

    def hh_remove(self, req):
        self._authz(req, "ucp:self.household")
        return 200, self.c.households.remove_member(req.call, req.params["uid"], req.params["principal"])

    def hh_transfer(self, req):
        (new_head,) = req.text("new_head")
        self._authz(req, "ucp:self.household")
        return 200, self.c.households.transfer_head(req.call, req.params["uid"], new_head)

    def hh_may_act(self, req):
        self._authz(req, "ucp:self.household")
        return 200, {"subject": req.params["subject"], "may_act": self.c.households.may_act_for(req.call, req.call.actor, req.params["subject"])}

    # ---- independent review sign-off ---------------------------------------------------------------------------------------
    def rv_register(self, req):
        principal, kind, name, org, cred, pk = req.text("principal", "kind", "name", "organization", "credential", "public_key")
        self._authz(req, "ucp:review.manage")
        return 201, self.c.reviews.register_reviewer(req.call, principal, kind, name, org, cred, pk)

    def rv_approve(self, req):
        self._authz(req, "ucp:review.manage")
        return 200, self.c.reviews.approve_reviewer(req.call, req.params["uid"])

    def rv_open(self, req):
        kind, tree, items = req.need("kind", "tree_sha256", "items")
        self._authz(req, "ucp:review.manage")
        return 201, self.c.reviews.open_package(req.call, kind, tree, items)

    def rv_status(self, req):
        self._authz(req, "ucp:review.manage")
        return 200, self.c.reviews.status(req.call, req.params["uid"])

    def rv_sheet(self, req):
        self._authz(req, "ucp:review.manage")
        return 200, self.c.reviews.sheet(req.call, req.params["uid"]).encode(), {"Content-Type": "text/markdown; charset=utf-8"}

    def rv_verify(self, req):
        self._authz(req, "ucp:review.manage")
        return 200, self.c.reviews.verify(req.call, req.params["uid"])

    def rv_decide(self, req):
        tree, item, decision, sig = req.text("tree_sha256", "item", "decision", "signature")
        signed_at = req.json.get("signed_at")
        if not isinstance(signed_at, int) or isinstance(signed_at, bool):
            raise InvalidRequest("signed_at must be an integer (nanoseconds)")
        self._authz(req, "ucp:self.review")
        return 201, self.c.reviews.record_decision(req.call, req.params["uid"], tree, item, decision, req.opt_text("conditions") or "",
                                                   req.opt_text("notes") or "", signed_at, sig)

    # ---- decision simulation ----------------------------------------------------------------------------------------------
    def pdp_simulate(self, req):
        (requests,) = req.need("requests")
        self._authz(req, "ucp:policy.simulate")
        return 200, self.c.decisions.simulate(req.call, req.params["name"], requests)

    def _resource(self, req) -> dict:
        res = req.json.get("resource") or {}
        if not isinstance(res, dict):
            raise InvalidRequest("resource must be an object")
        res = dict(res)
        res.setdefault("scope", self.c.system(req.call.ctx)["root_scope"])
        if not res.get("type"):
            raise InvalidRequest("resource.type is required")
        return res

    def pdp_who_can(self, req):
        (action,) = req.text("action")
        self._authz(req, "ucp:decision.query")
        return 200, self.c.decisions.who_can(req.call, action, self._resource(req))

    def pdp_actions_for(self, req):
        (subject,) = req.text("subject")
        self._authz(req, "ucp:decision.query")
        return 200, self.c.decisions.actions_for(req.call, subject, self._resource(req))

