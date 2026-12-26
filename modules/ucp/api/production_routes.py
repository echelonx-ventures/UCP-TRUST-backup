"""HTTP/JSON routes for the last of §24.4 and the remaining §20 controls: decision batch and cache, the model-serving
port, the breach-notification workflow (CCS-18), tokenization (CCS-37), tenant isolation tiers (CCS-38) and SIEM
export. Mixed into `Api`; every handler authorizes its operation through the decision service before calling the
domain service, like the rest of the API."""
from __future__ import annotations

from ..core.errors import InvalidRequest


class ProductionRoutes:
    def _production_routes(self, r):
        # decision plane: batch evaluation and the decision cache
        r("POST", r"/v1/decisions/batch", self.pdp_batch, auth="client")
        r("GET", r"/v1/decisions/cache", self.pdp_cache, auth="session")
        r("DELETE", r"/v1/decisions/cache", self.pdp_cache_clear, auth="session")
        # model serving (§24.4.1)
        r("POST", r"/v1/models", self.mdl_register, auth="session")
        r("GET", r"/v1/models", self.mdl_list, auth="session")
        r("POST", r"/v1/models/(?P<uid>[^/]+)/retire", self.mdl_retire, auth="session")
        r("POST", r"/v1/models/(?P<ref>[^/]+)/infer", self.mdl_infer, auth="session")
        # breach notification (CCS-18)
        r("POST", r"/v1/breaches", self.br_report, auth="session")
        r("GET", r"/v1/breaches", self.br_list, auth="session")
        r("GET", r"/v1/breaches/overdue", self.br_overdue, auth="session")
        r("GET", r"/v1/breaches/(?P<uid>[^/]+)", self.br_get, auth="session")
        r("POST", r"/v1/breaches/(?P<uid>[^/]+)/triage", self.br_triage, auth="session")
        r("POST", r"/v1/breaches/(?P<uid>[^/]+)/assessment", self.br_assess, auth="session")
        r("POST", r"/v1/breaches/(?P<uid>[^/]+)/containment", self.br_contain, auth="session")
        r("POST", r"/v1/breaches/(?P<uid>[^/]+)/notify-authority", self.br_notify_authority, auth="session")
        r("POST", r"/v1/breaches/(?P<uid>[^/]+)/notify-subjects", self.br_notify_subjects, auth="session")
        r("POST", r"/v1/breaches/(?P<uid>[^/]+)/close", self.br_close, auth="session")
        r("POST", r"/v1/breaches/(?P<uid>[^/]+)/report", self.br_report_doc, auth="session")
        r("POST", r"/v1/breaches/report/verify", self.br_verify, auth="session")
        # tokenization (CCS-37)
        r("POST", r"/v1/tokens", self.tok_tokenize, auth="session")
        r("POST", r"/v1/tokens/batch", self.tok_batch, auth="session")
        r("POST", r"/v1/tokens/detokenize", self.tok_detokenize, auth="session")
        r("POST", r"/v1/tokens/lookup", self.tok_lookup, auth="session")
        r("POST", r"/v1/tokens/(?P<token>[^/]+)/revoke", self.tok_revoke, auth="session")
        r("POST", r"/v1/tokens/key/rotate", self.tok_rotate, auth="session")
        r("GET", r"/v1/tokens/formats", self.tok_formats, auth="any")
        r("GET", r"/v1/tokens/stats", self.tok_stats, auth="session")
        # tenant isolation tiers (CCS-38)
        r("GET", r"/v1/tenant/isolation", self.tier_get, auth="session")
        r("POST", r"/v1/tenant/isolation/changes", self.tier_propose, auth="session")
        r("GET", r"/v1/tenant/isolation/changes", self.tier_pending, auth="session")
        r("POST", r"/v1/tenant/isolation/changes/(?P<uid>[^/]+)/(?P<op>approve|reject|rekey)", self.tier_op, auth="session")
        # SIEM export
        r("GET", r"/v1/siem/stats", self.siem_stats, auth="session")
        r("POST", r"/v1/siem/flush", self.siem_flush, auth="session")

    # ---- decision plane -------------------------------------------------------------------------------------------------------
    def pdp_batch(self, req):
        (requests,) = req.need("requests")
        self._authz(req, "ucp:decision.evaluate")
        return 200, self.c.decisions.decide_batch(req.call, requests)

    def pdp_cache(self, req):
        self._authz(req, "ucp:decision.query")
        return 200, self.c.decision_cache.stats()

    def pdp_cache_clear(self, req):
        self._authz(req, "ucp:decision.query")
        self.c.decision_cache.invalidate_all()
        return 200, {"cleared": True}

    # ---- model serving ---------------------------------------------------------------------------------------------------------
    def mdl_register(self, req):
        ref, version, purpose = req.need("ref", "version", "purpose")
        self._authz(req, "ucp:model.manage")
        return 201, self.c.models.register(req.call, ref, version, purpose, req.opt_text("description") or "",
                                           req.opt_text("fairness_evaluation_ref"))

    def mdl_list(self, req):
        self._authz(req, "ucp:catalog.read")
        return 200, {"models": self.c.models.list(req.call, req.query.get("purpose"))}

    def mdl_retire(self, req):
        self._authz(req, "ucp:model.manage")
        return 200, self.c.models.retire(req.call, req.params["uid"])

    def mdl_infer(self, req):
        (features,) = req.need("features")
        self._authz(req, "ucp:model.invoke")
        return 200, self.c.models.infer(req.call, req.params["ref"], features)

    # ---- breach notification ----------------------------------------------------------------------------------------------------
    def br_report(self, req):
        (summary,) = req.text("summary")
        self._authz(req, "ucp:breach.report")
        return 201, self.c.breaches.report(req.call, summary, req.json.get("detected_at"), req.json.get("subjects"),
                                           req.opt_text("source") or "ANALYST", req.json.get("categories"),
                                           req.json.get("evidence_refs"))

    def br_list(self, req):
        self._authz(req, "ucp:breach.read")
        return 200, {"incidents": self.c.breaches.list(req.call, req.query.get("state"))}

    def br_overdue(self, req):
        self._authz(req, "ucp:breach.read")
        return 200, {"overdue": self.c.breaches.overdue(req.call)}

    def br_get(self, req):
        self._authz(req, "ucp:breach.read")
        doc = self.c.breaches.get(req.call, req.params["uid"])
        return 200, {**doc, "notifications": self.c.breaches.notifications_for(req.call, req.params["uid"])}

    def br_triage(self, req):
        sev, categories, systems = req.need("severity", "categories", "systems")
        self._authz(req, "ucp:breach.manage")
        return 200, self.c.breaches.triage(req.call, req.params["uid"], sev, categories, systems,
                                           req.json.get("subjects"), req.json.get("evidence_refs"))

    def br_assess(self, req):
        (notifiable, rationale) = req.need("notifiable", "rationale")
        if not isinstance(notifiable, bool):
            raise InvalidRequest("notifiable must be true or false")
        self._authz(req, "ucp:breach.manage")
        return 200, self.c.breaches.assess(req.call, req.params["uid"], notifiable, rationale,
                                           req.opt_text("risk_to_subjects") or "LOW", req.json.get("jurisdictions"))

    def br_contain(self, req):
        (actions,) = req.need("actions")
        self._authz(req, "ucp:breach.manage")
        return 200, self.c.breaches.contain(req.call, req.params["uid"], actions, req.json.get("evidence_refs"))

    def br_notify_authority(self, req):
        authority, contact, content = req.text("authority", "contact", "content")
        self._authz(req, "ucp:breach.manage")
        return 200, self.c.breaches.notify_authority(req.call, req.params["uid"], authority, contact, content)

    def br_notify_subjects(self, req):
        self._authz(req, "ucp:breach.manage")
        return 200, self.c.breaches.notify_subjects(req.call, req.params["uid"], req.opt_text("template") or "breach_subject")

    def br_close(self, req):
        (lessons,) = req.text("lessons")
        self._authz(req, "ucp:breach.manage")
        return 200, self.c.breaches.close(req.call, req.params["uid"], lessons, req.opt_text("regulatory_ref"))

    def br_report_doc(self, req):
        self._authz(req, "ucp:breach.read")
        return 200, self.c.breaches.report_doc(req.call, req.params["uid"])

    def br_verify(self, req):
        (report,) = req.need("report")
        self._authz(req, "ucp:breach.read")
        return 200, {"valid": self.c.breaches.verify_report(report)}

    # ---- tokenization -----------------------------------------------------------------------------------------------------------
    def tok_tokenize(self, req):
        value, kind = req.text("value", "kind")
        self._authz(req, "ucp:token.tokenize")
        return 201, self.c.tokens.tokenize(req.call, value, kind, req.opt_text("subject"), check=req.json.get("check", True))

    def tok_batch(self, req):
        (values,) = req.need("values")
        self._authz(req, "ucp:token.tokenize")
        return 200, {"tokens": self.c.tokens.tokenize_many(req.call, values)}

    def tok_detokenize(self, req):
        token, purpose = req.text("token", "purpose")
        self._authz(req, "ucp:token.detokenize")
        return 200, self.c.tokens.detokenize(req.call, token, purpose)

    def tok_lookup(self, req):
        value, kind = req.text("value", "kind")
        self._authz(req, "ucp:token.tokenize")
        return 200, {"token": (self.c.tokens.lookup(req.call, value, kind) or {}).get("token")}

    def tok_revoke(self, req):
        self._authz(req, "ucp:token.manage")
        return 200, self.c.tokens.revoke(req.call, req.params["token"])

    def tok_rotate(self, req):
        self._authz(req, "ucp:token.manage")
        return 200, self.c.tokens.rotate_key(req.call)

    def tok_formats(self, req):
        self._authz(req, "ucp:catalog.read")
        return 200, {"formats": self.c.tokens.formats()}

    def tok_stats(self, req):
        self._authz(req, "ucp:token.manage")
        return 200, self.c.tokens.stats(req.call)

    # ---- tenant isolation --------------------------------------------------------------------------------------------------------
    def tier_get(self, req):
        self._authz(req, "ucp:catalog.read")
        return 200, self.c.tenancy.tier(req.call)

    def tier_propose(self, req):
        (tier, basis) = req.text("tier", "basis")
        self._authz(req, "ucp:tenant.isolation")
        return 201, self.c.tenancy.propose_tier(req.call, tier, basis)

    def tier_pending(self, req):
        self._authz(req, "ucp:tenant.isolation")
        return 200, {"changes": self.c.tenancy.pending_tier_changes(req.call)}

    def tier_op(self, req):
        uid, op = req.params["uid"], req.params["op"]
        if op == "approve":
            self._authz(req, "ucp:tenant.isolation")
            return 200, self.c.tenancy.approve_tier(req.call, uid)
        if op == "rekey":
            self._authz(req, "ucp:tenant.isolation")
            return 200, self.c.tenancy.complete_rekey(req.call, uid)
        (reason,) = req.text("reason")
        self._authz(req, "ucp:tenant.isolation")
        return 200, self.c.tenancy.reject_tier(req.call, uid, reason)

    # ---- SIEM ----------------------------------------------------------------------------------------------------------------------
    def siem_stats(self, req):
        self._authz(req, "ucp:siem.read")
        return 200, self.c.siem.stats()

    def siem_flush(self, req):
        self._authz(req, "ucp:siem.read")
        return 200, {"exported": self.c.siem.flush(req.call.ctx)}
