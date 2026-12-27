"""Decision service (architecture §13): the universal policy decision point for this slice.

Pipeline (§13.8.1): normalize → subject state → authority → compliance (residency) → trust → risk →
policy (CPL) → combine (§13.8.2) → obligation feasibility → explanation → evidence.
"""
from __future__ import annotations

import cpl

from ..core.telemetry import Tracer
from ..core.errors import InvalidRequest, NotFound, Unauthenticated
from ..core.store import Call
from ..core.util import digest, new_uid
from ..risk.service import MODEL as RISK_MODEL
from ..trust.service import MODEL as TRUST_MODEL

# Trust gate per action criticality. CRITICAL actions also always require a phishing-resistant session,
# so a newly onboarded administrator (trust T2) can configure a tenant only with the strongest sign-in.
TRUST_REQUIRED = {"LOW": "T0", "MEDIUM": "T1", "HIGH": "T2", "CRITICAL": "T2"}
RANK = {f"T{i}": i for i in range(6)}
AAL_RANK = {"AAL1": 1, "AAL2": 2, "AAL3": 3}
RESOURCE_FIELDS = ("uid", "type", "scope", "classification", "environment", "owner", "name")


class DecisionService:
    def __init__(self, identity, authentication, authority, entitlements, relationships, tenancy, policy, trust, risk,
                 evidence, clock):
        self.identity = identity
        self.authn = authentication
        self.authority = authority
        self.entitlements = entitlements
        self.relationships = relationships
        self.tenancy = tenancy
        self.policy = policy
        self.trust = trust
        self.risk = risk
        self.evidence = evidence
        self.clock = clock
        self.consent = None            # set by the container: LAW 7 lawful-basis check in the compliance gate
        self.risk_providers: list = []     # fn(call, subject, ip) -> extra §12 factors (fraud alerts, physical presence, ...)
        self.tracer = Tracer(None)         # set by the container
        self.decision_observers: list = []  # fn(request, result): metrics
        self.cache = None                  # set by the container: §13.13 decision cache, off when None
        self.access_generation = None      # set by the container: moves on every write a decision reads (cache key)
        self.model_service = None          # set by the container: §24.4.1 model-serving port, feeds the risk ensemble
        self.model_scorer = None           # set by the container: fn(call, features) -> [{ref, score, model_version}]
        self.cache_observers: list = []    # fn("hit"|"miss"): metrics

    # ---- §13.2.5 request idempotency: the same inputs and versions replay the same decision within the TTL -------
    def _cache_key(self, call: Call, request: dict, bundle) -> tuple[str | None, str | None]:
        if self.cache is None or (request.get("resource") or {}).get("data_subject"):
            return None, None                        # consent can lapse at any moment: personal-data decisions are always evaluated
        generation = self.access_generation.current(call) if self.access_generation is not None else None   # before any input is read
        subject, strength = self._cache_subject(call, request)
        if subject is None:
            return None, None
        versions = {"policy_bundle": bundle[1], "trust_model": TRUST_MODEL, "risk_model": RISK_MODEL,
                    "engine": "cpl-ref-1.0", "models": self.model_service and self.model_service.versions(call),
                    "tenant": [call.ctx.tenant, call.ctx.sovereign], "access": generation, "session": strength}
        return self.cache.key(request, versions, subject), subject

    def _cache_subject(self, call: Call, request: dict) -> tuple[str | None, list | None]:
        """The subject and the strength of its session, checked before the cache is asked (so an ended session is a miss)."""
        try:
            if request.get("session_token"):
                s = self.authn.validate(call, request["session_token"])
            elif request.get("session_ref"):
                s = self.authn.session_by_ref(call, request["session_ref"])
            else:
                return request.get("subject"), None
        except Exception:  # noqa: BLE001 — an unusable session falls through to the full pipeline, which reports it
            return None, None
        return s["principal"], [s["aal"], s["phishing_resistant"]]

    def decide(self, call: Call, request: dict) -> dict:
        with self.tracer.span("ucp.decide", attributes={"ucp.action": request.get("action", "?")}) as sp:
            out = self._decide(call, request)
            sp.set("ucp.outcome", out["outcome"])
            sp.set("ucp.deciding_step", out["deciding_step"])
            for fn in self.decision_observers:
                fn({**request, "ctx": call.ctx}, out)
            return out

    def _decide(self, call: Call, request: dict, bundle=None) -> dict:
        now = self.clock.now()
        decision_id = new_uid("decision", call.ctx.sovereign, call.ctx.tenant, now)
        trace = {"decision_id": decision_id, "pep": call.actor, "request_digest": digest(request)}
        bundle = bundle if bundle is not None else (self.policy.bundle(call) if self.cache is not None else None)
        cache_key, subject = self._cache_key(call, request, bundle)
        if cache_key is not None:
            cached = self.cache.get(cache_key)
            if cached is not None:
                out = dict(cached)
                out["cached"] = True
                trace["subject"] = subject               # the evidence names the person, not the application that asked
                self._evidence(call, request, trace, out, now, decision_id, cached=True)
                out["decision_id"] = decision_id
                out["latency_ms"] = round((self.clock.now() - now) / 1e6, 3)
                for fn in self.cache_observers:
                    fn("hit")
                return out
        for fn in self.cache_observers:
            fn("miss")
        try:
            out = self._evaluate(call, request, trace, bundle=bundle)
        except (InvalidRequest, Unauthenticated, NotFound) as ex:
            out = self._result("DENY", "NORMALIZE", [f"{type(ex).__name__}: {ex.message}"], trace)
        self._evidence(call, request, trace, out, now, decision_id)
        if cache_key is not None:
            self.cache.put(cache_key,
                           {**{k: out.get(k) for k in ("outcome", "deciding_step", "obligations", "matched_rules", "challenge",
                                                       "defer", "versions", "trust", "risk")},
                            "explanation": {"summary": out["explanation"]["summary"], "reasons": out["explanation"]["reasons"]}},
                           valid_until=trace.get("grants_until"))
        out["decision_id"] = decision_id
        out["latency_ms"] = round((self.clock.now() - now) / 1e6, 3)
        return out

    def _evidence(self, call: Call, request: dict, trace: dict, out: dict, now: int, decision_id: str, cached: bool = False) -> None:
        ev = self.evidence.append(call.ctx, {
            "evidence_class": "DECISION", "action": request.get("action", "?"), "actor_ref": trace.get("subject", call.actor),
            "on_behalf_of_ref": None, "subject_refs": [x for x in (trace.get("subject"), request.get("resource", {}).get("uid")) if x],
            "outcome": out["outcome"], "occurred_at": now, "correlation_id": call.correlation_id,
            "details": {"decision_id": decision_id, "pep": call.actor, "request_digest": trace["request_digest"],
                        "deciding_step": out["deciding_step"], "reasons": out["explanation"]["reasons"],
                        "matched_rules": out.get("matched_rules", []), "obligations": out["obligations"], "challenge": out.get("challenge"),
                        "trust": trace.get("trust_summary"), "risk": trace.get("risk_summary"), "versions": out.get("versions", {}),
                        "lawful_basis": trace.get("lawful_basis"), "cached": cached}})
        out["evidence_ref"] = f"evidence:{ev['position']}"

    # ---- EvaluateBatch (§13.13 batch evaluation): one PEP asking about many resources in one call ----------------
    BATCH_FIELDS = ("session_token", "session_ref", "subject", "action", "resource", "context", "supported_obligations")

    def decide_batch(self, call: Call, requests: list[dict]) -> dict:
        """Evaluates a batch of decision requests in one call, sharing the compiled bundle (the compilation cost is
        paid once). Each request is decided, evidenced and authorized independently — a batch never widens what any
        single request is allowed to do. For UIs listing many resources this is the difference between one call and N."""
        if not isinstance(requests, list) or not 1 <= len(requests) <= 500:
            raise InvalidRequest("requests must be a list of 1–500 decision requests")
        bundle = self.policy.bundle(call)
        t0 = self.clock.now()
        results = []
        for i, r in enumerate(requests):
            if not isinstance(r, dict):
                raise InvalidRequest(f"request {i} must be an object")
            req = {k: v for k, v in r.items() if k in self.BATCH_FIELDS}
            if not req.get("action"):
                raise InvalidRequest(f"request {i} needs an action")
            res = req.get("resource") or {}
            if not res.get("type") or not res.get("scope"):
                raise InvalidRequest(f"request {i} needs resource.type and resource.scope")
            results.append(self._decide(call, req, bundle=bundle))
        counts = {}
        for r in results:
            counts[r["outcome"]] = counts.get(r["outcome"], 0) + 1
        return {"mode": "batch", "requests": len(results), "outcomes": counts,
                "cached": sum(1 for r in results if r.get("cached")),
                "latency_ms": round((self.clock.now() - t0) / 1e6, 3), "results": results}

    def cache_stats(self) -> dict | None:
        return self.cache.stats() if self.cache is not None else None

    @staticmethod
    def _result(outcome, step, reasons, trace, **extra):
        summary = {"PERMIT": "Allowed.", "PERMIT_WITH_OBLIGATIONS": "Allowed, with conditions the application must apply.",
                   "DENY": "Not allowed.", "CHALLENGE": "Additional verification is required.",
                   "DEFER": "This request needs review before it can proceed.", "INDETERMINATE": "No decision could be made."}[outcome]
        res = {"outcome": outcome, "deciding_step": step, "obligations": extra.pop("obligations", []),
               "explanation": {"summary": summary, "reasons": reasons}}
        res.update(extra)
        return res

    # ---- §24.4.1 Simulate, ReverseQuery and per-subject action listing (no evidence, no side effects) ----------------
    def _dry(self, call: Call, request: dict, bundle=None) -> dict:
        trace = {"decision_id": "simulation", "pep": call.actor, "request_digest": digest(request)}
        try:
            out = self._evaluate(call, request, trace, bundle=bundle)
        except (InvalidRequest, Unauthenticated, NotFound) as ex:
            out = self._result("DENY", "NORMALIZE", [f"{type(ex).__name__}: {ex.message}"], trace)
        return {k: out.get(k) for k in ("outcome", "deciding_step", "obligations", "matched_rules", "challenge")} | \
            {"reasons": out["explanation"]["reasons"]}

    def simulate(self, call: Call, policy_name: str, requests: list[dict]) -> dict:
        """Evaluates each request against the live bundle and against the bundle with `policy_name`'s draft active, and
        reports what would change. Requests name a subject (the policy layer and the subject's roles, attributes and
        relationships are evaluated; session-based trust and risk gates are not, since no session is involved)."""
        if not isinstance(requests, list) or not 1 <= len(requests) <= 500:
            raise InvalidRequest("requests must be a list of 1–500 decision requests")
        candidate = self.policy.candidate_bundle(call, policy_name)
        rows, changed = [], 0
        for i, r in enumerate(requests):
            if not isinstance(r, dict) or not r.get("subject"):
                raise InvalidRequest(f"request {i} needs a subject")
            r = {k: v for k, v in r.items() if k in ("subject", "action", "resource", "context", "supported_obligations")}
            now_, then = self._dry(call, r), self._dry(call, r, bundle=candidate)
            diff = now_["outcome"] != then["outcome"]
            changed += diff
            rows.append({"index": i, "subject": r["subject"], "action": r.get("action"), "current": now_, "with_draft": then, "changed": diff})
        return {"policy": policy_name, "candidate_bundle": candidate[1], "requests": len(rows), "changed": changed, "results": rows}

    def who_can(self, call: Call, action: str, resource: dict, limit: int = 2000) -> dict:
        """ReverseQuery: the active principals whose roles, grants and attributes let them perform `action` on `resource`,
        evaluated by the engine itself rather than approximated from role definitions."""
        self.entitlements.action(call, action)
        out, scanned = [], 0
        for uid in self.identity.principals_in_state(call, "ACTIVE")[:limit]:
            scanned += 1
            d = self._dry(call, {"subject": uid, "action": action, "resource": resource, "supported_obligations": ["LOG_ENHANCED",
                                                                                                                  "RECORD_SESSION"]})
            if d["outcome"] in ("PERMIT", "PERMIT_WITH_OBLIGATIONS", "CHALLENGE"):
                out.append({"principal": uid, "outcome": d["outcome"], "matched_rules": d["matched_rules"]})
        return {"action": action, "resource": resource, "scanned": scanned, "subjects": out}

    def actions_for(self, call: Call, subject: str, resource: dict) -> dict:
        """What can this subject do on this resource? Every registered action evaluated (partial evaluation by action)."""
        allowed = []
        for a in sorted(self.entitlements.all_actions(call), key=lambda a: a["code"]):
            d = self._dry(call, {"subject": subject, "action": a["code"], "resource": resource,
                                 "supported_obligations": ["LOG_ENHANCED", "RECORD_SESSION"]})
            if d["outcome"] in ("PERMIT", "PERMIT_WITH_OBLIGATIONS", "CHALLENGE"):
                allowed.append({"action": a["code"], "outcome": d["outcome"]})
        return {"subject": subject, "resource": resource, "actions": allowed}

    def _evaluate(self, call: Call, req: dict, trace: dict, bundle=None) -> dict:
        # 1. normalize
        action_code = req.get("action")
        if not action_code:
            raise InvalidRequest("action is required")
        action = self.entitlements.action(call, action_code)
        resource = req.get("resource") or {}
        if not resource.get("type") or not resource.get("scope"):
            raise InvalidRequest("resource.type and resource.scope are required")
        self.tenancy.scope(call, resource["scope"])
        ctx_in = req.get("context") or {}
        device_id, ip = ctx_in.get("device_id"), ctx_in.get("ip")
        supported = set(req.get("supported_obligations") or [])

        # 3. subject state (session or machine principal)
        session = None
        if req.get("session_token"):
            session = self.authn.validate(call, req["session_token"])
            subject_uid = session["principal"]
        elif req.get("session_ref"):                 # internal callers only (federation refresh); the PEP API strips it
            session = self.authn.session_by_ref(call, req["session_ref"])
            subject_uid = session["principal"]
        elif req.get("subject"):
            subject_uid = req["subject"]
        else:
            raise InvalidRequest("session_token or subject is required")
        principal = self.identity.get(call, subject_uid)
        trace["subject"] = subject_uid
        if principal["state"] != "ACTIVE":
            return self._result("DENY", "SUBJECT_STATE", [f"subject is {principal['state']}"], trace)
        machine = session is None

        # 4. authority: only grants with valid chains to the root count
        roles = self.entitlements.effective_roles(call, subject_uid)
        admin_grant = self.authority.admin_permitted(call, subject_uid, action_code, resource["scope"]) if action["admin"] else None
        until = [r["valid_until"] for r in roles] + ([self.authority.grants.get(call, admin_grant)[0]["valid_until"]] if admin_grant else [])
        trace["grants_until"] = min((u for u in until if u is not None), default=None)      # a cached decision ends with them
        scopes = {resource["scope"]} | {r["scope"] for r in roles}
        parents, ceilings = self.tenancy.scope_data(call, scopes)

        # 5. compliance gate: residency
        if resource.get("sovereign") and resource["sovereign"] != call.ctx.sovereign:
            return self._result("DENY", "COMPLIANCE", ["resource is outside this sovereign domain (LAW 8)"], trace)
        # 5b. compliance gate: lawful basis for processing a data subject's personal data (LAW 7)
        if resource.get("data_subject") and self.consent is not None:
            purpose = ctx_in.get("purpose")
            if not purpose:
                return self._result("DENY", "COMPLIANCE", ["processing personal data needs a declared purpose (LAW 7)"], trace)
            ok, why = self.consent.permits(call, resource["data_subject"], purpose)
            if not ok:
                return self._result("DENY", "COMPLIANCE", [why], trace)
            trace["lawful_basis"] = why

        # 7–8. trust and risk (inputs to policy and to the combination step)
        profile = None if machine else self.authn.profile(call, subject_uid)
        trust = None if machine else self.trust.evaluate(principal, session, profile, device_id)
        purpose = "ADMIN" if action["admin"] else "ACCESS"
        trust_p = trust[purpose] if trust else None
        risk_factors = self.risk.factors(session, profile, device_id, ip)
        for provider in self.risk_providers:
            risk_factors += provider(call, subject_uid, ip)
        model_scores = None
        if self.model_scorer is not None:       # §24.4.1 ensemble: registered models score the same signals
            feats = {f["code"]: f["x"] for f in risk_factors}
            feats.update({"action": action_code, "criticality": action["criticality"],
                          "classification": resource.get("classification", "INTERNAL")})
            model_scores = self.model_scorer(call, feats)
        risk = self.risk.assess(risk_factors,
                                trust["ACCESS"] if trust else None, action, resource.get("classification", "INTERNAL"),
                                model_scores=model_scores)
        if machine:
            risk = dict(risk, treatment="PERMIT", note="machine client: risk treatment not applied in this slice")
        trace["trust_summary"] = {p: {"level": t["level"], "score": t["score"], "confidence": t["confidence"]}
                                  for p, t in (trust or {}).items()}
        trace["risk_summary"] = {k: risk[k] for k in ("level", "score", "likelihood", "impact", "treatment")}
        trace["risk_summary"]["factors"] = {f["code"]: f["x"] for f in risk["factors"]}

        # 6. policy (CPL bundle: platform + roles + tenant policies)
        bundle, bundle_digest, _ = bundle or self.policy.bundle(call)
        attrs = {
            "subject": {"uid": cpl.values.UID(subject_uid), "type": cpl.values.Code(principal["principal_type"]),
                        "department": self.identity.attr(principal, "department"), "title": self.identity.attr(principal, "title"),
                        "employment_type": self.identity.attr(principal, "employment_type"),
                        "admin_permitted": admin_grant is not None},
            "resource": {k: (cpl.values.UID(v) if k in ("uid", "scope", "owner") else cpl.values.Code(v) if k == "classification" else v)
                         for k, v in resource.items() if k in RESOURCE_FIELDS and v is not None},
            "action": {"code": cpl.values.Code(action_code), "admin": action["admin"], "criticality": cpl.values.Code(action["criticality"]),
                       "side_effect_class": cpl.values.Code(action["side_effect_class"])},
            "context": {"time": cpl.values.Timestamp(self.clock.now()), "ip": ip, "device_id": device_id,
                        "channel": cpl.values.Code(ctx_in["channel"]) if ctx_in.get("channel") else None, "ticket": ctx_in.get("ticket")},
        }
        attrs["subject"] = {k: v for k, v in attrs["subject"].items() if v is not None}
        attrs["context"] = {k: v for k, v in attrs["context"].items() if v is not None}
        if machine:
            attrs["session"] = {"aal": cpl.values.Code("AAL2"), "phishing_resistant": False}
        else:
            attrs["session"] = {"aal": cpl.values.Code(session["aal"]), "phishing_resistant": session["phishing_resistant"],
                                "device_known": bool(device_id and device_id in profile["devices"])}
        data = {"roles": [{"principal": subject_uid, "role": r["role"], "scope": r["scope"]} for r in roles],
                "scopes": parents, "ceilings": ceilings, "trust": {p: t["level"] for p, t in (trust or {}).items()},
                "risk_level": risk["level"], "graph": self.relationships.edges_for(call, [subject_uid])}
        pol = cpl.decide(bundle, {"attributes": attrs, "data": data})
        versions = {"policy_bundle": bundle_digest, "trust_model": TRUST_MODEL, "risk_model": risk["model"], "engine": "cpl-ref-1.0"}
        common = {"versions": versions, "matched_rules": pol["matched_rules"],
                  "trust": trust_p and {"level": trust_p["level"], "required": TRUST_REQUIRED[action["criticality"]]},
                  "risk": {"level": risk["level"], "treatment": risk["treatment"]}}

        # 9. combine (§13.8.2)
        reasons = list(pol["explanations"])
        p_out = pol["outcome"]
        if p_out == "INDETERMINATE":
            return self._result("DENY", "POLICY", reasons + ["policy evaluation was indeterminate (fail closed)"], trace, **common)
        if p_out == "DENY":
            if pol["deciding"] == "DEFAULT_DENY":
                reasons.append("no policy or role permits this action")
            return self._result("DENY", "POLICY", reasons, trace, **common)
        challenge = pol.get("challenge")
        obligations = [o["type"] for o in pol["obligations"]]
        # access granted through a just-in-time elevation or break-glass role is recorded (§19.4 PAM, CCS-07)
        elevated = {f"role.{r['role']}" for r in roles if r["source"] in ("JIT", "BREAK_GLASS")}
        if elevated and any(m.split("@", 1)[0] in elevated for m in pol["matched_rules"]):
            obligations.append("RECORD_SESSION")

        treatment = risk["treatment"]
        if treatment == "DENY":
            return self._result("DENY", "RISK", [f"risk {risk['level']} is too high for this action"], trace, **common)
        need_strong = treatment == "CHALLENGE_STRONG" or (treatment == "CHALLENGE" and AAL_RANK[attrs["session"]["aal"].value] < 2)
        if treatment in ("CHALLENGE", "CHALLENGE_STRONG") and not machine:
            if treatment == "CHALLENGE_STRONG" and session["phishing_resistant"]:
                need_strong = False
            if treatment == "CHALLENGE" and AAL_RANK[session["aal"]] >= 2:
                need_strong = False
            if need_strong:
                req_ = {"aal": "AAL2", "methods": ["DEVICE_KEY"]} if treatment == "CHALLENGE_STRONG" else {"aal": "AAL2", "methods": None}
                challenge = _merge_challenge(challenge, req_)
                reasons.append(f"risk {risk['level']} requires {'phishing-resistant ' if treatment == 'CHALLENGE_STRONG' else ''}step-up")
        if treatment == "MONITOR":
            obligations.append("LOG_ENHANCED")
        if treatment == "PERMIT_OBLIGATED":
            obligations.append("RECORD_SESSION")

        if not machine and action["criticality"] == "CRITICAL" and not session["phishing_resistant"]:
            challenge = _merge_challenge(challenge, {"aal": "AAL2", "methods": ["DEVICE_KEY"]})
            reasons.append("critical actions require a phishing-resistant sign-in")
        if trust_p:
            required = TRUST_REQUIRED[action["criticality"]]
            if RANK[trust_p["level"]] < RANK[required]:
                if not session["phishing_resistant"]:
                    challenge = _merge_challenge(challenge, {"aal": "AAL2", "methods": ["DEVICE_KEY"]})
                    reasons.append(f"trust {trust_p['level']} is below the required {required}; a stronger sign-in raises it")
                else:
                    return self._result("DENY", "TRUST", [f"trust {trust_p['level']} is below the required {required}"], trace, **common)

        if p_out == "DEFER" or treatment == "DEFER":
            queues = (pol.get("defer") or {}).get("queues") or ["SECURITY_REVIEW"]
            return self._result("DEFER", "POLICY" if p_out == "DEFER" else "RISK", reasons or ["review required"], trace,
                                defer={"queues": queues}, **common)
        if challenge is not None or p_out == "CHALLENGE":
            challenge = challenge or {"aal": "AAL2", "methods": None}
            if challenge.get("methods") == []:
                return self._result("DENY", "COMBINE", reasons + ["no sign-in method satisfies every step-up requirement"], trace, **common)
            return self._result("CHALLENGE", "COMBINE" if p_out != "CHALLENGE" else "POLICY", reasons or ["step-up required"], trace,
                                challenge=challenge, **common)

        # 10. obligation feasibility
        obligations = sorted(set(obligations))
        unsupported = [o for o in obligations if o not in supported]
        if unsupported:
            return self._result("DENY", "OBLIGATIONS", [f"the application cannot enforce: {', '.join(unsupported)}"], trace, **common)
        outcome = "PERMIT_WITH_OBLIGATIONS" if obligations else "PERMIT"
        return self._result(outcome, "COMBINE", reasons or ["permitted"], trace, obligations=obligations, **common)


def _merge_challenge(a: dict | None, b: dict) -> dict:
    if a is None:
        return dict(b)
    aal = a["aal"] if AAL_RANK.get(a.get("aal") or "AAL1", 1) >= AAL_RANK.get(b.get("aal") or "AAL1", 1) else b["aal"]
    if a.get("methods") is None:
        methods = b.get("methods")
    elif b.get("methods") is None:
        methods = a["methods"]
    else:
        methods = [m for m in a["methods"] if m in b["methods"]]
    return {"aal": aal, "methods": methods}
