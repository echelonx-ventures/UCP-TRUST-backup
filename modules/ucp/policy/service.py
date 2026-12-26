"""Policy administration (architecture §05.12, §07.12, §14): versioned CPL policies with separation of
duties, plus compilation of the decision bundle (platform policies + role policies + active tenant policies).
"""
from __future__ import annotations

import json
import threading
import time

import cpl

from ..core.errors import GuardFailed, IllegalTransition, InvalidRequest, NotFound
from ..core.store import Call, Repository
from ..core.util import digest

TENANT_LAYERS = {"TENANT", "ORG_UNIT", "RESOURCE", "PRINCIPAL"}

PLATFORM_POLICIES = [
    """cpl 1.0
policy "platform.admin" v1 layer=PLATFORM kind=ACCESS {
  target: action.admin == true
  rule STEP CHALLENGE{aal: AAL2, reason: "Administrative actions need a second factor"} when session.aal < AAL2
  rule ADMIN PERMIT when subject.admin_permitted == true
    obligations: [LOG_ENHANCED]
  rule NO_AUTHORITY DENY when subject.admin_permitted == false
    explain "You have no administrative authority for this action at this scope"
}
""",
    """cpl 1.0
policy "platform.ceilings" v1 layer=PLATFORM kind=ACCESS {
  rule CEILING DENY when not within_ceiling(action.code, resource.scope)
    explain "This action is outside the ceiling set for this part of the organization"
}
""",
]

PLATFORM_POLICIES.append("""cpl 1.0
policy "platform.self_service" v1 layer=PLATFORM kind=ACCESS {
  target: action.code in [ucp:self.read, ucp:self.manage, ucp:visit.create, ucp:access_request.submit, ucp:access_request.decide, ucp:certification.decide,
                          ucp:self.elevate, ucp:self.break_glass, ucp:self.audit, ucp:self.household, ucp:self.review]
  rule SELF PERMIT when true
}
""")

ATTRIBUTES = {
    "subject.uid": "UID", "subject.type": "Code", "subject.department": "String", "subject.title": "String",
    "subject.employment_type": "String", "subject.admin_permitted": "Bool", "subject.manager": "UID",
    "resource.uid": "UID", "resource.type": "String", "resource.scope": "UID", "resource.classification": "Code",
    "resource.environment": "String", "resource.owner": "UID", "resource.name": "String",
    "action.code": "Action", "action.admin": "Bool", "action.criticality": "Code", "action.side_effect_class": "Code",
    "session.aal": "Level:AAL", "session.phishing_resistant": "Bool", "session.age": "Duration", "session.device_known": "Bool",
    "context.time": "Timestamp", "context.ip": "String", "context.device_id": "String", "context.channel": "Code",
    "context.ticket": "String",
}
CODES = ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED", "SECRET", "LOW", "MEDIUM", "HIGH", "CRITICAL", "WEB", "API", "CLI",
         "DEVICE_KEY", "PHISHING_RESISTANT", "OTP", "PASSWORD", "PRINCIPAL_OF_RECORD", "SECURITY_REVIEW", "MANAGER",
         "LOGIN", "ADMIN", "ACCESS", "READ_ONLY", "REVERSIBLE", "IRREVERSIBLE", "FINANCIAL"]
OBLIGATIONS = {"LOG_ENHANCED": {"params": {}}, "RECORD_SESSION": {"params": {}}, "NOTIFY_OWNER": {"params": {}},
               "NOTIFY_SECURITY": {"params": {}}, "HUMAN_APPROVAL": {"params": {}},
               "LIMIT_DURATION": {"params": {"max": "Duration"}, "required": ["max"]},
               "WATERMARK": {"params": {"text": "String"}}, "MASK_FIELDS": {"params": {"fields": "List<String>"}, "required": ["fields"]}}


def registry_for(actions: list[str]) -> cpl.Registry:
    return cpl.Registry({
        "attributes": {k: {"type": v, "purposes": ["ACCESS_DECISION"]} for k, v in ATTRIBUTES.items()},
        "actions": actions, "codes": CODES, "code_prefixes": ["PRN."], "obligations": OBLIGATIONS,
        "relationship_types": ["REPORTS_TO", "MEMBER_OF", "DELEGATE_OF", "BLOCKED"],
        "policy_kinds": ["ACCESS", "AUTHENTICATION", "SESSION", "PHYSICAL", "AGENT_AUTONOMY", "RISK_RESPONSE", "TRUST_REQUIREMENT"],
    })


def role_policy(role: dict) -> str:
    """Compiles a role definition into CPL (one PERMIT/DENY rule per permission statement)."""
    lines = []
    for i, p in enumerate(role["permissions"]):
        parts = [f'has_role(subject.uid, "{role["name"]}", scope=resource.scope)',
                 "action.code in [" + ", ".join(p["actions"]) + "]"]
        if p["resource_types"]:
            parts.append("resource.type in [" + ", ".join(json.dumps(t) for t in p["resource_types"]) + "]")
        if p["condition"]:
            parts.append(f"({p['condition']})")
        effect = "PERMIT" if p["effect"] == "ALLOW" else "DENY"
        rule = f"  rule {'P' if effect == 'PERMIT' else 'D'}{i} {effect} when " + " and ".join(parts)
        if effect == "PERMIT" and role["obligations"]:
            rule += " obligations: [" + ", ".join(role["obligations"]) + "]"
        if effect == "DENY":
            rule += f' explain "The role {role["name"]} explicitly denies this action"'
        lines.append(rule)
    return f'cpl 1.0\npolicy "role.{role["name"]}" v{role["version"]} layer=TENANT kind=ACCESS {{\n' + "\n".join(lines) + "\n}\n"


BUNDLE_TTL_S = 30


class PolicyService:
    def __init__(self, store, entitlements, clock):
        self.entitlements = entitlements
        self.clock = clock
        self.policies = Repository(store, "policy", clock, on_write=entitlements.catalog_gen.bump)
        self._cache: dict = {}
        self._current: dict = {}            # tenant -> (generation, loaded_at, bundle, key, sources)
        self._lock = threading.Lock()
        self.catalog_hooks: list = []       # fn(call) before a bundle is built: the container registers platform actions an
                                            # existing tenant is missing after an upgrade (its policies reference them)

    def _registry(self, call: Call) -> cpl.Registry:
        return registry_for([a["code"] for a in self.entitlements.all_actions(call)])

    def check_source(self, call: Call, source: str, layer: str) -> list[str]:
        try:
            doc = cpl.parse(source)
        except cpl.ParseError as ex:
            return [f"PARSE: {ex}"]
        issues = [str(i) for i in cpl.check(doc, self._registry(call))]
        for it in doc.items:
            lyr = getattr(it, "layer", None) or "TENANT"
            if lyr != layer:
                issues.append(f"layer {lyr} in source differs from the policy's declared layer {layer}")
        return issues

    # ---- lifecycle ------------------------------------------------------------------------
    def save_draft(self, call: Call, name: str, layer: str, source: str) -> dict:
        if layer not in TENANT_LAYERS:
            raise InvalidRequest(f"tenants may author layers {sorted(TENANT_LAYERS)} only")
        if not name or len(name) > 100:
            raise InvalidRequest("policy name is required")
        draft = {"source": source, "author": call.actor, "state": "DRAFT", "issues": [], "approvals": []}
        try:
            doc, v = self.policies.get(call, name)
            if doc["layer"] != layer:
                raise InvalidRequest("a policy's layer cannot change")
            draft["version"] = (doc["active"]["version"] if doc["active"] else 0) + 1
            doc["draft"] = draft
            self.policies.update(call, name, v, doc, "policy.drafted", {"policy": name, "version": draft["version"]})
        except NotFound:
            draft["version"] = 1
            doc = {"name": name, "layer": layer, "state": "DRAFT", "active": None, "draft": draft, "history": []}
            self.policies.create(call, name, doc, "policy.drafted", {"policy": name, "version": 1})
        return doc

    def _draft_step(self, call: Call, name: str, expect: tuple, new_state: str, event: str, check=None) -> dict:
        doc, v = self.policies.get(call, name)
        d = doc.get("draft")
        if not d or d["state"] not in expect:
            raise IllegalTransition(f"policy {name}: draft is {d['state'] if d else 'absent'}, expected {' or '.join(expect)}")
        if check:
            check(doc, d)
        d["state"] = new_state
        self.policies.update(call, name, v, doc, event, {"policy": name, "version": d["version"]},
                             evidence={"evidence_class": "GOVERNANCE"})
        return doc

    def validate(self, call: Call, name: str) -> dict:
        doc, _ = self.policies.get(call, name)
        if not doc.get("draft"):
            raise IllegalTransition("no draft to validate")
        issues = self.check_source(call, doc["draft"]["source"], doc["layer"])

        def apply(doc, d):
            d["issues"] = issues
        return self._draft_step(call, name, ("DRAFT", "VALIDATED"), "DRAFT" if issues else "VALIDATED", "policy.validated", apply)

    def submit(self, call: Call, name: str) -> dict:
        def must_author(doc, d):
            if d["author"] != call.actor:
                raise GuardFailed("only the author can submit a draft")
        return self._draft_step(call, name, ("VALIDATED",), "IN_REVIEW", "policy.submitted", must_author)

    def approve(self, call: Call, name: str) -> dict:
        def sod(doc, d):
            if d["author"] == call.actor:
                raise GuardFailed("the author cannot approve their own policy (LAW 10)")
            d["approvals"].append({"approver": call.actor, "at": self.clock.now()})
        return self._draft_step(call, name, ("IN_REVIEW",), "APPROVED", "policy.approved", sod)

    def activate(self, call: Call, name: str, mode: str = "ENFORCE") -> dict:
        doc, v = self.policies.get(call, name)
        d = doc.get("draft")
        if not d or d["state"] != "APPROVED":
            raise IllegalTransition("only an approved draft can be activated")
        issues = self.check_source(call, d["source"], doc["layer"])
        if issues:
            raise GuardFailed("policy no longer compiles against the current registry", issues=issues)
        if doc["active"]:
            doc["history"].append(doc["active"])
        doc["active"] = {"version": d["version"], "source": d["source"], "author": d["author"],
                         "approvals": d["approvals"], "activated_at": self.clock.now(), "mode": mode}
        doc["draft"] = None
        doc["state"] = "ACTIVE"
        self.policies.update(call, name, v, doc, "policy.activated", {"policy": name, "version": doc["active"]["version"], "mode": mode},
                             evidence={"evidence_class": "GOVERNANCE"})
        return doc

    def rollback(self, call: Call, name: str) -> dict:
        doc, v = self.policies.get(call, name)
        if not doc["history"]:
            raise GuardFailed("no previous version to roll back to")
        prev = doc["history"].pop()
        rolled = doc["active"]["version"] if doc["active"] else None
        doc["active"] = dict(prev, activated_at=self.clock.now())
        self.policies.update(call, name, v, doc, "policy.rolled_back", {"policy": name, "from_version": rolled, "to_version": prev["version"]},
                             evidence={"evidence_class": "GOVERNANCE"})
        return doc

    def get(self, call: Call, name: str) -> dict:
        return self.policies.get(call, name)[0]

    def list(self, call: Call) -> list[dict]:
        out = []
        for state in ("DRAFT", "ACTIVE"):
            out += [self.policies.get(call, n)[0] for n in self.policies.find(call, "state", state)]
        return out

    # ---- bundle -----------------------------------------------------------------------------
    def bundle(self, call: Call) -> tuple[cpl.Bundle, str, list[str]]:
        """The compiled bundle for the tenant. Reused while the catalog generation is unchanged (one store read per
        decision instead of reloading every role, policy and action), and rebuilt at least every BUNDLE_TTL_S so a
        process that died between a write and its generation bump cannot leave a stale bundle in place for long."""
        tkey = (call.ctx.tenant, call.ctx.sovereign)
        gen = self.entitlements.catalog_gen.current(call)
        cur = self._current.get(tkey)
        if cur and cur[0] == gen and time.monotonic() - cur[1] < BUNDLE_TTL_S:
            return cur[2], cur[3], cur[4]
        out = self._build_bundle(call)
        self._current[tkey] = (gen, time.monotonic(), *out)
        return out

    def candidate_bundle(self, call: Call, name: str) -> tuple[cpl.Bundle, str, list[str]]:
        """The bundle as it would be if policy `name`'s draft were active (for simulation). The draft must compile."""
        doc = self.get(call, name)
        if not doc.get("draft"):
            raise InvalidRequest(f"policy {name} has no draft to simulate")
        issues = self.check_source(call, doc["draft"]["source"], doc["layer"])
        if issues:
            raise InvalidRequest("the draft does not compile", issues=issues)
        return self._build_bundle(call, override=(name, doc["draft"]["source"]))

    def _build_bundle(self, call: Call, override: tuple[str, str] | None = None) -> tuple[cpl.Bundle, str, list[str]]:
        for hook in self.catalog_hooks:
            hook(call)
        sources = list(PLATFORM_POLICIES)
        sources += [role_policy(r) for r in sorted(self.entitlements.all_roles(call), key=lambda r: r["name"])]
        names = {p["name"] for p in self.list(call)}
        for p in sorted(self.list(call), key=lambda p: p["name"]):
            if override and p["name"] == override[0]:
                sources.append(override[1])
                continue
            if p["active"]:
                src = p["active"]["source"]
                if p["active"]["mode"] == "MONITOR":
                    src = src.replace(" layer=", " mode=MONITOR layer=", 1)
                sources.append(src)
        if override and override[0] not in names:
            sources.append(override[1])
        actions = sorted(a["code"] for a in self.entitlements.all_actions(call))
        key = digest({"sources": sources, "actions": actions})
        with self._lock:
            hit = self._cache.get((call.ctx.tenant, key))
            if hit is None:
                hit = cpl.compile_policies(sources, registry_for(actions))
                self._cache[(call.ctx.tenant, key)] = hit
        return hit, key, sources
