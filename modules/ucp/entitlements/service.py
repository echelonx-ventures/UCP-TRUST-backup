"""Entitlements (architecture §05.9, §06.3.6–06.3.8): actions, roles, assignments, SoD and birthright rules.

A role assignment is an AuthorityGrant of type ROLE_ASSIGNMENT, so every assignment carries an
authority chain to the tenant root (LAW 2).
"""
from __future__ import annotations

import re

from ..core.errors import GuardFailed, InvalidRequest, NotFound, SodViolation
from ..core.store import Call, Generation, Repository

CRITICALITY = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SIDE_EFFECTS = ("READ_ONLY", "REVERSIBLE", "IRREVERSIBLE", "FINANCIAL")
ACTION_RE = re.compile(r"^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,62}$")
OBLIGATIONS = ("LOG_ENHANCED", "RECORD_SESSION", "NOTIFY_OWNER", "NOTIFY_SECURITY", "HUMAN_APPROVAL")


class EntitlementService:
    def __init__(self, store, authority, identity, clock):
        self.authority = authority
        self.identity = identity
        self.clock = clock
        self.catalog_gen = Generation(store, "policy-catalog", clock)   # roles, actions and policies feed the compiled bundle
        self.actions = Repository(store, "action", clock, on_write=self.catalog_gen.bump)
        self.roles = Repository(store, "role", clock, on_write=self.catalog_gen.bump)
        self.sod = Repository(store, "sod_rule", clock)
        self.birthright = Repository(store, "birthright", clock)

    # ---- action registry ----------------------------------------------------------------
    def register_action(self, call: Call, code: str, resource_types: list[str], criticality: str, side_effect: str,
                        admin: bool = False, impact: float | None = None) -> dict:
        if not ACTION_RE.match(code):
            raise InvalidRequest("action code must look like namespace:resource.verb")
        if criticality not in CRITICALITY or side_effect not in SIDE_EFFECTS:
            raise InvalidRequest("invalid criticality or side-effect class")
        default_impact = {"READ_ONLY": 0.1, "REVERSIBLE": 0.3, "IRREVERSIBLE": 0.6, "FINANCIAL": 0.6}[side_effect]
        doc = {"code": code, "resource_types": resource_types, "criticality": criticality, "side_effect_class": side_effect,
               "admin": admin, "impact": impact if impact is not None else (0.7 if admin else default_impact), "state": "ACTIVE"}
        self.actions.create(call, code, doc, "registry.action.entry_registered", {"action": code, "criticality": criticality})
        return doc

    def action(self, call: Call, code: str) -> dict:
        try:
            return self.actions.get(call, code)[0]
        except NotFound:
            raise InvalidRequest(f"action {code} is not registered") from None

    def all_actions(self, call: Call) -> list[dict]:
        return [self.actions.get(call, c)[0] for c in self.actions.find(call, "state", "ACTIVE")]

    # ---- roles ----------------------------------------------------------------------------
    def define_role(self, call: Call, name: str, permissions: list[dict], risk_rating: str, owner: str,
                    requestable: bool = True, max_assignment_days: int | None = None, obligations: list[str] | None = None) -> dict:
        if not NAME_RE.match(name):
            raise InvalidRequest("role name must be lower-case letters, digits, '-' or '_' (2–63 characters)")
        if risk_rating not in CRITICALITY:
            raise InvalidRequest("risk_rating must be LOW, MEDIUM, HIGH or CRITICAL")
        self.identity.get(call, owner)
        perms = self._validate_permissions(call, permissions)
        for o in obligations or []:
            if o not in OBLIGATIONS:
                raise InvalidRequest(f"unknown obligation {o}")
        try:
            doc, v = self.roles.get(call, name)
            doc.update(permissions=perms, risk_rating=risk_rating, owner=owner, requestable=requestable,
                       max_assignment_days=max_assignment_days, obligations=obligations or [])
            doc["version"] += 1
            self.roles.update(call, name, v, doc, "entitlement.role.versioned", {"role": name, "version": doc["version"]})
        except NotFound:
            doc = {"name": name, "version": 1, "permissions": perms, "risk_rating": risk_rating, "owner": owner,
                   "requestable": requestable, "max_assignment_days": max_assignment_days, "obligations": obligations or [],
                   "state": "ACTIVE"}
            self.roles.create(call, name, doc, "entitlement.role.defined", {"role": name, "risk_rating": risk_rating})
        return doc

    def _validate_permissions(self, call: Call, permissions: list[dict]) -> list[dict]:
        out = []
        for p in permissions:
            effect = p.get("effect", "ALLOW")
            if effect not in ("ALLOW", "DENY"):
                raise InvalidRequest("permission effect must be ALLOW or DENY")
            actions = p.get("actions") or []
            if not actions:
                raise InvalidRequest("a permission needs at least one action")
            for a in actions:
                self.action(call, a)
            rtypes = p.get("resource_types") or []
            for rt in rtypes:
                if not re.match(r"^[a-z][a-z0-9_-]{0,62}$", rt):
                    raise InvalidRequest(f"invalid resource type {rt}")
            cond = p.get("condition")
            if cond is not None and (not isinstance(cond, str) or len(cond) > 2000):
                raise InvalidRequest("condition must be a CPL expression string")
            out.append({"effect": effect, "actions": actions, "resource_types": rtypes, "condition": cond})
        return out

    def role(self, call: Call, name: str) -> dict:
        return self.roles.get(call, name)[0]

    def all_sod(self, call: Call) -> list[dict]:
        return [self.sod.get(call, n)[0] for n in self.sod.find(call, "state", "ACTIVE")]

    def all_birthright(self, call: Call) -> list[dict]:
        return [self.birthright.get(call, n)[0] for n in self.birthright.find(call, "state", "ACTIVE")]

    def all_roles(self, call: Call) -> list[dict]:
        return [self.roles.get(call, n)[0] for n in self.roles.find(call, "state", "ACTIVE")]

    # ---- SoD ---------------------------------------------------------------------------------
    def define_sod(self, call: Call, name: str, roles: list[str], severity: str = "HIGH") -> dict:
        if len(set(roles)) < 2:
            raise InvalidRequest("an SoD rule needs at least two distinct roles")
        for r in roles:
            self.role(call, r)
        doc = {"name": name, "roles": sorted(set(roles)), "severity": severity, "state": "ACTIVE"}
        self.sod.create(call, name, doc, "governance.sod.rule_defined", {"rule": name, "roles": doc["roles"]})
        return doc

    def sod_violations(self, call: Call, principal: str, new_role: str) -> list[dict]:
        held = {r["role"] for r in self.effective_roles(call, principal)}
        out = []
        for n in self.sod.find(call, "state", "ACTIVE"):
            rule = self.sod.get(call, n)[0]
            if new_role in rule["roles"]:
                conflicts = sorted((held & set(rule["roles"])) - {new_role})
                if conflicts:
                    out.append({"rule": rule["name"], "conflicts_with": conflicts, "severity": rule["severity"]})
        return out

    # ---- assignments -------------------------------------------------------------------------
    def assign(self, call: Call, issuer_grant: str, principal: str, role: str, scope: str, valid_until: int | None = None,
               source: str = "DIRECT", justification: str = "", approvals: list | None = None, sod_exception: str | None = None) -> str:
        r = self.role(call, role)
        if r["state"] != "ACTIVE":
            raise GuardFailed("role is not active")
        if r["max_assignment_days"]:
            limit = self.clock.now() + r["max_assignment_days"] * 86_400_000_000_000
            if valid_until is None or valid_until > limit:
                valid_until = limit
        if any(a["role"] == role and a["scope"] == scope for a in self.effective_roles(call, principal)):
            raise GuardFailed("the principal already holds this role at this scope")
        violations = self.sod_violations(call, principal, role)
        if violations and not sod_exception:
            raise SodViolation("assignment would violate segregation of duties", violations=violations)
        return self.authority.issue(call, issuer_grant, principal, "ROLE_ASSIGNMENT",
                                    {"role": role, "role_version": r["version"], "sod_exception": sod_exception},
                                    scope, valid_until=valid_until, justification=justification, source=source, approvals=approvals)

    def effective_roles(self, call: Call, principal: str) -> list[dict]:
        return [{"role": g["payload"]["role"], "scope": g["scope"], "grant": g["uid"], "source": g["source"],
                 "valid_until": g["valid_until"]} for g in self.authority.grants_of(call, principal, "ROLE_ASSIGNMENT")]

    # ---- birthright ----------------------------------------------------------------------------
    def set_birthright(self, call: Call, department: str, roles: list[dict]) -> dict:
        if not isinstance(roles, list) or not all(isinstance(r, dict) and r.get("role") for r in roles):
            raise InvalidRequest("roles must be a list of {role, scope?} entries (no scope means the tenant root)")
        roles = [{"role": r["role"], "scope": r.get("scope")} for r in roles]
        for r in roles:
            self.role(call, r["role"])
        key = department.casefold()
        try:
            doc, v = self.birthright.get(call, key)
            doc["roles"] = roles
            self.birthright.update(call, key, v, doc, "entitlement.birthright.changed", {"department": department})
        except NotFound:
            doc = {"department": department, "roles": roles, "state": "ACTIVE"}
            self.birthright.create(call, key, doc, "entitlement.birthright.defined", {"department": department})
        return doc

    def birthright_for(self, call: Call, department: str | None) -> list[dict]:
        if not department:
            return []
        try:
            return self.birthright.get(call, department.casefold())[0]["roles"]
        except NotFound:
            return []
