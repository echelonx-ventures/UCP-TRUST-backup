"""Tenancy (architecture §05.6, §06.10): tenants, the scope tree and authority ceilings."""
from __future__ import annotations

import re

from ucp_contracts import Ctx

from ..core.errors import ConflictVersion, GuardFailed, IllegalTransition, InvalidRequest, NotFound
from ..core.store import Call, Repository
from ..core.util import local_id, new_uid

NODE_TYPES = {"TENANT", "ORG", "OU", "ACCOUNT", "PROJECT", "ENVIRONMENT", "SITE", "BUILDING", "FLOOR", "ZONE"}   # spatial nodes: §21.1

# Isolation tiers (§04 TEN.3.1, CCS-38). Chosen at tenant creation; a change is governed: a tenant administrator asks for
# it and the platform operator decides, because a tier is what the tenant pays for and what the operator must provide. Each tier states the guarantees a deployment must give a tenant at that tier, and the controls the
# platform applies itself: the rate-limit multiplier on the tenant's token buckets, the quota envelope, and whether
# the tenant's keys live in a dedicated key domain.
TIERS = {
    "I1": {"name": "Shared", "key_domain": "shared", "rate_multiplier": 1.0,
           "quotas": {"decisions_per_second": 200, "storage_gb": 50, "sessions_per_principal": 20},
           "guarantees": ["Logical isolation on shared infrastructure", "Tenant predicate on every store operation",
                          "Tenant-scoped data keys", "Per-tenant rate limits and quotas"]},
    "I2": {"name": "Shared, dedicated key namespace", "key_domain": "shared", "rate_multiplier": 2.0,
           "quotas": {"decisions_per_second": 1000, "storage_gb": 250, "sessions_per_principal": 50},
           "guarantees": ["I1, plus a dedicated key namespace and search index partition",
                          "Noisy-neighbour protection on read and write paths"]},
    "I3": {"name": "Dedicated partition", "key_domain": "dedicated", "rate_multiplier": 5.0,
           "quotas": {"decisions_per_second": 5000, "storage_gb": 2000, "sessions_per_principal": 200},
           "guarantees": ["Dedicated logical store partition and key domain (own tenant key hierarchy)",
                          "Dedicated quota pool, not shared with other tenants", "Job scheduler isolation"]},
    "I4": {"name": "Dedicated infrastructure", "key_domain": "dedicated", "rate_multiplier": 20.0,
           "quotas": {"decisions_per_second": 25000, "storage_gb": 20000, "sessions_per_principal": 1000},
           "guarantees": ["Dedicated store and compute deployment (no other tenant on it)",
                          "Dedicated HSM key partition", "Independent scaling and upgrade cadence"]},
    "I5": {"name": "Sovereign cell", "key_domain": "dedicated", "rate_multiplier": 100.0,
           "quotas": {"decisions_per_second": 100000, "storage_gb": 200000, "sessions_per_principal": 10000},
           "guarantees": ["Dedicated control plane and data plane", "Data residency guarantees enforced by placement",
                          "Separate root of authority; air-gapped operation supported"]},
}
TIER_CACHE_NS = 30_000_000_000            # how long a process may go on using a tier another process changed
OPERATOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{1,63}$")
TIER_ORDER = {t: i for i, t in enumerate(("I1", "I2", "I3", "I4", "I5"))}


class TenancyService:
    def __init__(self, store, clock):
        self.clock = clock
        self.store = store
        self.tenants = Repository(store, "tenant", clock)
        self.scopes = Repository(store, "scope", clock)
        self.changes = Repository(store, "tier_change", clock)
        self._tier_cache: dict = {}        # (tenant, sovereign) -> (tier doc, read at)

    @staticmethod
    def platform_call(sovereign: str) -> Call:
        return Call(ctx=Ctx("platform", sovereign), actor=f"urn:ucp:system:{sovereign}:platform:tenancy")

    def create_tenant_record(self, name: str, sovereign: str, isolation_tier: str = "I1") -> tuple[str, Ctx]:
        if not name or len(name) > 128:
            raise InvalidRequest("tenant name is required (max 128 characters)")
        if isolation_tier not in TIERS:
            raise InvalidRequest(f"isolation tier must be one of {sorted(TIERS)}")
        tid = local_id(self.clock.now())
        pc = self.platform_call(sovereign)
        self.tenants.create(pc, tid, {"tenant": tid, "name": name, "sovereign": sovereign, "state": "PROVISIONING",
                                      "isolation_tier": isolation_tier, "isolation": self._tier_config(isolation_tier),
                                      "created_at": self.clock.now()}, "tenant.created",
                             {"isolation_tier": isolation_tier, "sovereign_domain": sovereign})
        return tid, Ctx(tid, sovereign)

    def _tier_config(self, tier: str) -> dict:
        t = TIERS[tier]
        return {"tier": tier, "name": t["name"], "key_domain": t["key_domain"], "rate_multiplier": t["rate_multiplier"],
                "quotas": dict(t["quotas"]), "guarantees": list(t["guarantees"])}

    def key_domain(self, sovereign: str, tid: str, tier: str | None = None) -> str:
        """The key manager domain a tenant's keys live in: shared by sovereign domain, or dedicated from tier I3 up."""
        tier = tier if tier is not None else self.tenant(sovereign, tid).get("isolation_tier", "I1")
        return f"kd-{sovereign}-{tid}" if TIERS[tier]["key_domain"] == "dedicated" else f"kd-{sovereign}"

    # ---- tier transitions (governed: proposed by a tenant administrator, decided by the platform operator) -----------
    @staticmethod
    def operator_call(ctx: Ctx, operator: str) -> Call:
        """A platform operator acting on a tenant. The platform key authenticates the operator's side; the name is what the
        operator states, recorded so the tenant's evidence shows who decided."""
        if not isinstance(operator, str) or not OPERATOR_RE.match(operator):
            raise InvalidRequest("operator must name the person deciding (letters, digits, '.', '_', '@' or '-')")
        return Call(ctx=ctx, actor=f"urn:ucp:system:{ctx.sovereign}:platform:operator:{operator}")

    @staticmethod
    def _need_operator(call: Call) -> None:
        if not call.actor.startswith(f"urn:ucp:system:{call.ctx.sovereign}:platform:operator:"):
            raise GuardFailed("only the platform operator can decide a tier change")

    def propose_tier(self, call: Call, tier: str, basis: str) -> dict:
        if tier not in TIERS:
            raise InvalidRequest(f"isolation tier must be one of {sorted(TIERS)}")
        if not basis:
            raise InvalidRequest("a tier change needs a business basis")
        doc = self.tenant(call.ctx.sovereign, call.ctx.tenant)
        if doc["isolation_tier"] == tier:
            raise InvalidRequest(f"the tenant is already on tier {tier}")
        for u in self.changes.find(call, "state", "PENDING"):
            c = self.changes.get(call, u)[0]
            if c["to_tier"] == tier:
                raise GuardFailed("a change to this tier is already pending")
        uid = new_uid("tier_change", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        stricter = TIER_ORDER[tier] > TIER_ORDER[doc["isolation_tier"]]
        out = {"uid": uid, "from_tier": doc["isolation_tier"], "to_tier": tier, "basis": basis,
               "proposed_by": call.actor, "proposed_at": self.clock.now(), "state": "PENDING",
               # Raising the key-domain guarantee needs a re-key; the tenant is flagged until the rotation completes.
               "pending_rekey": stricter and self._tier_config(doc["isolation_tier"])["key_domain"] != self._tier_config(tier)["key_domain"]}
        self.changes.create(call, uid, out, "tenancy.tier.proposed", {"from": out["from_tier"], "to": tier},
                            evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid]})
        return out

    def approve_tier(self, call: Call, uid: str) -> dict:
        self._need_operator(call)
        d, v = self.changes.get(call, uid)
        if d["state"] != "PENDING":
            raise IllegalTransition(f"change is {d['state']}")
        doc = self.tenant(call.ctx.sovereign, call.ctx.tenant)
        if doc["isolation_tier"] != d["from_tier"]:
            self.changes.update(call, uid, v, {**d, "state": "SUPERSEDED"}, "tenancy.tier.superseded", {"change_ref": uid})
            raise GuardFailed("the tenant moved since this change was proposed")
        d = {**d, "state": "APPROVED", "approved_by": call.actor, "approved_at": self.clock.now()}
        self.changes.update(call, uid, v, d, "tenancy.tier.approved", {"from": d["from_tier"], "to": d["to_tier"]},
                            evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid]})
        self._apply_tier(call, d["to_tier"], pending_rekey=d["pending_rekey"])
        return self.changes.get(call, uid)[0]

    def reject_tier(self, call: Call, uid: str, reason: str) -> dict:
        d, v = self.changes.get(call, uid)
        if d["state"] != "PENDING":
            raise IllegalTransition(f"change is {d['state']}")
        if call.actor == d["proposed_by"]:
            raise GuardFailed("rejecting a change needs a second person")
        d = {**d, "state": "REJECTED", "rejected_by": call.actor, "rejected_at": self.clock.now(), "rejection": reason}
        self.changes.update(call, uid, v, d, "tenancy.tier.rejected", {"change_ref": uid})
        return d

    def complete_rekey(self, call: Call, uid: str) -> dict:
        """Clears the re-key flag after the tenant's data has been re-encrypted under the new dedicated key domain."""
        self._need_operator(call)
        d, v = self.changes.get(call, uid)
        if d["state"] != "APPROVED" or not d.get("pending_rekey"):
            raise InvalidRequest("this change is not awaiting a re-key")
        d = {**d, "pending_rekey": False, "rekey_completed_by": call.actor, "rekey_completed_at": self.clock.now()}
        self.changes.update(call, uid, v, d, "tenancy.tier.rekey_completed", {"change_ref": uid})
        self._tier_cache.pop((call.ctx.tenant, call.ctx.sovereign), None)
        return self.changes.get(call, uid)[0]

    def _apply_tier(self, call: Call, tier: str, pending_rekey: bool = False) -> dict:
        pc = self.platform_call(call.ctx.sovereign)
        doc, v = self.tenants.get(pc, call.ctx.tenant)
        cfg, before = self._tier_config(tier), doc["isolation_tier"]
        doc["isolation_tier"] = tier
        doc["isolation"] = {**cfg, "pending_rekey": pending_rekey}
        self.tenants.update(pc, call.ctx.tenant, v, doc, "tenancy.tier.changed",
                            {"from": before, "to": tier})
        self._tier_cache.pop((call.ctx.tenant, call.ctx.sovereign), None)
        return doc

    def tier(self, call: Call) -> dict:
        """The effective isolation config, cached per tenant (read on the rate-limit path of every request)."""
        k = (call.ctx.tenant, call.ctx.sovereign)
        t, read_at = self._tier_cache.get(k, (None, 0))
        now = self.clock.now()
        if t is None or now - read_at > TIER_CACHE_NS:
            t = self.tenant(call.ctx.sovereign, call.ctx.tenant).get("isolation") or self._tier_config("I1")
            self._tier_cache[k] = (t, now)
        return t

    def pending_tier_changes(self, call: Call) -> list[dict]:
        return [self.changes.get(call, u)[0] for u in self.changes.find(call, "state", "PENDING")]

    def finish_tenant(self, sovereign: str, tid: str, fields: dict) -> dict:
        pc = self.platform_call(sovereign)
        doc, v = self.tenants.get(pc, tid)
        doc.update(fields)
        doc["state"] = "ACTIVE"
        self.tenants.update(pc, tid, v, doc, "tenant.activated", {"root_admins": len(fields.get("root_admins", []))})
        return doc

    def annotate(self, sovereign: str, tid: str, fields) -> dict:
        """fields: a dict, or a function of the current record returning one."""
        pc = self.platform_call(sovereign)
        for _ in range(10):
            doc, v = self.tenants.get(pc, tid)
            new = fields(doc) if callable(fields) else fields
            try:
                self.tenants.update(pc, tid, v, {**doc, **new}, "tenant.annotated", {"fields": sorted(new)})
                return {**doc, **new}
            except ConflictVersion:
                continue
        raise ConflictVersion("the organization's record is changing too often; try again")

    # ---- the operator's view and switch ----
    def overview(self) -> list[dict]:
        out = []
        for sovereign in ("eu", "us", "in"):
            pc = self.platform_call(sovereign)
            for state in ("ACTIVE", "SUSPENDED", "PROVISIONING"):
                for u in self.tenants.find(pc, "state", state):
                    d = self.tenants.get(pc, u)[0]
                    out.append({**{k: d.get(k) for k in ("tenant", "name", "sovereign", "state", "isolation_tier", "created_at", "suspension", "address")},
                                "self_sign_up": "signup" in d})
        return sorted(out, key=lambda d: d["created_at"])

    def set_suspended(self, call: Call, suspended: bool, reason: str) -> dict:
        """The operator's switch for abuse or non-payment: while suspended nobody and nothing in the tenant can sign in or call
        the API, in any server process. Nothing is deleted."""
        self._need_operator(call)
        if not reason:
            raise InvalidRequest("a reason is required")
        pc = self.platform_call(call.ctx.sovereign)
        doc, v = self.tenants.get(pc, call.ctx.tenant)
        want, new = ("ACTIVE", "SUSPENDED") if suspended else ("SUSPENDED", "ACTIVE")
        if doc["state"] != want:
            raise IllegalTransition(f"the tenant is {doc['state']}")
        doc.update(state=new, suspension={"reason": reason, "by": call.actor, "at": self.clock.now()} if suspended else None)
        self.tenants.update(pc, call.ctx.tenant, v, doc, "tenant.suspended" if suspended else "tenant.reactivated",
                            {"tenant_ref": call.ctx.tenant, "operator": call.actor}, evidence={"evidence_class": "GOVERNANCE"})
        return {"tenant": doc["tenant"], "state": new}

    def tenant(self, sovereign: str, tid: str) -> dict:
        return self.tenants.get(self.platform_call(sovereign), tid)[0]

    def list_tenants(self, sovereign: str) -> list[dict]:
        pc = self.platform_call(sovereign)
        return [self.tenants.get(pc, u)[0] for u in self.tenants.find(pc, "state", "ACTIVE")]

    # ---- scope tree ----
    def create_scope(self, call: Call, parent: str | None, node_type: str, name: str) -> str:
        if node_type not in NODE_TYPES:
            raise InvalidRequest(f"node_type must be one of {sorted(NODE_TYPES)}")
        if parent is None and node_type != "TENANT":
            raise InvalidRequest("only the tenant root has no parent")
        if parent is not None:
            p = self.scope(call, parent)
            if p["state"] != "ACTIVE":
                raise GuardFailed("parent scope is not active")
        uid = new_uid("scope", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        self.scopes.create(call, uid, {"uid": uid, "parent": parent, "node_type": node_type, "name": name, "state": "ACTIVE",
                                       "ceiling": None}, "scope.node.created", {"node_type": node_type, "parent_ref": parent})
        return uid

    def scope(self, call: Call, uid: str) -> dict:
        return self.scopes.get(call, uid)[0]

    def list_scopes(self, call: Call) -> list[dict]:
        return [self.scope(call, u) for u in self.scopes.find(call, "state", "ACTIVE")]

    def ancestors(self, call: Call, uid: str) -> list[str]:
        out, cur = [], uid
        while cur is not None and len(out) < 64:
            out.append(cur)
            try:
                cur = self.scope(call, cur)["parent"]
            except NotFound:
                break
        return out

    def contains(self, call: Call, outer: str, inner: str) -> bool:
        """True if `inner` is `outer` or a descendant of it."""
        return outer in self.ancestors(call, inner)

    def set_ceiling(self, call: Call, uid: str, allowed_actions: list[str]) -> dict:
        doc, v = self.scopes.get(call, uid)
        if doc["parent"]:
            parent_ceiling = self.effective_ceiling_chain(call, doc["parent"])
            for pat in allowed_actions:
                if parent_ceiling and not any(_pattern_within(pat, c) for c in parent_ceiling[0][1]):
                    raise GuardFailed(f"ceiling entry {pat} exceeds the parent ceiling")
        doc["ceiling"] = list(allowed_actions)
        self.scopes.update(call, uid, v, doc, "scope.ceiling.changed", {"allowed_actions": allowed_actions})
        return doc

    def effective_ceiling_chain(self, call: Call, uid: str) -> list[tuple[str, list[str]]]:
        return [(s, self.scope(call, s)["ceiling"]) for s in self.ancestors(call, uid) if self.scope(call, s)["ceiling"] is not None]

    def scope_data(self, call: Call, scope_uids) -> tuple[dict, dict]:
        """Parent map and ceilings for the given scopes and their ancestors (policy engine inputs)."""
        parents, ceilings = {}, {}
        for s in scope_uids:
            for a in self.ancestors(call, s):
                d = self.scope(call, a)
                parents[a] = d["parent"]
                if d["ceiling"] is not None:
                    ceilings[a] = list(d["ceiling"])
        return parents, ceilings


def _pattern_within(pattern: str, container: str) -> bool:
    if container.endswith("*"):
        return pattern.rstrip("*").startswith(container[:-1])
    return pattern == container
