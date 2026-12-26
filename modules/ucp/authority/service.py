"""Authority domain (architecture §02.3, §05.8, §06.3.1–06.3.2, §07.8; LAW 2, LAW 3).

Every grant records its chain back to a Root of Authority, is signed with the tenant's authority key,
and is valid only while every link in its chain is valid. Delegated grants may only narrow
(scope, actions, lifetime, depth). Revoking a grant revokes everything issued under it.
"""
from __future__ import annotations

import hashlib

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine
from ..core.util import canonical_json, new_uid

GRANT_SM = StateMachine("AuthorityGrant", {
    ("ACTIVE", "suspend"): "SUSPENDED", ("SUSPENDED", "resume"): "ACTIVE",
    ("ACTIVE", "revoke"): "REVOKED", ("SUSPENDED", "revoke"): "REVOKED", ("ORPHANED", "revoke"): "REVOKED",
    ("ACTIVE", "orphan"): "ORPHANED", ("SUSPENDED", "orphan"): "ORPHANED",
})
GRANT_TYPES = {"ADMIN_AUTHORITY", "ROLE_ASSIGNMENT"}
MAX_CHAIN_DEPTH = 8
SIGNED_FIELDS = ("uid", "parent", "chain", "root", "grantor", "grantee", "grant_type", "payload", "scope", "valid_from", "valid_until",
                 "redelegable", "issued_at")


def action_matches(pattern: str, action: str) -> bool:
    return action.startswith(pattern[:-1]) if pattern.endswith("*") else pattern == action


def pattern_subset(child: str, parent: str) -> bool:
    if parent.endswith("*"):
        return child.rstrip("*").startswith(parent[:-1])
    return child == parent


class AuthorityService:
    def __init__(self, store, kms, tenancy, identity, clock, tenant_keys):
        self.kms = kms
        self.tenancy = tenancy
        self.identity = identity
        self.clock = clock
        self.tenant_keys = tenant_keys
        self.roots = Repository(store, "root", clock)
        self.grants = Repository(store, "grant", clock)
        self._verified: set = set()               # digests of grant signatures already verified (see _signature_ok)
        self.grant_observers: list = []          # fn(call, grant_doc, change): e.g. provisioning pushes role changes downstream

    # ---- roots -------------------------------------------------------------------------------
    def register_root(self, call: Call, holder: str, scope: str, ceremony: str) -> str:
        uid = new_uid("root", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        self.roots.create(call, uid, {"uid": uid, "root_type": "TENANT", "holder": holder, "scope": scope, "state": "ACTIVE",
                                      "key_ref": self.tenant_keys(call.ctx)["authority"], "ceremony": ceremony},
                          "authority.root.registered", {"root_ref": uid, "holder_ref": holder, "root_type": "TENANT"})
        return uid

    # ---- issuing -------------------------------------------------------------------------------
    def issue(self, call: Call, parent: str, grantee: str, grant_type: str, payload: dict, scope: str,
              valid_until: int | None = None, redelegable: bool = False, max_depth: int = 0,
              justification: str = "", source: str = "DIRECT", approvals: list | None = None) -> str:
        if grant_type not in GRANT_TYPES:
            raise InvalidRequest(f"grant_type must be one of {sorted(GRANT_TYPES)}")
        now = self.clock.now()
        if valid_until is not None and valid_until <= now:
            raise InvalidRequest("valid_until must be in the future")
        grantee_doc = self.identity.get(call, grantee)
        if grantee_doc["state"] != "ACTIVE":
            raise GuardFailed("grantee is not active")
        if grantee == call.actor and grant_type == "ADMIN_AUTHORITY":
            raise GuardFailed("principals cannot grant administrative authority to themselves")
        if parent.startswith("urn:ucp:root:"):
            root, _ = self.roots.get(call, parent)
            if root["state"] != "ACTIVE":
                raise GuardFailed("root of authority is not active")
            if call.actor != root["holder"] and not call.actor.startswith("urn:ucp:system:"):
                raise GuardFailed("only the root holder may issue directly from the root")
            if not self.tenancy.contains(call, root["scope"], scope):
                raise GuardFailed("scope is outside the root's scope")
            chain, root_ref, parent_limit = [parent], parent, None
        else:
            pg, _ = self.grants.get(call, parent)
            if pg["grantee"] != call.actor:
                raise GuardFailed("a grant can only be exercised by its grantee")
            if not self.is_valid(call, pg):
                raise GuardFailed("the parent grant is not valid")
            if pg["grant_type"] != "ADMIN_AUTHORITY":
                raise GuardFailed("only administrative authority can be delegated")
            if not self.tenancy.contains(call, pg["scope"], scope):
                raise GuardFailed("attenuation: scope must be within the parent grant's scope")
            if grant_type == "ADMIN_AUTHORITY":
                if not pg["redelegable"]["allowed"]:
                    raise GuardFailed("the parent grant is not re-delegable")
                for a in payload.get("actions", []):
                    if not any(pattern_subset(a, p) for p in pg["payload"]["actions"]):
                        raise GuardFailed(f"attenuation: action {a} is not within the parent grant")
                if max_depth > pg["redelegable"]["max_depth"] - 1:
                    raise GuardFailed("attenuation: delegation depth exceeds the parent grant's")
            else:
                if not any(action_matches(p, "ucp:role_assignment.create") for p in pg["payload"]["actions"]):
                    raise GuardFailed("the parent grant does not include ucp:role_assignment.create")
            chain, root_ref, parent_limit = pg["chain"] + [parent], pg["root"], pg["valid_until"]
        if parent_limit is not None and (valid_until is None or valid_until > parent_limit):
            raise GuardFailed("attenuation: validity must not exceed the parent grant's")
        if len(chain) > MAX_CHAIN_DEPTH:
            raise GuardFailed(f"authority chain longer than {MAX_CHAIN_DEPTH}")
        uid = new_uid("grant", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "parent": parent, "chain": chain, "root": root_ref, "grantor": call.actor, "grantee": grantee,
               "grant_type": grant_type, "payload": payload, "scope": scope, "valid_from": now, "valid_until": valid_until,
               "redelegable": {"allowed": redelegable, "max_depth": max_depth if redelegable else 0}, "issued_at": now,
               "state": "ACTIVE", "justification": justification, "source": source, "approvals": approvals or []}
        doc["signature"] = self.kms.sign(call.ctx, self.tenant_keys(call.ctx)["authority"], self._signed_bytes(doc)).hex()
        self.grants.create(call, uid, doc, "authority.grant.issued",
                           {"grant_ref": uid, "grantee_ref": grantee, "grant_type": grant_type, "scope": scope, "chain_depth": len(chain),
                            "valid_until": valid_until, "source": source},
                           evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid, grantee]})
        self._observe(call, doc, "ISSUED")
        return uid

    def _observe(self, call: Call, grant: dict, change: str) -> None:
        for fn in self.grant_observers:
            fn(call, grant, change)

    @staticmethod
    def _signed_bytes(doc: dict) -> bytes:
        return canonical_json({k: doc[k] for k in SIGNED_FIELDS}).encode()

    # ---- validity ------------------------------------------------------------------------------
    def _signature_ok(self, call: Call, grant: dict) -> bool:
        """Verifies the grant's signature, remembering successful checks. The memo key is a digest of the exact signed bytes,
        signature and public key, so any change to a stored grant (or a key rotation) misses the memo and is verified again."""
        pk = self.kms.get_public(call.ctx, self.tenant_keys(call.ctx)["authority"])
        signed = self._signed_bytes(grant)
        key = hashlib.sha256(pk + b"\x00" + signed + b"\x00" + grant["signature"].encode()).digest()
        if key in self._verified:
            return True
        ok = self.kms.verify(call.ctx, "ED25519", pk, signed, bytes.fromhex(grant["signature"]))
        if ok:
            if len(self._verified) >= 100_000:
                self._verified.clear()
            self._verified.add(key)
        return ok

    def is_valid(self, call: Call, grant: dict, _cache: dict | None = None) -> bool:
        cache = _cache if _cache is not None else {}
        if grant["uid"] in cache:
            return cache[grant["uid"]]
        ok = grant["state"] == "ACTIVE" and (grant["valid_until"] is None or grant["valid_until"] > self.clock.now())
        if ok:
            ok = self._signature_ok(call, grant)
        if ok:
            p = grant["parent"]
            if p.startswith("urn:ucp:root:"):
                ok = self.roots.get(call, p)[0]["state"] == "ACTIVE"
            else:
                try:
                    ok = self.is_valid(call, self.grants.get(call, p)[0], cache)
                except NotFound:
                    ok = False
        cache[grant["uid"]] = ok
        return ok

    def grants_of(self, call: Call, principal: str, grant_type: str | None = None, valid_only: bool = True) -> list[dict]:
        cache, out = {}, []
        for uid in self.grants.find(call, "grantee", principal):
            g = self.grants.get(call, uid)[0]
            if grant_type and g["grant_type"] != grant_type:
                continue
            if valid_only and not self.is_valid(call, g, cache):
                continue
            out.append(g)
        return out

    def chain(self, call: Call, grant_uid: str) -> dict:
        g = self.grants.get(call, grant_uid)[0]
        cache = {}
        links = []
        for ref in g["chain"][1:] + [grant_uid]:
            d = self.grants.get(call, ref)[0]
            links.append({"grant": ref, "grantor": d["grantor"], "grantee": d["grantee"], "state": d["state"],
                          "valid": self.is_valid(call, d, cache)})
        root = self.roots.get(call, g["root"])[0]
        return {"root": {"uid": root["uid"], "holder": root["holder"], "state": root["state"]}, "links": links,
                "valid": self.is_valid(call, g, cache)}

    def admin_permitted(self, call: Call, principal: str, action: str, scope: str) -> str | None:
        """Returns the grant that permits the administrative action at the scope, or None."""
        for g in self.grants_of(call, principal, "ADMIN_AUTHORITY"):
            if any(action_matches(p, action) for p in g["payload"]["actions"]) and self.tenancy.contains(call, g["scope"], scope):
                return g["uid"]
        return None

    # ---- revocation ------------------------------------------------------------------------------
    def revoke(self, call: Call, grant_uid: str, reason: str) -> int:
        """Revokes a grant and cascades to every grant issued under it (C-AU-3). Returns the number revoked."""
        g = self.grants.get(call, grant_uid)[0]
        if g["state"] in ("REVOKED",):
            return 0
        self.grants.transition(call, grant_uid, GRANT_SM, "revoke", "authority.grant.revoked",
                               mutate=lambda d: d.update(revoked_at=self.clock.now(), revoked_reason=reason),
                               payload={"grant_ref": grant_uid, "reason": reason},
                               evidence={"evidence_class": "GOVERNANCE", "subject_refs": [grant_uid, g["grantee"]]})
        self._observe(call, g, "REVOKED")
        n = 1
        for child in self.grants.find(call, "parent", grant_uid):
            c = self.grants.get(call, child)[0]
            if c["state"] in ("ACTIVE", "SUSPENDED"):
                self.grants.transition(call, child, GRANT_SM, "orphan", "authority.grant.orphaned", payload={"grant_ref": child,
                                                                                                              "broken_link_ref": grant_uid})
                n += self.revoke(call, child, "PARENT_REVOKED")
        return n

    def revoke_all_for(self, call: Call, principal: str, reason: str) -> int:
        n = 0
        for g in self.grants_of(call, principal, valid_only=False):
            if g["state"] in ("ACTIVE", "SUSPENDED"):
                n += self.revoke(call, g["uid"], reason)
        return n
