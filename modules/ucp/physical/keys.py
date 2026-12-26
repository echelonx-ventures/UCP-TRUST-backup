"""Digital keys (architecture §05.23, §06.7.4, §07.19, §21.7).

ISSUED → ACTIVE (after holder binding) ⇄ SUSPENDED → REVOKED | EXPIRED | EXHAUSTED.
- Issuance asks the decision engine whether the holder may open every target (role at the zone's scope);
  guest keys are authorized by their visit and responder keys by the emergency role instead.
- Binding fixes the holder's device public key into a DIGITAL_KEY artifact signed by the site's key-issuing
  key; portals in L3+ zones also need fresh device attestation.
- Sharing attenuates: targets ⊆ parent, window ⊆ parent, uses ≤ parent, verification ≥ parent, within the
  parent's sharing depth and recipient limits. Revoking a key revokes its descendants.
- Every change appends to the site's key-list log; locks pull signed KEY_LIST_DELTAs from their sequence.
"""
from __future__ import annotations

import base64

from ucp_kernel import ucb

from ..core.errors import ConflictVersion, GuardFailed, InvalidRequest
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import HOUR, new_uid
from .artifacts import constraints_map, sha256

KEY_SM = StateMachine("DigitalKey", {
    ("ISSUED", "bind"): "ACTIVE", ("ISSUED", "decline"): "DECLINED", ("ACTIVE", "suspend"): "SUSPENDED",
    ("SUSPENDED", "resume"): "ACTIVE", ("ACTIVE", "revoke"): "REVOKED", ("SUSPENDED", "revoke"): "REVOKED", ("ISSUED", "revoke"): "REVOKED",
    ("ACTIVE", "expire"): "EXPIRED", ("SUSPENDED", "expire"): "EXPIRED", ("ISSUED", "expire"): "EXPIRED", ("ACTIVE", "use"): "ACTIVE",
    ("ACTIVE", "exhaust"): "EXHAUSTED"})
KEY_TYPES = ("WORKFORCE", "RESIDENT", "GUEST", "SERVICE", "DELIVERY", "SHARED", "RESPONDER")
UV_RANK = {"NONE": 0, "PIN": 1, "BIOMETRIC": 2}
LIVE = ("ISSUED", "ACTIVE", "SUSPENDED")


HEARTBEAT_NS = 60 * 1_000_000_000          # at most one heartbeat delta per site per minute

class DigitalKeyService:
    def __init__(self, store, spatial, identity, decisions, kms, clock, system):
        self.spatial, self.identity, self.decisions, self.kms, self.clock, self.system = spatial, identity, decisions, kms, clock, system
        self.keys = Repository(store, "digital_key", clock)
        self.attestation_check = None            # set by the devices domain: fn(call, holder, device_id, public_key_hex, evidence) -> ok

    # ---- decisions -------------------------------------------------------------------------------------------
    def may_open(self, call: Call, holder: str, portal: dict, action: str = "pac:portal.open") -> tuple[bool, str]:
        if action != "pac:emergency.respond" and not self._level_covered(call, holder, portal, action):
            return False, (f"no role for this L{portal['security_level']} zone: access granted on a lower-security area does not "
                           "extend into higher-security zones inside it")
        d = self.decisions.decide(Call(ctx=call.ctx, actor=self.system(call.ctx)["pep_principal"]), {
            "subject": holder, "action": action, "context": {"channel": "PHYSICAL"},
            "resource": {"type": "portal", "uid": portal["uid"], "scope": portal["to_zone"],
                         "classification": "RESTRICTED" if portal["security_level"] >= 3 else "INTERNAL"}})
        return d["outcome"] in ("PERMIT", "PERMIT_WITH_OBLIGATIONS"), "; ".join(d["explanation"]["reasons"]) or d["outcome"]

    def _level_covered(self, call: Call, holder: str, portal: dict, action: str) -> bool:
        """Security levels do not inherit upward: a role must sit on the zone itself or on an enclosing space of at
        least the zone's level (a badge for the office does not open the lab inside it)."""
        zone = portal["to_zone"]
        level = portal["security_level"]
        for r in self.spatial.entitlements.effective_roles(call, holder):
            role = self.spatial.entitlements.role(call, r["role"])
            if not any(action in p["actions"] and "portal" in p.get("resource_types", ["portal"]) for p in role["permissions"]):
                continue
            if r["scope"] == zone or self.spatial.tenancy.contains(call, r["scope"], zone):
                try:
                    scope_level = self.spatial.space(call, r["scope"])["security_level"]
                except Exception:  # noqa: BLE001 — site, root or other non-space scope
                    scope_level = 0
                if scope_level >= level or r["scope"] == zone:
                    return True
        return False

    # ---- lifecycle ---------------------------------------------------------------------------------------------
    def issue(self, call: Call, holder: str, targets: list[str], not_before: int, not_after: int, key_type: str = "WORKFORCE",
              constraints: dict | None = None, max_uses: int | None = None, sharing: dict | None = None, visit: str | None = None,
              parent: str | None = None) -> dict:
        if key_type not in KEY_TYPES or not targets or not not_before < not_after:
            raise InvalidRequest(f"key_type in {KEY_TYPES}, at least one target, not_before < not_after")
        if self.identity.get(call, holder)["state"] != "ACTIVE":
            raise GuardFailed("the holder is not active")
        portals = [self.spatial.portal(call, t) for t in targets]
        sites = {p["site"] for p in portals}
        if len(sites) != 1:
            raise InvalidRequest("a key opens portals of one site")
        c = dict(constraints or {})
        c.setdefault("user_verification", "NONE")
        if c["user_verification"] not in UV_RANK:
            raise InvalidRequest("user_verification must be NONE, PIN or BIOMETRIC")
        permissions = ["pac:portal.open"]
        if key_type == "RESPONDER":
            c["emergency_only"], permissions = True, ["pac:emergency.respond"]
        for p in portals:
            if key_type in ("GUEST", "SHARED"):
                continue                                  # authorized by the visit or by the parent key
            ok, why = self.may_open(call, holder, p, "pac:emergency.respond" if key_type == "RESPONDER" else "pac:portal.open")
            if not ok:
                raise GuardFailed(f"{p['name']}: the holder may not open this portal ({why})")
        if key_type not in ("GUEST", "SHARED", "RESPONDER") and all(self.may_open(call, holder, p, "pac:escort.provide")[0] for p in portals):
            permissions.append("pac:escort.provide")
        if any(p["lock_class"] == "OFFLINE" for p in portals):
            window = min(p["max_offline_window"] for p in portals if p["lock_class"] == "OFFLINE")
            if not_after - not_before > window:
                raise GuardFailed(f"an offline lock limits keys to {window // HOUR} h of validity; issue a shorter key")
        share = {"allowed": False, "max_depth": 0, "max_recipients": 0, **(sharing or {})}
        uid = new_uid("digital_key", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "site": sites.pop(), "key_type": key_type, "holder": holder, "targets": sorted(targets), "permissions": permissions,
               "constraints": c, "not_before": not_before, "not_after": not_after, "max_uses": max_uses, "uses": 0, "sharing": share,
               "depth": 0, "parent": parent, "children": [], "visit": visit, "holder_device": None, "artifact": None,
               "security_level": max(p["security_level"] for p in portals), "issued_by": call.actor, "state": "ISSUED"}
        self.keys.create(call, uid, doc, "key.digital.issued", {"key_ref": uid, "holder_ref": holder, "type": key_type, "targets": len(targets)},
                         evidence={"evidence_class": "PHYSICAL", "subject_refs": [holder, uid]})
        return doc

    def get(self, call: Call, uid: str) -> dict:
        return self.keys.get(call, uid)[0]

    def bind(self, call: Call, uid: str, public_key_hex: str, device_id: str | None = None, attestation: dict | None = None) -> dict:
        k = self.get(call, uid)
        if call.actor != k["holder"] and not call.actor.startswith("urn:ucp:system:"):
            raise GuardFailed("only the holder can bind a key to their device")
        try:
            pub = bytes.fromhex(public_key_hex)
            assert len(pub) == 32
        except (ValueError, AssertionError):
            raise InvalidRequest("public_key must be a 32-byte Ed25519 key in hex") from None
        if k["security_level"] >= 3:
            if self.attestation_check is None:
                raise GuardFailed("L3+ keys need device attestation, and no attestation verifier is configured")
            ok, why = self.attestation_check(call, k["holder"], device_id, public_key_hex, attestation)
            if not ok:
                raise GuardFailed(f"device attestation failed: {why}")
        artifact = self._artifact(call, k, pub)
        return self._log_change(call, uid, "bind", "key.digital.accepted",
                                lambda d: d.update(holder_device={"device_id": device_id, "public_key": public_key_hex},
                                                   artifact=base64.b64encode(artifact).decode()), op="add")

    def _artifact(self, call: Call, k: dict, pub: bytes) -> bytes:
        site = self.spatial.site(call, k["site"])
        return ucb.sign_artifact_with("DIGITAL_KEY", {
            3: k["uid"], 4: k["targets"], 5: k["permissions"], 6: constraints_map(k["constraints"]),
            7: ucb.Timestamp(k["not_before"]), 8: ucb.Timestamp(k["not_after"]), 9: ucb.AlgBytes("ED25519", pub),
            10: k["parent"], 11: k["max_uses"]}, lambda data: self.kms.sign(call.ctx, site["key_ref"], data))

    def share(self, call: Call, parent_uid: str, recipient: str, targets: list[str] | None = None, not_after: int | None = None,
              max_uses: int | None = None, constraints: dict | None = None) -> dict:
        p = self.get(call, parent_uid)
        if call.actor != p["holder"]:
            raise GuardFailed("only the key's holder can share it")
        if p["state"] != "ACTIVE":
            raise GuardFailed("only an active key can be shared")
        sh = p["sharing"]
        if not sh["allowed"] or p["depth"] + 1 > sh["max_depth"]:
            raise GuardFailed("this key may not be shared (further)")
        if len(p["children"]) >= sh["max_recipients"]:
            raise GuardFailed("this key has reached its share limit")
        targets = targets or p["targets"]
        if not set(targets) <= set(p["targets"]):
            raise GuardFailed("a share cannot open more than its parent (attenuation)")
        not_after = min(not_after or p["not_after"], p["not_after"])
        if p["max_uses"] is not None and (max_uses is None or max_uses > p["max_uses"]):
            raise GuardFailed("a share cannot allow more uses than its parent")
        c = {**p["constraints"], **(constraints or {})}
        if UV_RANK[c.get("user_verification", "NONE")] < UV_RANK[p["constraints"].get("user_verification", "NONE")]:
            raise GuardFailed("a share cannot weaken user verification")
        if p["constraints"].get("escort_required"):
            c["escort_required"] = True
        child = self.issue(call, recipient, targets, max(self.clock.now(), p["not_before"]), not_after, "SHARED", c, max_uses,
                           {**sh}, visit=p["visit"], parent=parent_uid)
        d, v = self.keys.get(call, child["uid"])
        d["depth"], d["permissions"] = p["depth"] + 1, [x for x in p["permissions"] if x != "pac:escort.provide"]
        self.keys.update(call, child["uid"], v, d, "key.digital.shared", {"key_ref": child["uid"], "parent_ref": parent_uid,
                                                                          "recipient_ref": recipient})
        self._mutate(call, parent_uid, lambda x: x["children"].append(child["uid"]), "key.digital.share_recorded")
        return d

    def _mutate(self, call: Call, uid: str, fn, event: str) -> dict:
        d, v = self.keys.get(call, uid)
        fn(d)
        self.keys.update(call, uid, v, d, event, {"key_ref": uid})
        return d

    def _log_change(self, call: Call, uid: str, event: str, event_type: str, mutate=None, op: str = "remove") -> dict:
        d = self.keys.transition(call, uid, KEY_SM, event, event_type, mutate=mutate, payload={"key_ref": uid},
                                 evidence={"evidence_class": "PHYSICAL", "subject_refs": [uid]})
        self._append_list(call, d, op)
        return d

    def _append_list(self, call: Call, k: dict, op: str) -> None:
        if op == "add" and not k.get("holder_device"):
            return
        for _ in range(5):
            s, v = self.spatial.sites.get(call, k["site"])
            seq = s["key_list_seq"] + 1
            entry = {"seq": seq, "op": op, "key_id": k["uid"]}
            if op == "add":
                entry.update(holder_key=k["holder_device"]["public_key"], constraints=k["constraints"], not_after=k["not_after"])
            log = s["key_list_log"] + [entry]
            if len(log) > 5000:                          # compacted: locks behind the oldest kept entry are re-provisioned
                s["key_list_trimmed"] = log[-5001]["seq"]
            s["key_list_seq"], s["key_list_log"] = seq, log[-5000:]
            try:
                self.spatial.sites.update(call, k["site"], v, s, "physical.key_list.changed", {"site_ref": k["site"], "seq": seq})
                return
            except ConflictVersion:
                continue

    def suspend(self, call: Call, uid: str) -> dict:
        return self._log_change(call, uid, "suspend", "key.digital.suspended")

    def resume(self, call: Call, uid: str) -> dict:
        return self._log_change(call, uid, "resume", "key.digital.resumed", op="add")

    def revoke(self, call: Call, uid: str, reason: str) -> int:
        """Revokes a key and every key shared from it."""
        n, stack = 0, [uid]
        while stack:
            u = stack.pop()
            k = self.get(call, u)
            stack.extend(k["children"])
            if k["state"] in LIVE:
                self._log_change(call, u, "revoke", "key.digital.revoked", mutate=lambda d: d.update(revoked_reason=reason))
                n += 1
        return n

    def revoke_all_for(self, call: Call, holder: str, reason: str) -> int:
        sc = system_call(call.ctx, "digital_keys")
        return sum(self.revoke(sc, u, reason) for u in self.keys.find(sc, "holder", holder) if self.get(sc, u)["state"] in LIVE)

    def record_use(self, call: Call, uid: str) -> dict:
        k = self.get(call, uid)
        d = self._mutate(call, uid, lambda x: x.update(uses=x["uses"] + 1), "key.digital.used")
        if k["max_uses"] is not None and d["uses"] >= k["max_uses"] and d["state"] == "ACTIVE":
            return self._log_change(call, uid, "exhaust", "key.digital.exhausted")
        return d

    def expire_due(self, call: Call) -> int:
        now, n = self.clock.now(), 0
        for state in LIVE:
            for u in self.keys.find(call, "state", state):
                if self.get(call, u)["not_after"] <= now:
                    self._log_change(call, u, "expire", "key.digital.expired")
                    n += 1
        return n

    def for_holder(self, call: Call, holder: str) -> list[dict]:
        return [self.get(call, u) for u in self.keys.find(call, "holder", holder)]

    # ---- key lists for locks ---------------------------------------------------------------------------------
    def key_list_delta(self, call: Call, site: str, from_seq: int) -> bytes | None:
        """Changes since from_seq, signed by the site key and stamped with the issue time (extension field 64). When the lock
        is up to date and the last heartbeat is older than HEARTBEAT_NS, an empty delta that advances the sequence is issued:
        it is the lock's signed proof of recent contact, which networked locks need to keep admitting people (§24.7.4)."""
        now = self.clock.now()
        for _ in range(5):
            s, v = self.spatial.sites.get(call, site)
            if from_seq > s["key_list_seq"]:
                return None                              # lock ahead of the site (restored backup): it goes stale, fail-safe
            if from_seq == s["key_list_seq"]:
                if now - s.get("heartbeat_at", 0) < HEARTBEAT_NS:
                    return None
                s["key_list_seq"], s["heartbeat_at"] = s["key_list_seq"] + 1, now
                try:
                    self.spatial.sites.update(call, site, v, s, "physical.key_list.heartbeat", {"site_ref": site, "seq": s["key_list_seq"]})
                except ConflictVersion:
                    continue
            break
        if from_seq < s.get("key_list_trimmed", 0):
            raise GuardFailed("the lock is too far behind; provision it again")
        log = [e for e in s["key_list_log"] if e["seq"] > from_seq]
        latest = {}
        for e in log:
            latest[e["key_id"]] = e
        added = [{1: e["key_id"], 2: sha256(bytes.fromhex(e["holder_key"])), 3: constraints_map(e["constraints"]),
                  4: ucb.Timestamp(e["not_after"])} for e in latest.values() if e["op"] == "add"]
        removed = [e["key_id"] for e in latest.values() if e["op"] == "remove"]
        return ucb.sign_artifact_with("KEY_LIST_DELTA", {3: site, 4: from_seq, 5: s["key_list_seq"], 6: added, 7: removed,
                                                         64: ucb.Timestamp(now)},
                                      lambda data: self.kms.sign(call.ctx, s["key_ref"], data))
