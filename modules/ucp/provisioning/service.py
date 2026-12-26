"""Provisioning to downstream applications (architecture §05.12, §08.6, §13): SCIM-style account push.

ProvisioningTarget: DRAFT → ACTIVE (approved by a second person) ⇄ PAUSED → RETIRED. A target names the role that
entitles an account, an optional scope, the attributes it may receive (data minimization, LAW 15), role → group
mappings, and what deprovisioning does (DISABLE, then DELETE after a retention period, or DELETE at once). Its
credential is stored sealed with the tenant data key. Activation registers the application as an external data
asset, so data-subject requests list it and erasure reaches it.

Desired state, not event replay: for each principal the platform computes whether an account should exist, with
which attributes and in which groups, and converges the remote side through the ProvisioningConnector contract.
Role grants and revocations, suspensions and leavers trigger it at once; `sync` and `reconcile` run on a schedule and
catch anything missed (expired grants, failed pushes, changes made directly in the application). Accounts carry the
principal UID as externalId, so a push that crashed half-way adopts the account it already created instead of
duplicating it. Every operation is recorded; transient failures are retried with back-off, and repeated failures
mark the target DEGRADED. Reconciliation reports orphans (accounts no one is entitled to) and drift, and fixes
them when asked.
"""
from __future__ import annotations

import hashlib

from ucp_contracts import Conflict, ContractError
from ucp_contracts import NotFound as RemoteNotFound

from ..core.errors import DomainError, GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import DAY, MINUTE, canonical_json, new_uid

TARGET_SM = StateMachine("ProvisioningTarget", {("DRAFT", "approve"): "ACTIVE", ("ACTIVE", "pause"): "PAUSED", ("PAUSED", "resume"): "ACTIVE",
                                                ("DEGRADED", "resume"): "ACTIVE", ("ACTIVE", "degrade"): "DEGRADED",
                                                ("ACTIVE", "retire"): "RETIRED", ("PAUSED", "retire"): "RETIRED", ("DEGRADED", "retire"): "RETIRED",
                                                ("ACTIVE", "health"): "ACTIVE", ("DEGRADED", "health"): "DEGRADED"})
ATTRIBUTES = ("display_name", "given_name", "family_name", "email", "employee_number", "department", "title")
DEPROVISION = ("DISABLE", "DELETE")
BACKOFF = (1 * MINUTE, 5 * MINUTE, 30 * MINUTE, 2 * 60 * MINUTE)
DEGRADE_AFTER = 5


class ProvisioningService:
    def __init__(self, store, identity, authority, entitlements, privacy, kms, clock, tenant_keys, connector_factory):
        self.store, self.identity, self.authority, self.entitlements, self.privacy = store, identity, authority, entitlements, privacy
        self.kms, self.clock, self.tenant_keys, self.connector_factory = kms, clock, tenant_keys, connector_factory
        self.targets = Repository(store, "provisioning_target", clock)
        self.accounts = Repository(store, "provisioned_account", clock)
        self.ops = Repository(store, "provisioning_op", clock)

    # ---- targets -------------------------------------------------------------------------------------------------
    def register(self, call: Call, name: str, base_url: str, token: str, role: str, attributes: list[str], scope: str | None = None,
                 groups: dict | None = None, deprovision: str = "DISABLE", delete_after_days: int = 30) -> dict:
        self.entitlements.role(call, role)
        bad = set(attributes) - set(ATTRIBUTES)
        if bad:
            raise InvalidRequest(f"attributes are limited to {ATTRIBUTES}; not {sorted(bad)}")
        for r in (groups or {}):
            self.entitlements.role(call, r)
        if deprovision not in DEPROVISION or not 0 <= delete_after_days <= 365:
            raise InvalidRequest("deprovision is DISABLE (then DELETE after delete_after_days ≤ 365) or DELETE")
        if not token:
            raise InvalidRequest("a credential for the target is required")
        try:
            self.connector_factory(base_url, token)                                # validates the URL (https)
        except ContractError as e:
            raise InvalidRequest(str(e)) from None
        uid = new_uid("prov_target", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "name": name, "base_url": base_url, "token_sealed": self._seal(call, token, uid), "role": role, "scope": scope,
               "attributes": sorted(set(attributes)), "groups": groups or {}, "deprovision": deprovision, "delete_after_days": delete_after_days,
               "registered_by": call.actor, "privacy_asset": None, "failures": 0, "last_sync": None, "state": "DRAFT"}
        self.targets.create(call, uid, doc, "provisioning.target.registered", {"target_ref": uid, "name": name, "attributes": doc["attributes"]})
        return _public(doc)

    def approve(self, call: Call, uid: str) -> dict:
        d, _ = self.targets.get(call, uid)
        if call.actor == d["registered_by"]:
            raise GuardFailed("a provisioning target is approved by a second person (it receives personal data)")
        asset = self.privacy.register_asset(call, f"provisioning:{d['name']}", d["name"], sorted({"identity", *d["attributes"]}))
        self.targets.transition(call, uid, TARGET_SM, "approve", "provisioning.target.approved",
                                      mutate=lambda x: x.update(approved_by=call.actor, privacy_asset=asset["uid"]),
                                      payload={"target_ref": uid}, evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid]})
        self.sync(call, uid)
        return _public(self.targets.get(call, uid)[0])

    def set_state(self, call: Call, uid: str, op: str) -> dict:
        if op not in ("pause", "resume", "retire"):
            raise InvalidRequest("op is pause, resume or retire")
        return _public(self.targets.transition(call, uid, TARGET_SM, op, f"provisioning.target.{op}d", payload={"target_ref": uid},
                                               mutate=lambda x: x.update(failures=0) if op == "resume" else None))

    def get(self, call: Call, uid: str) -> dict:
        return _public(self.targets.get(call, uid)[0])

    def _seal(self, call: Call, token: str, uid: str) -> str:
        return self.kms.encrypt(call.ctx, self.tenant_keys(call.ctx)["data"], token.encode(), uid.encode()).hex()

    def _connector(self, call: Call, t: dict):
        token = self.kms.decrypt(call.ctx, self.tenant_keys(call.ctx)["data"], bytes.fromhex(t["token_sealed"]), t["uid"].encode()).decode()
        return self.connector_factory(t["base_url"], token)

    def _live_targets(self, call: Call) -> list[dict]:
        return [self.targets.get(call, u)[0] for st in ("ACTIVE", "DEGRADED") for u in self.targets.find(call, "state", st)]

    # ---- desired state ---------------------------------------------------------------------------------------------
    def _roles(self, call: Call, principal: str, t: dict) -> set[str]:
        return {r["role"] for r in self.entitlements.effective_roles(call, principal) if t["scope"] in (None, r["scope"])}

    def desired(self, call: Call, t: dict, principal: str) -> dict | None:
        """The account the target should hold for this principal, or None."""
        try:
            p = self.identity.get(call, principal)
        except NotFound:
            return None
        if p["state"] != "ACTIVE" or "ERASED" in p["flags"]:
            return None
        roles = self._roles(call, principal, t)
        if t["role"] not in roles:
            return None
        ids = {i["namespace"]: i["value"] for i in p["identifiers"]}
        user_name = ids.get("EMAIL") or ids.get("USERNAME")
        if not user_name:
            return None
        attr = self.identity.attr
        source = {"display_name": p["display_name"], "given_name": attr(p, "given_name"), "family_name": attr(p, "family_name"),
                  "email": ids.get("EMAIL"), "employee_number": ids.get("EMPLOYEE_NO"), "department": attr(p, "department"),
                  "title": attr(p, "title")}
        acct = {"external_id": principal, "user_name": user_name, "active": True, **{k: source[k] for k in t["attributes"] if source[k]}}
        acct["_groups"] = sorted(g for r, g in t["groups"].items() if r in roles)
        return acct

    def _candidates(self, call: Call, t: dict) -> set[str]:
        out = {self.accounts.get(call, u)[0]["principal"] for u in self.accounts.find(call, "target", t["uid"])}
        for u in self.authority.grants.find(call, "grant_type", "ROLE_ASSIGNMENT"):
            g = self.authority.grants.get(call, u)[0]
            if g["payload"].get("role") == t["role"] and g["state"] == "ACTIVE":
                out.add(g["grantee"])
        return out

    # ---- convergence -----------------------------------------------------------------------------------------------
    def _op(self, call: Call, t: dict, principal: str, kind: str, fn):
        uid = new_uid("prov_op", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "target": t["uid"], "principal": principal, "kind": kind, "state": "RUNNING", "error": None, "at": self.clock.now()}
        v = self.ops.create(call, uid, doc, "provisioning.op.started", {"target_ref": t["uid"], "principal_ref": principal, "kind": kind})
        try:
            out = fn()
        except ContractError as e:
            retry = getattr(e, "code", "") == "UNAVAILABLE"
            self.ops.update(call, uid, v, {**doc, "state": "RETRY" if retry else "FAILED", "error": f"{e.code}: {e}"[:300]},
                            "provisioning.op.failed", {"target_ref": t["uid"], "kind": kind, "error": e.code, "retry": retry})
            self._health(call, t["uid"], ok=False)
            raise
        self.ops.update(call, uid, v, {**doc, "state": "DONE"}, "provisioning.op.done", {"target_ref": t["uid"], "kind": kind})
        return out

    def _health(self, call: Call, uid: str, ok: bool) -> None:
        d, _ = self.targets.get(call, uid)
        failures = 0 if ok else d["failures"] + 1
        if failures == d["failures"]:
            return
        if failures >= DEGRADE_AFTER and d["state"] == "ACTIVE":
            self.targets.transition(call, uid, TARGET_SM, "degrade", "provisioning.target.degraded",
                                    mutate=lambda x: x.update(failures=failures), payload={"target_ref": uid, "failures": failures})
        else:
            self.targets.transition(call, uid, TARGET_SM, "health", "provisioning.target.health",
                                    mutate=lambda x: x.update(failures=failures), payload={"target_ref": uid, "failures": failures})

    def _link(self, call: Call, t: dict, principal: str) -> tuple[dict | None, int]:
        try:
            return self.accounts.get(call, f"{t['uid']}|{principal}")
        except NotFound:
            return None, 0

    def converge(self, call: Call, t: dict, principal: str) -> str:
        """Brings one principal's account on one target to the desired state. Returns what was done."""
        want = self.desired(call, t, principal)
        link, ver = self._link(call, t, principal)
        conn = self._connector(call, t)
        luid = f"{t['uid']}|{principal}"
        now = self.clock.now()
        if link and link.get("retry_at") and link["retry_at"] > now:
            return "BACKOFF"
        try:
            if want is None:
                if not link or link["state"] == "DELETED":
                    return "NONE"
                due_delete = t["deprovision"] == "DELETE" or (link["state"] == "DISABLED" and
                                                              now - link["disabled_at"] >= t["delete_after_days"] * DAY)
                if due_delete:
                    def rm():
                        try:
                            conn.delete_account(call.ctx, link["remote_id"])
                        except RemoteNotFound:
                            pass
                    self._op(call, t, principal, "DELETE", rm)
                    self._save(call, luid, ver, {**link, "state": "DELETED", "groups": [], "deleted_at": now, "attempts": 0, "retry_at": None},
                               "provisioning.account.deleted", t, principal)
                    return "DELETED"
                if link["state"] == "PROVISIONED":
                    for g in link["groups"]:
                        self._op(call, t, principal, "GROUP_REMOVE", lambda g=g: conn.set_membership(call.ctx, conn.ensure_group(call.ctx, g),
                                                                                                    link["remote_id"], False))
                    self._op(call, t, principal, "DISABLE", lambda: conn.update_account(call.ctx, link["remote_id"], {"active": False}))
                    self._save(call, luid, ver, {**link, "state": "DISABLED", "groups": [], "disabled_at": now, "attempts": 0, "retry_at": None,
                                                 "digest": None}, "provisioning.account.disabled", t, principal)
                    return "DISABLED"
                return "NONE"
            groups = want.pop("_groups")
            digest = hashlib.sha256(canonical_json(want).encode()).hexdigest()
            if not link or link["state"] == "DELETED":
                def create():
                    try:
                        return conn.create_account(call.ctx, want)
                    except Conflict:
                        existing = conn.find_account(call.ctx, principal)       # created by an earlier, interrupted push
                        if existing is None:
                            raise
                        return conn.update_account(call.ctx, existing["id"], {k: v for k, v in want.items() if k != "external_id"})
                remote = self._op(call, t, principal, "CREATE", create)
                link = {"uid": luid, "target": t["uid"], "principal": principal, "remote_id": remote["id"], "state": "PROVISIONED",
                        "groups": [], "digest": digest, "created_at": now, "disabled_at": None, "attempts": 0, "retry_at": None}
                ver = self._save(call, luid, ver, link, "provisioning.account.created", t, principal)
                did = "CREATED"
            elif link["state"] == "DISABLED" or link["digest"] != digest:
                changes = {k: v for k, v in want.items() if k != "external_id"}
                for k in ATTRIBUTES:
                    changes.setdefault(k, None)          # anything not sent (no value, or not mapped) is removed downstream
                self._op(call, t, principal, "ENABLE" if link["state"] == "DISABLED" else "UPDATE",
                         lambda: conn.update_account(call.ctx, link["remote_id"], changes))
                link = {**link, "state": "PROVISIONED", "digest": digest, "disabled_at": None, "attempts": 0, "retry_at": None}
                ver = self._save(call, luid, ver, link, "provisioning.account.updated", t, principal)
                did = "UPDATED"
            else:
                did = "UNCHANGED"
            have = set(link["groups"])
            for g in sorted(set(groups) - have):
                self._op(call, t, principal, "GROUP_ADD", lambda g=g: conn.set_membership(call.ctx, conn.ensure_group(call.ctx, g), link["remote_id"], True))
            for g in sorted(have - set(groups)):
                self._op(call, t, principal, "GROUP_REMOVE", lambda g=g: conn.set_membership(call.ctx, conn.ensure_group(call.ctx, g), link["remote_id"], False))
            if set(groups) != have:
                link = {**link, "groups": sorted(groups)}
                self._save(call, luid, ver, link, "provisioning.account.groups_changed", t, principal)
                did = "UPDATED" if did == "UNCHANGED" else did
            self._health(call, t["uid"], ok=True)
            return did
        except ContractError as e:
            link, ver = self._link(call, t, principal)
            if link is not None and getattr(e, "code", "") == "UNAVAILABLE":
                n = link.get("attempts", 0) + 1
                self._save(call, luid, ver, {**link, "attempts": n, "retry_at": now + BACKOFF[min(n, len(BACKOFF)) - 1]},
                           "provisioning.account.retry_scheduled", t, principal)
            return "RETRY" if getattr(e, "code", "") == "UNAVAILABLE" else "FAILED"

    def _save(self, call, luid, ver, doc, event, t, principal) -> int:
        if ver == 0:
            return self.accounts.create(call, luid, doc, event, {"target_ref": t["uid"], "principal_ref": principal, "state": doc["state"]})
        return self.accounts.update(call, luid, ver, doc, event, {"target_ref": t["uid"], "principal_ref": principal, "state": doc["state"]})

    def sync(self, call: Call, uid: str) -> dict:
        t, _ = self.targets.get(call, uid)
        if t["state"] not in ("ACTIVE", "DEGRADED"):
            raise GuardFailed(f"the target is {t['state']}")
        report: dict = {}
        for p in sorted(self._candidates(call, t)):
            t = self.targets.get(call, uid)[0]
            r = self.converge(call, t, p)
            report[r] = report.get(r, 0) + 1
        self.targets.transition(call, uid, TARGET_SM, "health", "provisioning.target.synced",
                                mutate=lambda x: x.update(last_sync={"at": self.clock.now(), "result": report}), payload={"target_ref": uid, **report})
        return report

    def sync_all(self, call: Call) -> dict:
        return {t["uid"]: self.sync(call, t["uid"]) for t in self._live_targets(call)}

    def reconcile(self, call: Call, uid: str, fix: bool = False) -> dict:
        """Compares the application's accounts with what the platform expects."""
        t, _ = self.targets.get(call, uid)
        conn = self._connector(call, t)
        remote = conn.list_accounts(call.ctx)
        linked = {self.accounts.get(call, u)[0]["remote_id"]: self.accounts.get(call, u)[0] for u in self.accounts.find(call, "target", uid)}
        orphans, drift = [], []
        for a in remote:
            link = linked.get(a["id"])
            want = self.desired(call, t, a["external_id"]) if a.get("external_id") else None
            if link is None or link["state"] == "DELETED":
                if a.get("active") and want is None:
                    orphans.append({"remote_id": a["id"], "user_name": a["user_name"], "external_id": a.get("external_id")})
                    if fix:
                        self._op(call, t, a.get("external_id") or "unknown", "DISABLE_ORPHAN",
                                 lambda a=a: conn.update_account(call.ctx, a["id"], {"active": False}))
                continue
            if want is None:
                if a.get("active"):
                    drift.append({"remote_id": a["id"], "principal": link["principal"], "fields": ["active"]})
            else:
                want.pop("_groups")
                diff = sorted(k for k, v in want.items() if k != "external_id" and a.get(k) != v)
                diff += sorted(k for k in ATTRIBUTES if k not in want and a.get(k))      # values the application must not hold
                if diff:
                    drift.append({"remote_id": a["id"], "principal": link["principal"], "fields": diff})
            if fix and drift and drift[-1]["remote_id"] == a["id"]:
                luid = f"{uid}|{link['principal']}"
                _, ver = self.accounts.get(call, luid)
                self.accounts.update(call, luid, ver, {**link, "digest": "drift", "state": "PROVISIONED" if want else link["state"]},
                                     "provisioning.account.drift_detected", {"target_ref": uid, "principal_ref": link["principal"]})
                if want is None and link["state"] != "PROVISIONED":
                    self._op(call, t, link["principal"], "DISABLE", lambda a=a: conn.update_account(call.ctx, a["id"], {"active": False}))
                else:
                    self.converge(call, self.targets.get(call, uid)[0], link["principal"])
        missing = [p for p in sorted(self._candidates(call, t)) if self.desired(call, t, p) is not None and
                   (self._link(call, t, p)[0] or {}).get("remote_id") not in {a["id"] for a in remote}]
        out = {"remote_accounts": len(remote), "orphans": orphans, "drift": drift, "missing": missing, "fixed": fix}
        self.targets.transition(call, uid, TARGET_SM, "health", "provisioning.target.reconciled",
                                mutate=lambda x: x.update(last_reconcile={"at": self.clock.now(), "orphans": len(orphans), "drift": len(drift),
                                                                          "missing": len(missing)}),
                                payload={"target_ref": uid, "orphans": len(orphans), "drift": len(drift), "missing": len(missing)},
                                evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid]})
        if fix and missing:
            for p in missing:
                link, ver = self._link(call, t, p)
                if link:
                    self.accounts.update(call, f"{uid}|{p}", ver, {**link, "state": "DELETED"}, "provisioning.account.missing",
                                         {"target_ref": uid, "principal_ref": p})
                self.converge(call, self.targets.get(call, uid)[0], p)
        return out

    def accounts_of(self, call: Call, uid: str) -> list[dict]:
        return [self.accounts.get(call, u)[0] for u in self.accounts.find(call, "target", uid)]

    def operations(self, call: Call, uid: str, state: str | None = None) -> list[dict]:
        out = [self.ops.get(call, u)[0] for u in self.ops.find(call, "target", uid)]
        return [o for o in out if state is None or o["state"] == state]

    # ---- triggers ----------------------------------------------------------------------------------------------------
    def _push(self, call: Call, principal: str, roles: set[str] | None = None) -> None:
        sc = system_call(call.ctx, "provisioning")
        for t in self._live_targets(sc):
            if roles is not None and not roles & {t["role"], *t["groups"]}:
                continue
            try:
                self.converge(sc, t, principal)
            except (ContractError, DomainError):          # never blocks the change that triggered it; sync retries
                continue

    def observe_grant(self, call: Call, grant: dict, change: str) -> None:
        if grant["grant_type"] == "ROLE_ASSIGNMENT":
            self._push(call, grant["grantee"], {grant["payload"].get("role")})

    def observe_state(self, call: Call, principal: str, state: str, reason: str) -> None:
        self._push(call, principal)

    def erase(self, call: Call, subject: str) -> dict:
        """Data-subject erasure: the account is deleted in every application it was pushed to."""
        sc = system_call(call.ctx, "provisioning")
        out = {}
        for u in self.targets.find(sc, "state", "ACTIVE") + self.targets.find(sc, "state", "DEGRADED") + self.targets.find(sc, "state", "PAUSED"):
            t = self.targets.get(sc, u)[0]
            link, ver = self._link(sc, t, subject)
            if not t["privacy_asset"]:
                continue
            if not link or link["state"] == "DELETED":
                out[t["privacy_asset"]] = "DONE"
                continue
            conn = self._connector(sc, t)
            try:
                def rm():
                    try:
                        conn.delete_account(sc.ctx, link["remote_id"])
                    except RemoteNotFound:
                        pass
                self._op(sc, t, subject, "DELETE", rm)
            except ContractError:
                out[t["privacy_asset"]] = "FAILED"
                continue
            self.store.delete(sc.ctx, "provisioned_account", link["uid"], ver, "HARD")
            out[t["privacy_asset"]] = "DONE"
        return out


def _public(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if k != "token_sealed"}
