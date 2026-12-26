"""Configuration and feature governance (architecture §24.4.3 Config & Feature Governance, §27.4).

- Configuration is versioned per key. A change is proposed, approved by someone other than its author (LAW 10) and then
  applied; every applied version is kept, and a rollback is itself a change that goes through approval.
- Feature flags are configuration with a rule: on or off, a percentage rollout (a stable hash of flag and principal,
  so a person keeps the same answer as the percentage grows), an allow list and the deployment profiles it may run in.
- A kill switch turns a flag off at once without approval: stopping a feature is always safe, starting one is not. It is
  recorded and the next change to the flag goes through approval as usual.
"""
from __future__ import annotations

import hashlib
import re

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine
from ..core.util import new_uid

CHANGE_SM = StateMachine("ConfigChange", {("PROPOSED", "approve"): "APPLIED", ("PROPOSED", "reject"): "REJECTED",
                                          ("PROPOSED", "withdraw"): "WITHDRAWN", ("PROPOSED", "supersede"): "SUPERSEDED"})
KEY_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,127}$")
PROFILES = ("memory", "sqlite", "production", "alt")


def _flag_rule(value) -> dict:
    if not isinstance(value, dict):
        raise InvalidRequest("a flag value is {enabled, rollout_percent?, allow?, profiles?}")
    rule = {"enabled": bool(value.get("enabled")), "rollout_percent": value.get("rollout_percent", 100),
            "allow": sorted(set(value.get("allow") or [])), "profiles": sorted(set(value.get("profiles") or PROFILES))}
    if not isinstance(rule["rollout_percent"], int) or not 0 <= rule["rollout_percent"] <= 100:
        raise InvalidRequest("rollout_percent must be an integer 0–100")
    if any(p not in PROFILES for p in rule["profiles"]):
        raise InvalidRequest(f"profiles must be among {PROFILES}")
    return rule


class ConfigService:
    def __init__(self, store, clock, profile: str):
        self.clock, self.profile = clock, profile
        self.entries = Repository(store, "config_entry", clock)
        self.changes = Repository(store, "config_change", clock)

    def propose(self, call: Call, key: str, value, kind: str = "SETTING", reason: str = "") -> dict:
        if not KEY_RE.match(key or ""):
            raise InvalidRequest("key must be lower-case letters, digits, '.', '-' or '_'")
        if kind not in ("SETTING", "FLAG"):
            raise InvalidRequest("kind must be SETTING or FLAG")
        if not reason:
            raise InvalidRequest("a reason is required")
        try:
            entry = self.entries.get(call, key)[0]
            if entry["kind"] != kind:
                raise InvalidRequest(f"{key} is a {entry['kind']}")
        except NotFound:
            entry = None
        if kind == "FLAG":
            value = _flag_rule(value)
        for old in self.changes.find(call, "key", key):                      # one open proposal per key
            d = self.changes.get(call, old)[0]
            if d["state"] == "PROPOSED":
                self.changes.transition(call, old, CHANGE_SM, "supersede", "config.change.superseded", payload={"change_ref": old})
        now = self.clock.now()
        uid = new_uid("config_change", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "key": key, "kind": kind, "value": value, "reason": reason, "author": call.actor, "proposed_at": now,
               "base_version": entry["version"] if entry else 0, "state": "PROPOSED"}
        self.changes.create(call, uid, doc, "config.change.proposed", {"change_ref": uid, "key": key, "kind": kind},
                            evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid]})
        return doc

    def approve(self, call: Call, uid: str) -> dict:
        ch = self.changes.get(call, uid)[0]
        if call.actor == ch["author"]:
            raise GuardFailed("a configuration change is approved by someone other than its author (LAW 10)")
        if ch["state"] != "PROPOSED":
            raise GuardFailed(f"change is {ch['state']}")
        try:
            entry, v = self.entries.get(call, ch["key"])
        except NotFound:
            entry, v = None, 0
        if (entry["version"] if entry else 0) != ch["base_version"]:
            raise GuardFailed("the entry changed after this proposal; propose again")
        now = self.clock.now()
        version = ch["base_version"] + 1
        applied = {"version": version, "value": ch["value"], "change": uid, "author": ch["author"], "approver": call.actor, "at": now}
        if entry:
            entry["history"].append({k: entry[k] for k in ("version", "value", "change", "author", "approver", "at")})
            entry.update(applied)
            self.entries.update(call, ch["key"], v, entry, "config.entry.changed", {"key": ch["key"], "version": version},
                                evidence={"evidence_class": "GOVERNANCE", "subject_refs": [ch["key"], uid]})
        else:
            entry = {"key": ch["key"], "kind": ch["kind"], "state": "ACTIVE", "history": [], "killed": None, **applied}
            self.entries.create(call, ch["key"], entry, "config.entry.created", {"key": ch["key"], "version": version},
                                evidence={"evidence_class": "GOVERNANCE", "subject_refs": [ch["key"], uid]})
        self.changes.transition(call, uid, CHANGE_SM, "approve", "config.change.applied",
                                mutate=lambda d: d.update(approver=call.actor, applied_at=now, version=version), payload={"change_ref": uid})
        return entry

    def reject(self, call: Call, uid: str, reason: str) -> dict:
        ch = self.changes.get(call, uid)[0]
        event = "withdraw" if call.actor == ch["author"] else "reject"
        return self.changes.transition(call, uid, CHANGE_SM, event, "config.change.withdrawn" if event == "withdraw" else "config.change.rejected",
                                       mutate=lambda d: d.update(closed_by=call.actor, close_reason=reason), payload={"change_ref": uid})

    def propose_rollback(self, call: Call, key: str, reason: str) -> dict:
        entry = self.entries.get(call, key)[0]
        if not entry["history"]:
            raise GuardFailed("no earlier version to roll back to")
        return self.propose(call, key, entry["history"][-1]["value"], entry["kind"], f"rollback: {reason}")

    def get(self, call: Call, key: str) -> dict:
        return self.entries.get(call, key)[0]

    def value(self, call: Call, key: str, default=None):
        try:
            return self.entries.get(call, key)[0]["value"]
        except NotFound:
            return default

    def pending(self, call: Call) -> list[dict]:
        return [self.changes.get(call, u)[0] for u in self.changes.find(call, "state", "PROPOSED")]

    # ---- feature flags ----------------------------------------------------------------------------------------------
    def kill(self, call: Call, key: str, reason: str) -> dict:
        entry, v = self.entries.get(call, key)
        if entry["kind"] != "FLAG":
            raise InvalidRequest(f"{key} is not a feature flag")
        if not reason:
            raise InvalidRequest("a reason is required")
        entry["history"].append({k: entry[k] for k in ("version", "value", "change", "author", "approver", "at")})
        entry.update(version=entry["version"] + 1, value={**entry["value"], "enabled": False}, change=None, author=call.actor,
                     approver=None, at=self.clock.now(), killed={"by": call.actor, "reason": reason, "at": self.clock.now()})
        self.entries.update(call, key, v, entry, "config.flag.killed", {"key": key, "reason": reason},
                            evidence={"evidence_class": "GOVERNANCE", "subject_refs": [key]})
        return entry

    @staticmethod
    def bucket(key: str, principal: str) -> int:
        return int.from_bytes(hashlib.sha256(f"{key}\x1f{principal}".encode()).digest()[:4], "big") % 100

    def enabled(self, call: Call, key: str, principal: str | None = None) -> dict:
        try:
            entry = self.entries.get(call, key)[0]
        except NotFound:
            return {"flag": key, "enabled": False, "reason": "UNKNOWN_FLAG"}
        if entry["kind"] != "FLAG":
            raise InvalidRequest(f"{key} is not a feature flag")
        rule = entry["value"]
        if not rule["enabled"]:
            return {"flag": key, "enabled": False, "reason": "KILLED" if entry["killed"] and entry["change"] is None else "OFF",
                    "version": entry["version"]}
        if self.profile not in rule["profiles"]:
            return {"flag": key, "enabled": False, "reason": "PROFILE", "version": entry["version"]}
        if principal and principal in rule["allow"]:
            return {"flag": key, "enabled": True, "reason": "ALLOW_LIST", "version": entry["version"]}
        if rule["rollout_percent"] >= 100:
            return {"flag": key, "enabled": True, "reason": "ON", "version": entry["version"]}
        if principal is None:
            return {"flag": key, "enabled": False, "reason": "ROLLOUT_NEEDS_PRINCIPAL", "version": entry["version"]}
        on = self.bucket(key, principal) < rule["rollout_percent"]
        return {"flag": key, "enabled": on, "reason": "ROLLOUT", "version": entry["version"]}
