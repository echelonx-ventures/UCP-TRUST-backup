"""Registry (architecture §24.4.3 Registry Service, §09): schema registry and signed registry snapshots.

Schema registry
- A subject (an event type, an API object, a credential payload) has numbered schema versions written in a subset of
  JSON Schema: type, properties, required, enum, items, additionalProperties, minLength/maxLength, minimum/maximum.
- Each subject has a compatibility mode. BACKWARD: readers on the new schema can read data written with the old one (no
  new required fields, no changed types, no removed enum values). FORWARD: readers on the old schema can read new data (no
  removed required fields, no changed types, no added enum values). FULL is both; NONE checks nothing. An incompatible
  version is refused with the reasons.
- `validate` checks a payload against a version (the latest by default) and lists every problem with its path.

Snapshots
- A snapshot pins what the platform's behaviour depends on at a point in time: the action registry, role versions, active
  policy versions and schema versions, each by digest. It is signed with the tenant's evidence key, so a decision can be
  tied to the exact registry it was made under, and two snapshots can be compared.
"""
from __future__ import annotations

import base64
import re

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository
from ..core.util import canonical_json, digest, new_uid

SUBJECT_RE = re.compile(r"^[a-z][a-z0-9_.-]{1,127}$")
MODES = ("BACKWARD", "FORWARD", "FULL", "NONE")
TYPES = ("object", "array", "string", "integer", "number", "boolean", "null")
KEYWORDS = {"type", "properties", "required", "enum", "items", "additionalProperties", "minLength", "maxLength", "minimum",
            "maximum", "description", "title", "default"}


def _check_schema(s, path="$") -> list[str]:
    if not isinstance(s, dict):
        return [f"{path}: a schema must be an object"]
    out = [f"{path}: unsupported keyword {k}" for k in s if k not in KEYWORDS]
    t = s.get("type")
    if t is not None and t not in TYPES:
        out.append(f"{path}: unknown type {t}")
    for name, sub in (s.get("properties") or {}).items():
        out += _check_schema(sub, f"{path}.{name}")
    if "items" in s:
        out += _check_schema(s["items"], f"{path}[]")
    req = s.get("required", [])
    if not isinstance(req, list) or any(r not in (s.get("properties") or {}) for r in req):
        out.append(f"{path}: every required field must be declared in properties")
    return out


def _compat(old: dict, new: dict, mode: str, path="$") -> list[str]:
    if mode == "NONE":
        return []
    out = []
    if old.get("type") != new.get("type"):
        return [f"{path}: type changed from {old.get('type')} to {new.get('type')}"]
    if "enum" in old or "enum" in new:
        o, n = set(map(repr, old.get("enum", []))), set(map(repr, new.get("enum", [])))
        if mode in ("BACKWARD", "FULL") and o - n:
            out.append(f"{path}: enum values removed {sorted(o - n)}")
        if mode in ("FORWARD", "FULL") and n - o:
            out.append(f"{path}: enum values added {sorted(n - o)}")
    op, np_ = old.get("properties") or {}, new.get("properties") or {}
    oreq, nreq = set(old.get("required", [])), set(new.get("required", []))
    if mode in ("BACKWARD", "FULL"):
        out += [f"{path}.{f}: new required field" for f in sorted(nreq - oreq)]
    if mode in ("FORWARD", "FULL"):
        out += [f"{path}.{f}: required field removed or made optional" for f in sorted(oreq - nreq)]
    for f in sorted(set(op) & set(np_)):
        out += _compat(op[f], np_[f], mode, f"{path}.{f}")
    if "items" in old and "items" in new:
        out += _compat(old["items"], new["items"], mode, f"{path}[]")
    return out


def validate_value(schema: dict, value, path="$") -> list[str]:
    out = []
    t = schema.get("type")
    ok = {"object": isinstance(value, dict), "array": isinstance(value, list), "string": isinstance(value, str),
          "integer": isinstance(value, int) and not isinstance(value, bool),
          "number": isinstance(value, (int, float)) and not isinstance(value, bool), "boolean": isinstance(value, bool),
          "null": value is None}
    if t and not ok[t]:
        return [f"{path}: expected {t}"]
    if "enum" in schema and value not in schema["enum"]:
        out.append(f"{path}: not one of {schema['enum']}")
    if isinstance(value, str):
        if "minLength" in schema and len(value) < schema["minLength"]:
            out.append(f"{path}: shorter than {schema['minLength']}")
        if "maxLength" in schema and len(value) > schema["maxLength"]:
            out.append(f"{path}: longer than {schema['maxLength']}")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if "minimum" in schema and value < schema["minimum"]:
            out.append(f"{path}: below {schema['minimum']}")
        if "maximum" in schema and value > schema["maximum"]:
            out.append(f"{path}: above {schema['maximum']}")
    if isinstance(value, dict):
        props = schema.get("properties") or {}
        out += [f"{path}.{r}: required" for r in schema.get("required", []) if r not in value]
        for k, v in value.items():
            if k in props:
                out += validate_value(props[k], v, f"{path}.{k}")
            elif schema.get("additionalProperties") is False:
                out.append(f"{path}.{k}: not allowed")
    if isinstance(value, list) and "items" in schema:
        for i, v in enumerate(value):
            out += validate_value(schema["items"], v, f"{path}[{i}]")
    return out


class RegistryService:
    def __init__(self, store, entitlements, policy, kms, clock, tenant_keys):
        self.entitlements, self.policy, self.kms, self.clock, self.tenant_keys = entitlements, policy, kms, clock, tenant_keys
        self.subjects = Repository(store, "schema_subject", clock)
        self.snapshots = Repository(store, "registry_snapshot", clock)

    # ---- schemas -------------------------------------------------------------------------------------------
    def register_schema(self, call: Call, subject: str, schema: dict, compatibility: str | None = None) -> dict:
        if not SUBJECT_RE.match(subject or ""):
            raise InvalidRequest("subject must be lower-case letters, digits, '.', '-' or '_'")
        problems = _check_schema(schema)
        if problems:
            raise InvalidRequest("invalid schema", problems=problems)
        try:
            doc, v = self.subjects.get(call, subject)
        except NotFound:
            doc, v = None, 0
        mode = compatibility or (doc["compatibility"] if doc else "BACKWARD")
        if mode not in MODES:
            raise InvalidRequest(f"compatibility must be one of {MODES}")
        if doc:
            latest = doc["versions"][-1]
            if digest(latest["schema"]) == digest(schema):
                return {"subject": subject, "version": latest["version"], "unchanged": True}
            issues = _compat(latest["schema"], schema, mode)
            if issues:
                raise GuardFailed(f"incompatible with version {latest['version']} under {mode}", issues=issues)
            ver = latest["version"] + 1
            doc["versions"].append({"version": ver, "schema": schema, "digest": digest(schema), "by": call.actor, "at": self.clock.now()})
            doc["compatibility"] = mode
            self.subjects.update(call, subject, v, doc, "registry.schema.versioned", {"subject": subject, "version": ver})
        else:
            ver = 1
            doc = {"subject": subject, "compatibility": mode, "state": "ACTIVE",
                   "versions": [{"version": 1, "schema": schema, "digest": digest(schema), "by": call.actor, "at": self.clock.now()}]}
            self.subjects.create(call, subject, doc, "registry.schema.registered", {"subject": subject, "version": 1})
        return {"subject": subject, "version": ver, "compatibility": mode}

    def schema(self, call: Call, subject: str, version: int | None = None) -> dict:
        doc = self.subjects.get(call, subject)[0]
        if version is None:
            return doc["versions"][-1]
        for x in doc["versions"]:
            if x["version"] == version:
                return x
        raise NotFound(f"{subject} has no version {version}")

    def validate(self, call: Call, subject: str, payload, version: int | None = None) -> dict:
        s = self.schema(call, subject, version)
        problems = validate_value(s["schema"], payload)
        return {"subject": subject, "version": s["version"], "valid": not problems, "problems": problems}

    def subjects_list(self, call: Call) -> list[dict]:
        return [{"subject": d["subject"], "compatibility": d["compatibility"], "latest": d["versions"][-1]["version"]}
                for d in (self.subjects.get(call, u)[0] for u in self.subjects.find(call, "state", "ACTIVE"))]

    # ---- snapshots -----------------------------------------------------------------------------------------------
    def _contents(self, call: Call) -> dict:
        actions = {a["code"]: digest(a) for a in self.entitlements.all_actions(call)}
        roles = {r["name"]: r["version"] for r in self.entitlements.all_roles(call)}
        policies = {p["name"]: p["active"]["version"] for p in self.policy.list(call) if p.get("active")}
        schemas = {s["subject"]: s["latest"] for s in self.subjects_list(call)}
        _, bundle_digest, _ = self.policy.bundle(call)
        return {"actions": actions, "roles": roles, "policies": policies, "schemas": schemas, "policy_bundle": bundle_digest}

    def snapshot(self, call: Call, label: str = "") -> dict:
        now = self.clock.now()
        contents = self._contents(call)
        body = {"tenant": call.ctx.tenant, "taken_at": now, "label": label, "digest": digest(contents),
                "counts": {k: len(v) for k, v in contents.items() if isinstance(v, dict)}}
        key = self.tenant_keys(call.ctx)["evidence"]
        uid = new_uid("registry_snapshot", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "body": body, "contents": contents, "state": "TAKEN",
               "signature": base64.b64encode(self.kms.sign(call.ctx, key, canonical_json(body).encode())).decode(),
               "public_key": self.kms.get_public(call.ctx, key).hex()}
        self.snapshots.create(call, uid, doc, "registry.snapshot.taken", {"snapshot_ref": uid, "digest": body["digest"]},
                              evidence={"evidence_class": "GOVERNANCE", "subject_refs": [uid]})
        return doc

    def verify_snapshot(self, call: Call, snap: dict) -> bool:
        try:
            return digest(snap["contents"]) == snap["body"]["digest"] and self.kms.verify(
                call.ctx, "ED25519", bytes.fromhex(snap["public_key"]), canonical_json(snap["body"]).encode(), base64.b64decode(snap["signature"]))
        except (KeyError, ValueError, TypeError):
            return False

    def diff(self, call: Call, a_uid: str, b_uid: str) -> dict:
        a, b = self.snapshots.get(call, a_uid)[0]["contents"], self.snapshots.get(call, b_uid)[0]["contents"]
        out = {}
        for section in ("actions", "roles", "policies", "schemas"):
            sa, sb = a.get(section, {}), b.get(section, {})
            changes = {"added": sorted(set(sb) - set(sa)), "removed": sorted(set(sa) - set(sb)),
                       "changed": sorted(k for k in set(sa) & set(sb) if sa[k] != sb[k])}
            if any(changes.values()):
                out[section] = changes
        if a.get("policy_bundle") != b.get("policy_bundle"):
            out["policy_bundle"] = {"from": a.get("policy_bundle"), "to": b.get("policy_bundle")}
        return out
