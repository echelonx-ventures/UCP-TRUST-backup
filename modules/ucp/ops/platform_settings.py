"""What the platform operator configures on screen instead of in files or code: outside services with their credentials
(payment, email) and platform settings (billing rules, sign-up).

- Secrets are sealed with a key of the key manager and are write-only: no answer ever contains one, only whether it is set.
- Changing where a service lives (its host) drops its stored secrets, so nobody can redirect a key they cannot read.
- Every change names the operator and is evidence in the platform's own ledger."""
from __future__ import annotations

import secrets as _secrets
import time

from ucp_contracts import Ctx

from ..core.errors import AlreadyExists, GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, system_call

PLATFORM = Ctx("platform", "eu")
KINDS = ("PAYMENT", "EMAIL", "SIGN_IN", "IDENTITY", "SCREENING", "MONITORING", "BOT_CHECK", "LEAKED_PASSWORDS", "BACKUP")
ONE_AT_A_TIME = ("EMAIL", "IDENTITY", "SCREENING", "MONITORING", "BOT_CHECK", "LEAKED_PASSWORDS", "BACKUP")
FRESH_S = 15.0                      # other server processes notice a change within this time
EMAIL_FIELDS = [{"name": "host", "label": "Mail server (SMTP host)", "secret": False}, {"name": "port", "label": "Port", "secret": False, "optional": True},
                {"name": "security", "label": "Encryption", "secret": False, "options": ["starttls", "tls"]}, {"name": "from", "label": "Sender, e.g. Acme <no-reply@acme.example>", "secret": False},
                {"name": "username", "label": "User name", "secret": False}, {"name": "password", "label": "Password or API key", "secret": True}]

MONITORING_FIELDS = [{"name": "endpoint", "label": "Address of the monitoring service (SIEM)", "secret": False, "hint": "Events are sent as JSON to this address plus /v1/security-events"},
                     {"name": "token", "label": "Authorization header", "secret": True, "hint": "e.g. Bearer …", "optional": True},
                     {"name": "min_severity", "label": "Send events from", "secret": False, "options": ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]}]
BACKUP_FIELDS = [{"name": "endpoint", "label": "Address of the storage", "secret": False, "hint": "Any S3-compatible storage, e.g. https://s3.eu-central-1.amazonaws.com. Choose another provider or region than the server's"},
                 {"name": "region", "label": "Region", "secret": False, "hint": "As the provider names it, e.g. eu-central-1 or auto"}, {"name": "bucket", "label": "Bucket", "secret": False},
                 {"name": "folder", "label": "Folder", "secret": False, "optional": True}, {"name": "access_key", "label": "Access key ID", "secret": False},
                 {"name": "secret_key", "label": "Secret access key", "secret": True, "hint": "Needs the rights to list, read and write, not to delete. Remove old copies with a lifecycle rule at the provider"}]
FIXED = {"EMAIL": EMAIL_FIELDS, "MONITORING": MONITORING_FIELDS, "BACKUP": BACKUP_FIELDS}


class PlatformSettings:
    def __init__(self, store, kms, clock):
        self.kms, self.clock = kms, clock
        self.integrations = Repository(store, "integration", clock)
        self.settings = Repository(store, "platform_setting", clock)
        self.checks: dict = {}            # kind -> fn(definition, values): refuses what could not work
        self.hosts: dict = {}             # kind -> fn(definition, values) -> hosts the secrets go to
        self.in_use: list = []            # fn(uid) -> why it cannot be removed, or None
        self.on_change: list = [lambda: self._active.clear()]         # fn(): caches
        self._active: dict = {}           # kind -> ((record, values) | None, read at)

    # ---- sealing -------------------------------------------------------------------------------------------------
    def _key(self) -> str:
        call = system_call(PLATFORM, "settings")
        try:
            return self.settings.get(call, "sealing-key")[0]["ref"]
        except NotFound:
            ref = self.kms.generate(PLATFORM, self.kms.preferred_aead(), {"ENCRYPT", "DECRYPT"}, "SOFTWARE", "kd-eu")
            try:
                self.settings.create(call, "sealing-key", {"ref": ref, "state": "ACTIVE"}, "platform.sealing_key.created", {})
                return ref
            except AlreadyExists:                     # another process was first
                return self.settings.get(call, "sealing-key")[0]["ref"]

    def _aad(self, uid: str, name: str) -> bytes:
        return f"integration/{uid}/{name}".encode()

    # ---- settings ------------------------------------------------------------------------------------------------
    def get(self, name: str) -> dict | None:
        try:
            return self.settings.get(system_call(PLATFORM, "settings"), name)[0]["value"]
        except NotFound:
            return None

    def put(self, call: Call, name: str, value: dict) -> dict:
        doc = {"value": value, "changed_by": call.actor, "changed_at": self.clock.now(), "state": "ACTIVE"}
        try:
            _, v = self.settings.get(call, name)
            self.settings.update(call, name, v, doc, "platform.setting.changed", {"setting": name}, evidence={"evidence_class": "GOVERNANCE"})
        except NotFound:
            self.settings.create(call, name, doc, "platform.setting.changed", {"setting": name}, evidence={"evidence_class": "GOVERNANCE"})
        self._changed()
        return value

    def _changed(self) -> None:
        for fn in self.on_change:
            fn()

    # ---- integrations ----------------------------------------------------------------------------------------------
    @staticmethod
    def fields(doc: dict) -> list[dict]:
        return FIXED.get(doc["kind"]) or doc["definition"]["fields"]

    def save(self, call: Call, uid: str | None, kind: str, name: str, definition: dict | None, values: dict) -> dict:
        """Creates or changes one. A secret left out or empty keeps its stored value."""
        if kind not in KINDS:
            raise InvalidRequest(f"kind must be one of {KINDS}")
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 80:
            raise InvalidRequest("a name of up to 80 characters is required")
        if not isinstance(values, dict) or not all(isinstance(x, str) and len(x) <= 4096 for x in values.values()):
            raise InvalidRequest("values must be text")
        old, v = self.integrations.get(call, uid) if uid else (None, 0)
        if old and old["kind"] != kind:
            raise InvalidRequest("the kind cannot change")
        uid = uid or _secrets.token_hex(8)
        doc = {"uid": uid, "kind": kind, "name": name.strip(), "definition": definition or {}, "values": {}, "secrets": dict(old["secrets"]) if old else {},
               "state": old["state"] if old else "DISABLED", "changed_by": call.actor, "changed_at": self.clock.now()}
        if kind not in FIXED:
            self.checks[kind](doc["definition"], {})
        fields = self.fields(doc)
        unknown = set(values) - {f["name"] for f in fields}
        if unknown:
            raise InvalidRequest(f"unknown field(s): {', '.join(sorted(unknown))}")
        doc["values"] = {f["name"]: values.get(f["name"], (old or {}).get("values", {}).get(f["name"], "")).strip() for f in fields if not f.get("secret")}
        where = self.hosts[kind]
        if old and where(old["definition"], old["values"]) != where(doc["definition"], doc["values"]):
            doc["secrets"] = {}
        doc["secrets"] = {k: x for k, x in doc["secrets"].items() if k in {f["name"] for f in fields if f.get("secret")}}
        for f in fields:
            if f.get("secret") and values.get(f["name"], "").strip():
                doc["secrets"][f["name"]] = self.kms.encrypt(PLATFORM, self._key(), values[f["name"]].strip().encode(), self._aad(uid, f["name"])).hex()
        if doc["state"] == "ENABLED" and self.missing(doc):
            doc["state"] = "DISABLED"                       # e.g. its host changed and the secrets have to be entered again
        self.checks[kind](doc["definition"], {**{f["name"]: "x" if f.get("secret") else "" for f in fields}, **doc["values"]})
        event = {"integration": uid, "kind": kind, "secrets_changed": sorted(k for k in values if k in doc["secrets"] and values[k].strip())}
        if old:
            self.integrations.update(call, uid, v, doc, "platform.integration.changed", event, evidence={"evidence_class": "GOVERNANCE"})
        else:
            self.integrations.create(call, uid, doc, "platform.integration.added", event, evidence={"evidence_class": "GOVERNANCE"})
        self._changed()
        return self.public(doc)

    def missing(self, doc: dict) -> list[str]:
        return [f["label"] for f in self.fields(doc) if not f.get("optional") and not (doc["secrets"] if f.get("secret") else doc["values"]).get(f["name"])]

    def public(self, doc: dict) -> dict:
        return {**{k: doc[k] for k in ("uid", "kind", "name", "definition", "values", "state", "changed_by", "changed_at")}, "fields": self.fields(doc),
                "secrets": {f["name"]: f["name"] in doc["secrets"] for f in self.fields(doc) if f.get("secret")}, "missing": self.missing(doc)}

    def list(self, kind: str | None = None) -> list[dict]:
        call = system_call(PLATFORM, "settings")
        docs = [self.integrations.get(call, u)[0] for st in ("ENABLED", "DISABLED") for u in self.integrations.find(call, "state", st)]
        return sorted((self.public(d) for d in docs if kind in (None, d["kind"])), key=lambda d: d["name"].casefold())

    def raw(self, uid: str) -> dict:
        return self.integrations.get(system_call(PLATFORM, "settings"), uid)[0]

    def opened(self, uid: str) -> tuple[dict, dict]:
        """The record and all its values, secrets included: for making calls, never for answers."""
        doc = self.raw(uid)
        opened = {k: self.kms.decrypt(PLATFORM, self._key(), bytes.fromhex(x), self._aad(uid, k)).decode() for k, x in doc["secrets"].items()}
        return doc, {**{f["name"]: "" for f in self.fields(doc)}, **doc["values"], **opened}

    def active(self, kind: str) -> tuple[dict, dict] | None:
        """The service in use, of the kinds that have one."""
        hit = self._active.get(kind)
        if not hit or time.monotonic() - hit[1] > FRESH_S:
            on = next((d for d in self.list(kind) if d["state"] == "ENABLED"), None)
            hit = self._active[kind] = (self.opened(on["uid"]) if on else None, time.monotonic())
        return hit[0]

    def set_state(self, call: Call, uid: str, enabled: bool) -> dict:
        doc, v = self.integrations.get(call, uid)
        if enabled and self.missing(doc):
            raise GuardFailed(f"still missing: {', '.join(self.missing(doc))}")
        if not enabled:
            self._need_free(uid)
        if enabled and doc["kind"] in ONE_AT_A_TIME:
            for other in self.list(doc["kind"]):
                if other["uid"] != uid and other["state"] == "ENABLED":
                    o, ov = self.integrations.get(call, other["uid"])
                    self.integrations.update(call, other["uid"], ov, {**o, "state": "DISABLED"}, "platform.integration.disabled", {"integration": other["uid"]})
        doc["state"] = "ENABLED" if enabled else "DISABLED"
        self.integrations.update(call, uid, v, doc, "platform.integration.enabled" if enabled else "platform.integration.disabled", {"integration": uid},
                                 evidence={"evidence_class": "GOVERNANCE"})
        self._changed()
        return self.public(doc)

    def _need_free(self, uid: str) -> None:
        for fn in self.in_use:
            why = fn(uid)
            if why:
                raise GuardFailed(why)

    def remove(self, call: Call, uid: str) -> None:
        doc, v = self.integrations.get(call, uid)
        if doc["state"] == "ENABLED":
            raise GuardFailed("turn it off first")
        self._need_free(uid)
        self.integrations.update(call, uid, v, {**doc, "secrets": {}, "values": {}, "state": "REMOVED"}, "platform.integration.removed", {"integration": uid},
                                 evidence={"evidence_class": "GOVERNANCE"})
        self.integrations.store.delete(call.ctx, "integration", uid, v + 1, "HARD")          # sealed secrets go with their history
        self._changed()
