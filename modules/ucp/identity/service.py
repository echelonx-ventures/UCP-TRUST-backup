"""Identity domain (architecture §05.1, §06.1, §07.1–07.2): principals, identifiers, attributes."""
from __future__ import annotations

from ucp_contracts import ContractError

from ..core.errors import AlreadyExists, ConflictVersion, GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Generation, Repository, StateMachine
from ..core.util import new_uid

PRINCIPAL_SM = StateMachine("Principal", {
    ("PENDING", "activate"): "ACTIVE", ("PENDING", "reject"): "REJECTED",
    ("ACTIVE", "suspend"): "SUSPENDED", ("SUSPENDED", "reactivate"): "ACTIVE",
    ("ACTIVE", "lock"): "LOCKED", ("LOCKED", "unlock"): "ACTIVE",
    ("ACTIVE", "deactivate"): "DEACTIVATED", ("SUSPENDED", "deactivate"): "DEACTIVATED", ("LOCKED", "deactivate"): "DEACTIVATED",
    ("DEACTIVATED", "reactivate"): "ACTIVE",
})
NON_HUMAN_PREFIXES = ("PRN.DEV", "PRN.MCH", "PRN.AUT", "PRN.AGT.SFT", "PRN.AGT.AI", "PRN.TWN")


def normalize_identifier(namespace: str, value: str) -> str:
    v = value.strip()
    if namespace == "EMAIL":
        if "@" not in v or v.startswith("@") or v.endswith("@"):
            raise InvalidRequest("invalid email address")
        return v.casefold()
    if namespace in ("SERIAL", "VIN", "DRONE_REMOTE_ID"):              # IDF.DEVICE identifiers (§03)
        if not v or len(v) > 64 or not all(c.isalnum() or c in "-_." for c in v):
            raise InvalidRequest(f"invalid {namespace.lower()}")
        return v.upper()
    if namespace in ("USERNAME", "EMPLOYEE_NO", "CLIENT_ID"):
        if not v or len(v) > 128:
            raise InvalidRequest(f"invalid {namespace.lower()}")
        return v.casefold() if namespace == "USERNAME" else v
    raise InvalidRequest(f"unsupported identifier namespace {namespace}")


class IdentityService:
    def __init__(self, store, clock):
        self.clock = clock
        self.principals = Repository(store, "principal", clock)
        self.identifiers = Repository(store, "identifier", clock)
        self.state_observers: list = []        # fn(call, uid, new_state, reason): e.g. revoke physical keys on suspension
        self.attribute_observers: list = []    # fn(call, uid): e.g. push changed attributes to downstream applications
        self.email_observers: list = []        # fn(call, email, added): a person got or lost this address
        self.search_index = None                # SearchIndex provider (set by the container): directory search
        self.index_state = Generation(store, "directory-index-failures", clock)

    def create_principal(self, call: Call, principal_type: str, display_name: str, identifiers: list[dict],
                         attributes: dict | None = None, verified_by: str | None = None, accountable: list[str] | None = None) -> str:
        if not principal_type.startswith("PRN."):
            raise InvalidRequest("principal_type must be a PRN.* code")
        if not identifiers:
            raise InvalidRequest("at least one identifier is required")
        now = self.clock.now()
        uid = new_uid("principal", call.ctx.sovereign, call.ctx.tenant, now)
        claimed = []
        try:
            for ident in identifiers:
                norm = normalize_identifier(ident["namespace"], ident["value"])
                key = f"{ident['namespace']}:{norm}"
                self.identifiers.create(call, key, {"principal": uid, "namespace": ident["namespace"], "state": "ACTIVE"},
                                        "identity.identifier.added", {"principal_ref": uid, "namespace": ident["namespace"]})
                claimed.append({"namespace": ident["namespace"], "value": norm, "key": key,
                                "verification": {"status": "VERIFIED" if verified_by else "UNVERIFIED", "method": verified_by}})
        except AlreadyExists:
            raise AlreadyExists("identifier already in use") from None
        attrs = {k: {"value": v, "source": verified_by or "SELF_ASSERTED", "assurance": 0.9 if verified_by else 0.2}
                 for k, v in (attributes or {}).items()}
        doc = {"uid": uid, "principal_type": principal_type, "state": "PENDING", "display_name": display_name,
               "identifiers": claimed, "attributes": attrs, "accountable_parties": accountable or [],
               "created_at": now, "flags": []}
        self.principals.create(call, uid, doc, "identity.principal.created",
                               {"principal_type": principal_type, "identifier_count": len(claimed)})
        self._emails(call, doc, True)
        self._index(call, doc)
        return uid

    def _emails(self, call: Call, doc: dict, added: bool) -> None:
        if doc["principal_type"].startswith("PRN.HUM."):
            for i in doc["identifiers"]:
                if i["namespace"] == "EMAIL":
                    for fn in self.email_observers:
                        fn(call, i["value"], added)

    def change_email(self, call: Call, uid: str, email: str, method: str) -> str:
        """Gives a person a new, already verified address and frees the old one. Returns the old one. The new address is claimed
        first, so a stop halfway leaves both leading to this person, never one leading to nobody."""
        norm, before = normalize_identifier("EMAIL", email), self.get(call, uid)
        old = next((i for i in before["identifiers"] if i["namespace"] == "EMAIL"), None)
        if old is None:
            raise GuardFailed("the account has no email address")
        if old["value"] == norm:
            raise InvalidRequest("this is the address the account already has")
        key = f"EMAIL:{norm}"
        try:
            self.identifiers.create(call, key, {"principal": uid, "namespace": "EMAIL", "state": "ACTIVE"}, "identity.identifier.added",
                                    {"principal_ref": uid, "namespace": "EMAIL"})
        except AlreadyExists:
            raise AlreadyExists("this address belongs to another account") from None

        def swap(d):
            d["identifiers"] = [i for i in d["identifiers"] if i["namespace"] != "EMAIL"] + [
                {"namespace": "EMAIL", "value": norm, "key": key, "verification": {"status": "VERIFIED", "method": method}}]
        d = self._mutate(call, uid, swap, "identity.email.changed", {"method": method})
        self.identifiers.store.delete(call.ctx, "identifier", old["key"], self.identifiers.get(call, old["key"])[1], "HARD")
        self._emails(call, before, False)
        self._emails(call, d, True)
        self._index(call, d)
        for fn in self.attribute_observers:
            fn(call, uid)
        return old["value"]

    def get(self, call: Call, uid: str) -> dict:
        return self.principals.get(call, uid)[0]

    @staticmethod
    def _search_fields(d: dict) -> dict:
        return {"name": d["display_name"], "ids": " ".join(i["value"] for i in d["identifiers"]),
                "department": (d["attributes"].get("department") or {}).get("value") or ""}

    def _index(self, call: Call, d: dict) -> None:
        """Index after the record is committed. If the index is unreachable the change still stands: the tenant is marked
        for a rebuild, which the scheduled job performs."""
        if self.search_index is None:
            return
        try:
            if "ERASED" in d.get("flags", []):
                self.search_index.delete(call.ctx, "principals", d["uid"])
            else:
                self.search_index.index(call.ctx, "principals", d["uid"], self._search_fields(d), "PERSONAL", {"DIRECTORY"})
        except (ContractError, OSError, ConnectionError):
            self.index_state.bump(call)

    def reindex(self, call: Call) -> int:
        """Rebuilds the directory index from the principals (new deployments, or after a failure between a write and its index update)."""
        n = 0
        for state in ("ACTIVE", "SUSPENDED", "LOCKED", "DEACTIVATED", "PENDING", "REJECTED"):
            for uid in self.principals.find(call, "state", state):
                self._index(call, self.get(call, uid))
                n += 1
        return n

    def search(self, call: Call, text: str = "", limit: int = 50) -> list[dict]:
        """Directory search by name, identifier or department, served by the SearchIndex (prefix match on every term,
        script- and diacritic-insensitive). Each hit is re-checked against the live record, so a stale index entry can
        make a person briefly unfindable but never returns the wrong person. Without a query: the first page by UID."""
        from ucp_kernel.text import normalize_tokens
        limit = max(1, min(int(limit), 200))
        terms = normalize_tokens(text or "")
        if self.search_index is not None and terms:
            ids = self.search_index.search(call.ctx, "principals", text, "DIRECTORY", limit=limit * 2 + 10)
        elif terms:                                                    # no index configured: scan (small directories only)
            ids = [u for st in ("ACTIVE", "SUSPENDED", "LOCKED", "DEACTIVATED", "PENDING") for u in self.principals.find(call, "state", st)]
        else:
            ids = sorted(u for st in ("ACTIVE", "SUSPENDED", "LOCKED", "DEACTIVATED", "PENDING") for u in self.principals.find(call, "state", st))[:limit]
        out = []
        for uid in ids:
            try:
                d = self.get(call, uid)
            except NotFound:
                continue
            if "ERASED" in d["flags"]:
                continue
            toks = set(normalize_tokens(" ".join(str(v) for v in self._search_fields(d).values())))
            if not all(any(t.startswith(w) for t in toks) for w in terms):
                continue
            out.append({"uid": uid, "display_name": d["display_name"], "state": d["state"], "type": d["principal_type"],
                        "identifiers": [{"namespace": i["namespace"], "value": i["value"]} for i in d["identifiers"]],
                        "department": (d["attributes"].get("department") or {}).get("value")})
        return sorted(out, key=lambda x: x["display_name"].casefold())[:limit]

    def principals_in_state(self, call: Call, state: str) -> list[str]:
        return self.principals.find(call, "state", state)

    def resolve(self, call: Call, namespace: str, value: str) -> str:
        try:
            doc, _ = self.identifiers.get(call, f"{namespace}:{normalize_identifier(namespace, value)}")
        except (NotFound, InvalidRequest):
            raise NotFound("no such principal") from None
        if doc["state"] != "ACTIVE":
            raise NotFound("no such principal")
        return doc["principal"]

    def activate(self, call: Call, uid: str) -> dict:
        p = self.get(call, uid)
        if p["principal_type"].startswith(NON_HUMAN_PREFIXES):
            if not p["accountable_parties"]:
                raise GuardFailed("non-human principals need an accountable party (LAW 6)")
        elif not any(i["verification"]["status"] == "VERIFIED" for i in p["identifiers"]):
            raise GuardFailed("a verified identifier is required to activate a human principal")
        return self.principals.transition(call, uid, PRINCIPAL_SM, "activate", "identity.principal.activated")

    def verify_identifier(self, call: Call, uid: str, namespace: str, method: str) -> dict:
        """Marks a principal's identifier as verified (for example by reception checking a visitor's ID)."""
        def apply(d):
            hit = [i for i in d["identifiers"] if i["namespace"] == namespace]
            if not hit:
                raise InvalidRequest(f"the principal has no {namespace} identifier")
            for i in hit:
                i["verification"] = {"status": "VERIFIED", "method": method}
        return self._mutate(call, uid, apply, "identity.identifier.verified", {"namespace": namespace, "method": method})

    def _notify(self, call: Call, uid: str, state: str, reason: str) -> None:
        for fn in self.state_observers:
            fn(call, uid, state, reason)

    def suspend(self, call: Call, uid: str, reason: str) -> dict:
        d = self.principals.transition(call, uid, PRINCIPAL_SM, "suspend", "identity.principal.suspended", payload={"reason_code": reason})
        self._notify(call, uid, "SUSPENDED", reason)
        return d

    def reactivate(self, call: Call, uid: str, reason: str) -> dict:
        d = self.principals.transition(call, uid, PRINCIPAL_SM, "reactivate", "identity.principal.reactivated", payload={"reason_code": reason})
        self._notify(call, uid, "ACTIVE", reason)
        return d

    def deactivate(self, call: Call, uid: str, reason: str) -> dict:
        d = self.principals.transition(call, uid, PRINCIPAL_SM, "deactivate", "identity.principal.deactivated",
                                       mutate=lambda d: d.update(deactivated_at=self.clock.now()), payload={"reason_code": reason})
        self._notify(call, uid, "DEACTIVATED", reason)
        return d

    def lock(self, call: Call, uid: str, until_ns: int) -> dict:
        return self.principals.transition(call, uid, PRINCIPAL_SM, "lock", "identity.principal.locked",
                                          mutate=lambda d: d.update(lockout_until=until_ns), payload={"lockout_until": until_ns})

    def unlock(self, call: Call, uid: str, path: str) -> dict:
        return self.principals.transition(call, uid, PRINCIPAL_SM, "unlock", "identity.principal.unlocked",
                                          mutate=lambda d: d.pop("lockout_until", None), payload={"unlock_path": path})

    def set_attributes(self, call: Call, uid: str, attributes: dict, source: str) -> dict:
        for _ in range(5):
            doc, v = self.principals.get(call, uid)
            for k, val in attributes.items():
                doc["attributes"][k] = {"value": val, "source": source, "assurance": 0.9 if source != "SELF_ASSERTED" else 0.2}
            try:
                self.principals.update(call, uid, v, doc, "identity.attribute.changed",
                                       {"attribute_codes": sorted(attributes), "source": source})
                self._index(call, doc)
                for fn in self.attribute_observers:
                    fn(call, uid)
                return doc
            except ConflictVersion:
                continue
        raise RuntimeError("attribute update contention")

    def _mutate(self, call: Call, uid: str, fn, event: str, payload: dict) -> dict:
        for _ in range(5):
            doc, v = self.principals.get(call, uid)
            fn(doc)
            try:
                self.principals.update(call, uid, v, doc, event, payload)
                return doc
            except ConflictVersion:
                continue
        raise RuntimeError("principal update contention")

    def rename(self, call: Call, uid: str, display_name: str) -> dict:
        if not display_name or len(display_name) > 128:
            raise InvalidRequest("a display name of up to 128 characters is required")
        d = self._mutate(call, uid, lambda d: d.update(display_name=display_name), "identity.principal.renamed", {})
        self._index(call, d)
        for fn in self.attribute_observers:
            fn(call, uid)
        return d

    def add_flag(self, call: Call, uid: str, flag: str) -> dict:
        return self._mutate(call, uid, lambda d: d.update(flags=sorted(set(d["flags"]) | {flag})), "identity.principal.flagged", {"flag": flag})

    def erase(self, call: Call, uid: str) -> None:
        """Right to erasure: removes the principal's personal data and its version history, releases its
        identifiers for reuse, and leaves a pseudonymized, deactivated stub so references stay resolvable."""
        doc, v = self.principals.get(call, uid)
        for ident in doc["identifiers"]:
            try:
                _, iv = self.identifiers.get(call, ident["key"])
                self.identifiers.store.delete(call.ctx, "identifier", ident["key"], iv, "HARD")
            except NotFound:
                pass
        self._emails(call, doc, False)
        self.principals.store.delete(call.ctx, "principal", uid, v, "HARD")
        stub = {"uid": uid, "principal_type": doc["principal_type"], "state": "DEACTIVATED", "display_name": "Erased user",
                "identifiers": [], "attributes": {}, "accountable_parties": [], "created_at": doc["created_at"],
                "deactivated_at": self.clock.now(), "flags": ["ERASED"]}
        self.principals.create(call, uid, stub, "identity.principal.erased", {"principal_type": doc["principal_type"]},
                               evidence={"evidence_class": "PRIVACY", "subject_refs": [uid]})
        self._index(call, stub)

    @staticmethod
    def attr(principal: dict, name: str, default=None):
        a = principal.get("attributes", {}).get(name)
        return a["value"] if a else default
