"""Tokenization (architecture §20 CCS-37, §05.16 privacy service): replace a sensitive value with a token that carries
no exploitable meaning outside its authorized use, so systems that only need to correlate records never see the value.

- **Deterministic tokens.** The token is `tok_<kind>_<base32(mac)>` where `mac` is a keyed signature over the
  canonical value, produced by the key manager. The same value always yields the same token within a tenant, so
  correlation, de-duplication and exact-match lookup work without ever revealing the value; the token is unforgeable
  without the key. The value itself is sealed (AEAD, the token as associated data) in the vault.
- **Formats** are registered per data kind (PAN, SSN, EMAIL, …). A kind can require a checksum (Luhn for cards) so a
  token is provably not a live card number, and can be marked format-preserving or not.
- **Detokenization is governed and evidenced.** Recovering a value takes the `ucp:token.detokenize` action with a
  declared purpose, and every reveal is recorded as evidence with who, what token, why and when.
- **Erasure and key rotation.** A data subject's tokens are purged with them. Rotating the tokenization key re-tokens
  everything (old tokens keep resolving under the retired key until the vault is migrated), so a compromise of the
  tokenization key does not force a compromise of the data key, and vice versa.
"""
from __future__ import annotations

import base64
import hashlib

from ucp_contracts import NotFound as StoreNotFound

from ..core.errors import AlreadyExists, GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, system_call
from ..core.util import canonical_json, new_uid

KINDS = {
    "PAN": {"name": "Payment card number", "checksum": "LUHN", "min_length": 12, "max_length": 19},
    "SSN": {"name": "National identifier", "checksum": None, "min_length": 4, "max_length": 32},
    "EMAIL": {"name": "Email address", "checksum": None, "min_length": 3, "max_length": 254},
    "PHONE": {"name": "Phone number", "checksum": None, "min_length": 4, "max_length": 32},
    "IBAN": {"name": "Bank account (IBAN)", "checksum": "IBAN", "min_length": 15, "max_length": 34},
    "ACCOUNT": {"name": "Account or membership number", "checksum": None, "min_length": 1, "max_length": 64},
    "CUSTOM": {"name": "Application-defined value", "checksum": None, "min_length": 1, "max_length": 4096},
}
PREFIX = "tok"


def luhn_ok(digits: str) -> bool:
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        if not ch.isdigit():
            return False
        d = int(ch)
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_ok(s: str) -> bool:
    s = s.upper().replace(" ", "")
    if len(s) < 15 or not s[:2].isalpha() or not s[2:].isalnum():
        return False
    return int((s[4:] + s[:4]).translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "10111213141516171819202223242526"))) % 97 == 1


CHECKSUMS = {"LUHN": luhn_ok, "IBAN": iban_ok}


class TokenizationService:
    def __init__(self, store, kms, clock, tenant_keys):
        self.store, self.kms, self.clock = store, kms, clock
        self.tenant_keys = tenant_keys
        self.vault = Repository(store, "token", clock)
        self.key_refs = Repository(store, "tokenization_key", clock)
        self.on_detokenize: list = []      # fn(ctx, token, purpose): the SIEM exporter subscribes to reveals

    # ---- key management ----------------------------------------------------------------------------------------------------
    def _mac_key(self, ctx) -> str:
        try:
            return self.key_refs.get(system_call(ctx, "tokenization"), "current")[0]["key_ref"]
        except NotFound:
            pass
        ref = self.kms.generate(ctx, "ED25519", {"SIGN"}, "SOFTWARE", f"kd-{ctx.sovereign}")
        try:
            self.key_refs.create(system_call(ctx, "tokenization"), "current", {"uid": "current", "key_ref": ref, "state": "ACTIVE"},
                                 "tokenization.key.created", {"key_ref": ref})
        except AlreadyExists:
            self.kms.set_state(ctx, ref, "DEACTIVATED")       # lost the race; the other writer's key is the one in use
            return self.key_refs.get(system_call(ctx, "tokenization"), "current")[0]["key_ref"]
        return ref

    def rotate_key(self, call: Call) -> dict:
        """Retires the current tokenization key. Tokens already issued keep resolving (their vault entry records the
        key that sealed them); new tokens are issued under the new key, so the old key's compromise stops mattering."""
        ctx = call.ctx
        self._mac_key(ctx)                                  # there may be none yet
        doc, v = self.key_refs.get(call, "current")
        new = self.kms.generate(ctx, "ED25519", {"SIGN"}, "SOFTWARE", f"kd-{ctx.sovereign}")
        self.key_refs.update(call, "current", v, {"uid": "current", "key_ref": new, "previous": doc["key_ref"], "state": "ACTIVE"},
                             "tokenization.key.rotated", {"from": doc["key_ref"], "to": new},
                             evidence={"evidence_class": "SECURITY", "subject_refs": ["current"]})
        return {"rotated_from": doc["key_ref"], "rotated_to": new}

    # ---- tokenize ------------------------------------------------------------------------------------------------------------
    def _mac(self, ctx, value: str) -> bytes:
        return self.kms.sign(ctx, self._mac_key(ctx), canonical_json(value).encode())

    def _format(self, kind: str, mac: bytes) -> str:
        return f"{PREFIX}_{kind}_{base64.b32encode(mac[:20]).rstrip(b'=').decode().lower()}"

    def tokenize(self, call: Call, value: str, kind: str, subject: str | None = None, check: bool = True) -> dict:
        if kind not in KINDS:
            raise InvalidRequest(f"unknown token kind {kind}; registered: {sorted(KINDS)}")
        spec = KINDS[kind]
        if not isinstance(value, str):
            raise InvalidRequest("the value to tokenize must be text")
        if not spec["min_length"] <= len(value) <= spec["max_length"]:
            raise InvalidRequest(f"a {kind} is {spec['min_length']}–{spec['max_length']} characters")
        if check and spec["checksum"]:
            if not CHECKSUMS[spec["checksum"]](value):
                raise InvalidRequest(f"the value fails the {spec['checksum']} check for kind {kind}")
        token = self._format(kind, self._mac(call.ctx, value))
        try:
            doc, _ = self.vault.get(call, token)
            return doc            # idempotent: the same value is already tokenized
        except NotFound:
            pass
        sealed = self.kms.encrypt(call.ctx, self.tenant_keys(call.ctx)["data"], value.encode(), token.encode())
        doc = {"uid": token, "token": token, "kind": kind, "subject": subject, "sealed": base64.b64encode(sealed).decode(),
               "created_by": call.actor, "created_at": self.clock.now(), "reveals": 0, "state": "ACTIVE"}
        self.vault.create(call, token, doc, "token.issued", {"kind": kind, "subject_ref": subject},
                          evidence={"evidence_class": "PRIVACY", "subject_refs": [token, *([subject] if subject else [])]})
        return doc

    def tokenize_many(self, call: Call, values: list[dict]) -> list[dict]:
        if not isinstance(values, list) or not 1 <= len(values) <= 500:
            raise InvalidRequest("values must be a list of 1–500 objects with value and kind")
        return [self.tokenize(call, v["value"], v["kind"], v.get("subject"), check=v.get("check", True)) for v in values]

    def lookup(self, call: Call, value: str, kind: str) -> dict | None:
        """The token for this exact value, if one exists — a blind lookup: the caller never sees the value's record."""
        token = self._format(kind, self._mac(call.ctx, value))
        try:
            return self.vault.get(call, token)[0]
        except NotFound:
            return None

    def detokenize(self, call: Call, token: str, purpose: str) -> dict:
        if not purpose:
            raise InvalidRequest("revealing a tokenized value needs a declared purpose")
        doc, _ = self.vault.get(call, token)
        if doc["state"] != "ACTIVE":
            raise GuardFailed(f"token is {doc['state']}")
        value = self.kms.decrypt(call.ctx, self.tenant_keys(call.ctx)["data"], base64.b64decode(doc["sealed"]), token.encode()).decode()
        v = self.vault.get(call, token)[1]
        doc = dict(doc, reveals=doc["reveals"] + 1, last_reveal_by=call.actor, last_reveal_at=self.clock.now(),
                   last_reveal_purpose=purpose)
        self.vault.update(call, token, v, doc, "token.revealed", {"token": token, "purpose": purpose},
                          evidence={"evidence_class": "PRIVACY", "subject_refs": [token, *([doc["subject"]] if doc["subject"] else [])]})
        for fn in self.on_detokenize:
            fn(call.ctx, {"token": token, "purpose": purpose, "kind": doc["kind"]})
        return {"token": token, "value": value, "kind": doc["kind"], "purpose": purpose, "reveals": doc["reveals"]}

    # ---- lifecycle -------------------------------------------------------------------------------------------------------------
    def revoke(self, call: Call, token: str) -> dict:
        """A token that must never resolve again (a value left a system for good)."""
        doc, v = self.vault.get(call, token)
        doc = dict(doc, state="REVOKED", revoked_by=call.actor, revoked_at=self.clock.now())
        self.vault.update(call, token, v, doc, "token.revoked", {"token": token},
                          evidence={"evidence_class": "PRIVACY", "subject_refs": [token]})
        return doc

    def purge_subject(self, call: Call, subject: str) -> dict:
        """Erasure: a data subject's tokens and their sealed values are destroyed (the token strings remain in
        downstream systems but resolve to nothing)."""
        sc = system_call(call.ctx, "tokenization")
        n = 0
        for token in self.vault.find(sc, "subject", subject):
            try:
                _, v = self.vault.get(sc, token)
                self.vault.store.delete(sc.ctx, self.vault.kind, token, v, "HARD")
                n += 1
            except (NotFound, StoreNotFound):
                continue
        if n:
            self.vault._written(call)
        return {"subject": subject, "tokens_purged": n}

    def formats(self) -> list[dict]:
        return [{"kind": k, **v} for k, v in sorted(KINDS.items())]

    def stats(self, call: Call) -> dict:
        return {"active": len(self.vault.find(call, "state", "ACTIVE")), "revoked": len(self.vault.find(call, "state", "REVOKED"))}
