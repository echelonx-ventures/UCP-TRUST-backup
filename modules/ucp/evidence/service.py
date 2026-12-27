"""Evidence ledger (architecture §06.9.4–06.9.5, LAW 5).

Each record is canonical JSON appended to a hash chain in the LedgerStore. Record details go to the
shreddable payload store and only their digest enters the chain, so personal data can be erased
(crypto-shredding equivalent) without breaking verifiability. Seals sign the chain head with the
tenant's evidence key from the KeyManager.
"""
from __future__ import annotations

import hashlib
import json

from ucp_contracts import GENESIS, Conflict, Ctx

from ..core.util import canonical_json, digest

SEGMENT = "evidence"


class EvidenceService:
    def __init__(self, ledger, kms, aggregates, clock):
        self.ledger = ledger
        self.kms = kms
        self.aggregates = aggregates
        self.clock = clock

    # ---- write ----
    def append(self, ctx: Ctx, record: dict) -> dict:
        details = record.get("details", {})
        payload_ref = self.ledger.put_payload(ctx, canonical_json(details).encode())
        entry = {k: v for k, v in record.items() if k != "details"}
        entry["payload_ref"] = payload_ref
        entry["payload_digest"] = digest(details)
        entry["recorded_at"] = self.clock.now()
        data = canonical_json(entry).encode()
        for _ in range(20):
            try:                                     # after whatever is last: writers queue in the store instead of racing for it
                p, h = self.ledger.append(ctx, SEGMENT, data, None)
                return {"position": p, "record_hash": h.hex()}
            except Conflict:
                continue
        raise RuntimeError("evidence ledger contention")

    def seal(self, ctx: Ctx, key_ref: str) -> dict:
        pos, head = self.ledger.head(ctx, SEGMENT)
        if pos < 0:
            return {"sealed": False}
        body = {"segment": SEGMENT, "up_to": pos, "head_hash": head.hex(), "sealed_at": self.clock.now(), "key_ref": key_ref}
        sig = self.kms.sign(ctx, key_ref, canonical_json(body).encode())
        ref = self.ledger.seal(ctx, SEGMENT, pos, sig)
        seal = dict(body, signature=sig.hex(), public_key=self.kms.get_public(ctx, key_ref).hex(), seal_ref=ref)
        self.aggregates.save(ctx, "evidence_seal", ref, 0, seal, [])
        return seal

    # ---- read ----
    def records(self, ctx: Ctx, with_details: bool = True) -> list[dict]:
        out, pos = [], 0
        while True:
            batch = self.ledger.read(ctx, SEGMENT, pos, 1000)
            if not batch:
                return out
            for r in batch:
                rec = json.loads(r.data)
                rec["position"] = r.position
                rec["record_hash"] = r.record_hash.hex()
                if with_details:
                    raw = self.ledger.get_payload(ctx, rec["payload_ref"])
                    rec["details"] = json.loads(raw) if raw is not None else None   # None once shredded
                out.append(rec)
            pos = batch[-1].position + 1

    def query(self, ctx: Ctx, subject: str | None = None, action_prefix: str | None = None, actor: str | None = None) -> list[dict]:
        res = []
        for r in self.records(ctx):
            if subject and subject not in r.get("subject_refs", []):
                continue
            if action_prefix and not r.get("action", "").startswith(action_prefix):
                continue
            if actor and r.get("actor_ref") != actor:
                continue
            res.append(r)
        return res

    def shred(self, ctx: Ctx, subject: str) -> int:
        """Erases record details for a subject (right to erasure) while keeping the chain intact."""
        n = 0
        for r in self.records(ctx, with_details=False):
            if subject in r.get("subject_refs", []):
                self.ledger.shred_payload(ctx, r["payload_ref"])
                n += 1
        return n

    def verify(self, ctx: Ctx) -> dict:
        """Recomputes the chain, checks payload digests that still exist, and verifies every seal."""
        prev, first_bad, count, payload_mismatch = GENESIS, None, 0, []
        pos = 0
        heads = {}
        while True:
            batch = self.ledger.read(ctx, SEGMENT, pos, 1000)
            if not batch:
                break
            for r in batch:
                count += 1
                if first_bad is None and (r.prev_hash != prev or hashlib.sha256(prev + r.data).digest() != r.record_hash):
                    first_bad = r.position
                prev = r.record_hash
                heads[r.position] = r.record_hash
                try:
                    rec = json.loads(r.data)
                except ValueError:
                    continue
                raw = self.ledger.get_payload(ctx, rec.get("payload_ref", ""))
                if raw is not None and digest(json.loads(raw)) != rec.get("payload_digest"):
                    payload_mismatch.append(r.position)
            pos = batch[-1].position + 1
        seals_ok, seals = True, self.aggregates.query(ctx, "evidence_seal", "segment", SEGMENT)
        for ref in seals:
            s, _ = self.aggregates.load(ctx, "evidence_seal", ref)
            body = {k: s[k] for k in ("segment", "up_to", "head_hash", "sealed_at", "key_ref")}
            sig_ok = self.kms.verify(ctx, "ED25519", bytes.fromhex(s["public_key"]), canonical_json(body).encode(), bytes.fromhex(s["signature"]))
            head_ok = heads.get(s["up_to"], b"").hex() == s["head_hash"]
            seals_ok = seals_ok and sig_ok and head_ok
        return {"records": count, "chain_ok": first_bad is None, "first_bad_position": first_bad,
                "payload_mismatches": payload_mismatch, "seals": len(seals), "seals_ok": seals_ok,
                "ok": first_bad is None and not payload_mismatch and seals_ok}
