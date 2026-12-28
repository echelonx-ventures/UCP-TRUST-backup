"""Evidence ledger (architecture §06.9.4–06.9.5, LAW 5).

Each record is canonical JSON appended to a hash chain in the LedgerStore. Record details go to the
shreddable payload store and only their digest enters the chain, so personal data can be erased
(crypto-shredding equivalent) without breaking verifiability. Seals sign the chain head with the
tenant's evidence key from the KeyManager.
"""
from __future__ import annotations

import hashlib
import json
import time

from ucp_contracts import GENESIS, Conflict, Ctx

from ..core.util import MINUTE, canonical_json, digest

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

    # ---- the search index: who a record is about and who acted -------------------------------------------------------
    @staticmethod
    def _term(kind: str, value: str) -> str:
        return hashlib.sha256(f"{kind}|{value}".encode()).hexdigest()[:32]           # opaque: the index names nobody

    def catch_up(self, ctx: Ctx, seconds: float = 2.0) -> int:
        """Indexes what was recorded since the last time, for at most this long; returns where the index ends. Searches read
        the rest directly, so they are complete whether or not the index is."""
        until, pos = time.monotonic() + seconds, self.ledger.indexed_to(ctx, SEGMENT)
        while True:
            batch = self.ledger.read(ctx, SEGMENT, pos, 1000)
            if not batch:
                return pos
            entries = []
            for r in batch:
                rec = json.loads(r.data)
                entries += [(self._term("subject", s), r.position) for s in set(rec.get("subject_refs", []))]
                if rec.get("actor_ref"):
                    entries.append((self._term("actor", rec["actor_ref"]), r.position))
            end = batch[-1].position + 1
            pos = end if self.ledger.index(ctx, SEGMENT, pos, end, entries) else self.ledger.indexed_to(ctx, SEGMENT)      # or another process did it
            if len(batch) < 1000 or time.monotonic() > until:
                return pos

    # ---- read ----
    def _open(self, ctx: Ctx, r, with_details: bool) -> dict:
        rec = json.loads(r.data)
        rec["position"], rec["record_hash"] = r.position, r.record_hash.hex()
        return self.with_details(ctx, rec) if with_details else rec

    def with_details(self, ctx: Ctx, rec: dict) -> dict:
        raw = self.ledger.get_payload(ctx, rec["payload_ref"])
        rec["details"] = json.loads(raw) if raw is not None else None               # None once shredded
        return rec

    def records(self, ctx: Ctx, with_details: bool = True, start: int = 0) -> list[dict]:
        out, pos = [], start
        while True:
            batch = self.ledger.read(ctx, SEGMENT, pos, 1000)
            if not batch:
                return out
            out += [self._open(ctx, r, with_details) for r in batch]
            pos = batch[-1].position + 1

    def first_since(self, ctx: Ctx, at_ns: int) -> int:
        """A position at or before the first record made at this time or later. Records are appended in the order of their time,
        give or take the moment a process needs, which the margin covers."""
        low, high = 0, self.ledger.head(ctx, SEGMENT)[0] + 1
        while low < high:
            mid = (low + high) // 2
            if json.loads(self.ledger.read(ctx, SEGMENT, mid, 1)[0].data).get("recorded_at", 0) < at_ns - 5 * MINUTE:
                low = mid + 1
            else:
                high = mid
        return low

    def _newest_first(self, ctx: Ctx, term: str | None):
        """Every record that may match, newest first."""
        covered = self.catch_up(ctx) if term else 0
        end = self.ledger.head(ctx, SEGMENT)[0] + 1
        while end > covered:                                   # not indexed (yet)
            start = max(covered, end - 1000)
            yield from reversed(self.ledger.read(ctx, SEGMENT, start, end - start))
            end = start
        while term:
            found = self.ledger.find(ctx, SEGMENT, term, end, 500)
            if not found:
                return
            yield from reversed(self.ledger.read_at(ctx, SEGMENT, found))
            end = found[-1]

    def query(self, ctx: Ctx, subject: str | None = None, action_prefix: str | None = None, actor: str | None = None,
              limit: int | None = None) -> list[dict]:
        """In the order they were recorded; with a limit, the latest ones."""
        res = []
        for raw in self._newest_first(ctx, self._term("subject", subject) if subject else self._term("actor", actor) if actor else None):
            if limit is not None and len(res) >= limit:
                break
            r = self._open(ctx, raw, False)
            if subject and subject not in r.get("subject_refs", []):
                continue
            if action_prefix and not r.get("action", "").startswith(action_prefix):
                continue
            if actor and r.get("actor_ref") != actor:
                continue
            res.append(self.with_details(ctx, r))
        return res[::-1]

    def shred(self, ctx: Ctx, subject: str) -> int:
        """Erases record details for a subject (right to erasure) while keeping the chain intact."""
        n = 0
        for raw in self._newest_first(ctx, self._term("subject", subject)):
            r = json.loads(raw.data)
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
