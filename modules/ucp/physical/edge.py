"""Reference edge lock (architecture §21.3.2, §21.7.2, §21.9): the decision logic a door controller or smart lock runs.

It depends only on the kernel, so it can be ported to firmware as is. It holds the site's public key, a
synchronized key list and deny list (networked locks), the current threat level, local anti-passback state and a
hash-chained evidence log it exports as signed EVIDENCE_SEGMENTs.

Order of checks for an ingress presentation: challenge freshness and single use → signed digital key → holder
signature over the challenge → revocation (deny list / key list) → target and permission → threat level →
validity window and offline bound → schedule → user verification → uses → escort → anti-passback. Egress through
a free-egress portal is always granted without a credential (LAW 13), in every threat level and without power to
the controller (fail-safe hardware), and is logged.
"""
from __future__ import annotations

import os

from ucp_kernel import ucb

from .artifacts import challenge, constraints_from_map, in_schedule, record_hash, sha256

CHALLENGE_TTL = 30 * 1_000_000_000
ESCORT_WINDOW = 30 * 1_000_000_000
GENESIS = b"\x00" * 32


CLOCK_SKEW = 300 * 1_000_000_000

class EdgeLock:
    def __init__(self, portal: dict, site_public_key: bytes, lock_secret: bytes, clock, anti_passback: str = "NONE",
                 permission: str = "pac:portal.open"):
        """permission: what a key must allow here (a vehicle key unit uses veh:vehicle.drive with the vehicle as its portal)."""
        self.portal, self.site_pub, self.secret, self.clock = portal, site_public_key, lock_secret, clock
        self.permission = permission
        self.anti_passback = anti_passback
        self.key_list: dict = {}
        self.denied: set = set()
        self.list_seq = 0
        self.synced_at = None                    # signed issue time of the newest key-list delta: proof of contact
        self.threat, self.threat_seq = "NORMAL", 0
        self.outstanding: dict = {}
        self.uses: dict = {}
        self.inside: set = set()
        self.escorts: list = []
        self.records: list = []
        self.head, self.uploaded_head, self.seq = GENESIS, GENESIS, 0

    # ---- evidence ----------------------------------------------------------------------------------------
    def _log(self, event: str, subject: str, outcome: str, reason: str) -> None:
        self.seq += 1
        rec = {1: self.seq, 2: ucb.Timestamp(self.clock.now()), 3: event, 4: subject, 5: outcome, 6: sha256(reason.encode())}
        h = record_hash(self.head, rec)
        rec[7] = ucb.AlgBytes("SHA-256", h)
        self.records.append(rec)
        self.head = h

    def export_segment(self) -> bytes:
        seg = ucb.sign_artifact("EVIDENCE_SEGMENT", {3: self.portal["uid"], 4: ucb.AlgBytes("SHA-256", self.uploaded_head),
                                                     5: list(self.records), 6: ucb.AlgBytes("SHA-256", self.head)}, self.secret)
        self.records, self.uploaded_head = [], self.head
        return seg

    # ---- synchronization ----------------------------------------------------------------------------------
    def sync_keys(self, delta: bytes) -> str:
        v = ucb.verify_artifact(delta, self.site_pub, self.clock.now(), last_seq=self.list_seq)
        if not v.ok:
            return v.detail or v.code
        f = v.fields
        if f[3] != self.portal["site"]:
            return "WRONG_SCOPE"
        if f[4] != self.list_seq:
            return "RESYNC_NEEDED"                      # a delta was missed; ask for one from our sequence
        issued = f.get(64)
        now = self.clock.now()
        if isinstance(issued, ucb.Timestamp) and issued.ns > now + CLOCK_SKEW:
            return "FUTURE_TIMESTAMP"
        stamp = issued.ns if isinstance(issued, ucb.Timestamp) else now
        self.synced_at = max(self.synced_at or 0, stamp)
        for k in f[6]:
            self.key_list[k[1]] = {"holder_key_digest": k[2], "constraints": constraints_from_map(k[3]), "not_after": k[4].ns}
            self.denied.discard(k[1])
        for kid in f[7]:
            self.key_list.pop(kid, None)
            self.denied.add(kid)
        self.list_seq = f[5]
        return "OK"

    def set_threat(self, status: bytes) -> str:
        v = ucb.verify_artifact(status, self.site_pub, self.clock.now(), last_seq=self.threat_seq)
        if not v.ok or v.fields[3] != f"threat:{self.portal['site']}":
            return v.detail or v.code or "WRONG_LIST"
        self.threat, self.threat_seq = v.fields[6][-1][2], v.fields[5]
        self._log("THREAT_LEVEL", f"threat:{self.portal['site']}", self.threat, "controller update")
        return "OK"

    # ---- presentation ---------------------------------------------------------------------------------------
    def challenge(self) -> bytes:
        nonce = os.urandom(16)
        now = self.clock.now()
        self.outstanding = {n: t for n, t in self.outstanding.items() if now - t < CHALLENGE_TTL}
        self.outstanding[nonce] = now
        return challenge(nonce, self.portal["uid"], now, self.seq)

    def egress(self) -> dict:
        if self.portal["egress_mode"] == "FREE_EGRESS" or self.threat == "EVACUATION":
            self._log("EGRESS", "-", "GRANT", "free egress (LAW 13)")
            return {"outcome": "GRANT", "reason": "free egress"}
        return None

    def present(self, challenge_bytes: bytes, response: bytes, direction: str = "IN") -> dict:
        if direction == "OUT":
            free = self.egress()
            if free:
                return free
        out = self._decide(challenge_bytes, response, direction)
        if out["outcome"] != "FORWARD":
            self._log(f"ACCESS_{direction}", out.get("key_id", "-"), out["outcome"], out["reason"])
        return out

    def _decide(self, challenge_bytes: bytes, response: bytes, direction: str) -> dict:
        now = self.clock.now()
        try:
            ch = ucb.decode(challenge_bytes)
            nonce = ch[3]
        except (ucb.NonCanonical, KeyError, TypeError):
            return {"outcome": "DENY", "reason": "malformed challenge"}
        issued = self.outstanding.pop(nonce, None)
        if issued is None or now - issued > CHALLENGE_TTL:
            return {"outcome": "DENY", "reason": "challenge unknown, used or expired"}
        try:
            r = ucb.decode(response)
            key_blob = r[6]
        except (ucb.NonCanonical, KeyError, TypeError):
            return {"outcome": "DENY", "reason": "malformed response"}
        if self.portal["lock_class"] == "ONLINE" or self.portal["security_level"] >= 5:
            return {"outcome": "FORWARD", "reason": "decided online", "key_id": r.get(3)}
        window = self.portal.get("max_offline_window")
        if self.portal["lock_class"] == "NETWORKED" and window and (self.synced_at is None or now - self.synced_at > window):
            return {"outcome": "DENY", "reason": "offline longer than allowed: the key list may be missing revocations", "key_id": r.get(3)}
        if key_blob is None:
            return {"outcome": "DENY", "reason": "this lock needs the digital key with the response", "key_id": r.get(3)}
        kv = ucb.verify_artifact(key_blob, self.site_pub, now)
        if not kv.ok:
            return {"outcome": "DENY", "reason": f"digital key {kv.detail or kv.code}".lower(), "key_id": r.get(3)}
        k = kv.fields
        key_id = k[3]
        rv = ucb.verify_artifact(response, k[9].data, now)
        if not rv.ok or r[3] != key_id:
            return {"outcome": "DENY", "reason": "holder signature invalid (key not held by presenter)", "key_id": key_id}
        if r[4] != sha256(challenge_bytes):
            return {"outcome": "DENY", "reason": "response is for a different challenge (relay or replay)", "key_id": key_id}
        if key_id in self.denied or (k[10] and k[10] in self.denied):
            return {"outcome": "DENY", "reason": "key revoked", "key_id": key_id}
        constraints = constraints_from_map(k[6])
        if self.portal["lock_class"] == "NETWORKED":
            entry = self.key_list.get(key_id)
            if entry is None:
                return {"outcome": "DENY", "reason": "key not on this lock's list", "key_id": key_id}
            if entry["holder_key_digest"] != sha256(k[9].data):
                return {"outcome": "DENY", "reason": "holder key does not match the key list", "key_id": key_id}
        elif k[8].ns - k[7].ns > self.portal["max_offline_window"]:
            return {"outcome": "DENY", "reason": "key validity longer than this lock's offline window", "key_id": key_id}
        if self.portal["uid"] not in k[4]:
            return {"outcome": "DENY", "reason": "key is not for this portal", "key_id": key_id}
        responder = "pac:emergency.respond" in k[5]
        if self.threat in ("LOCKDOWN", "EVACUATION") and not responder:
            return {"outcome": "DENY", "reason": f"{self.threat.lower()}: responders only", "key_id": key_id}
        if constraints["emergency_only"] and self.threat not in ("LOCKDOWN", "EVACUATION"):
            return {"outcome": "DENY", "reason": "emergency key outside an emergency", "key_id": key_id}
        if self.threat == "HIGH" and constraints["escort_required"]:
            return {"outcome": "DENY", "reason": "high threat: no visitors", "key_id": key_id}
        if self.permission not in k[5] and not responder:
            return {"outcome": "DENY", "reason": f"key does not allow {self.permission}", "key_id": key_id}
        if not responder and not in_schedule(constraints.get("schedule"), now):
            return {"outcome": "DENY", "reason": "outside the key's schedule", "key_id": key_id}
        if (self.portal["security_level"] >= 4 or constraints["user_verification"] != "NONE") and not r[5]:
            return {"outcome": "DENY", "reason": "user verification (PIN or biometric) required", "key_id": key_id}
        if k[11] is not None and self.uses.get(key_id, 0) >= k[11]:
            return {"outcome": "DENY", "reason": "key has no uses left", "key_id": key_id}
        if constraints["escort_required"] and not any(now - t <= ESCORT_WINDOW for t, _ in self.escorts):
            return {"outcome": "DENY", "reason": "escort must present first", "key_id": key_id}
        if self.anti_passback == "HARD" and direction == "IN" and key_id in self.inside:
            return {"outcome": "DENY", "reason": "anti-passback: no exit recorded", "key_id": key_id}
        self.uses[key_id] = self.uses.get(key_id, 0) + 1
        if "pac:escort.provide" in k[5]:
            self.escorts = [(t, e) for t, e in self.escorts if now - t <= ESCORT_WINDOW] + [(now, key_id)]
        if direction == "IN":
            self.inside.add(key_id)
        else:
            self.inside.discard(key_id)
        return {"outcome": "GRANT", "reason": "valid key", "key_id": key_id}
