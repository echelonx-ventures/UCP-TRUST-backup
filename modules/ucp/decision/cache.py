"""Decision cache (architecture §13.13): "Decision cache keyed by (inputs_digest, versions) with event invalidation".

The hot path of a policy enforcement point is the same principal asking for the same action on the same resource
again and again (a UI listing many rows, a controller polling). The decision is a deterministic function of the
request inputs, the policy bundle version and the trust/risk model versions, so it can be replayed within a TTL.

Correctness rules this implementation follows:

- **Changes to access take effect at once, in every process.** The key carries the tenant's access generation, a counter
  in the aggregate store (`core.store.Generation`) that the container bumps on every write a decision reads: grants,
  roots, roles, actions, principals, relationships, scopes, fraud alerts, presence and breach incidents. A decision
  asked for after a revocation has returned can therefore never be answered from before it.
- **The session's strength is a key input**, and the session itself is validated on every request, cached or not.
- **Time.** Trust decays and policies can read the clock, so the key carries a time bucket of `ttl`, and an entry never
  outlives the first expiry among the subject's grants.
- **Decisions about a data subject's personal data are not cached** (LAW 7): consent can be withdrawn or lapse.
- **Only replayable outcomes are cached.** PERMIT, PERMIT_WITH_OBLIGATIONS and DENY are stable given the inputs and
  versions. CHALLENGE and DEFER depend on the live session and a reviewer, so they are never cached; a step-up that
  satisfies them changes the session and therefore the key anyway.
- **Evidence still fires.** A replayed decision still appends an evidence record, marked `cached`, so the audit
  trail is complete and the replay check (§13.11 P-17) keeps working.
"""
from __future__ import annotations

import hashlib
import json
import threading

# Outcomes that are a pure function of (inputs, versions): safe to replay.
CACHEABLE = ("PERMIT", "PERMIT_WITH_OBLIGATIONS", "DENY")


class DecisionCache:
    def __init__(self, clock, ttl_ns: int = 10_000_000_000, max_entries: int = 100_000):
        self.clock = clock
        self.ttl_ns = ttl_ns
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._entries: dict[str, dict] = {}          # key -> {value, expires_at}
        self.epoch = 0                               # bumped by global invalidating events
        self.hits = 0
        self.misses = 0

    # ---- key -------------------------------------------------------------------------------------------------------
    @staticmethod
    def _digest(request: dict, versions: dict) -> str:
        """Deterministic digest of everything the outcome depends on, except time (added by the caller's bucket)."""
        return hashlib.sha256(json.dumps([request, versions], sort_keys=True, default=str, separators=(",", ":")).encode()).hexdigest()

    def key(self, request: dict, versions: dict, subject: str | None) -> str | None:
        """None when the request must not be cached (no subject to scope the entry to, or an uncacheable request)."""
        if subject is None or self.ttl_ns <= 0:
            return None
        bucket = self.clock.now() // self.ttl_ns
        return f"{self.epoch}:{bucket}:{subject}:{self._digest(request, versions)}"

    # ---- get / put --------------------------------------------------------------------------------------------------
    def get(self, key: str) -> dict | None:
        with self._lock:
            e = self._entries.get(key)
            if e is None:
                self.misses += 1
                return None
            if self.clock.now() >= e["expires_at"]:
                self._drop(key)
                self.misses += 1
                return None
            self.hits += 1
            return json.loads(e["value"])

    def put(self, key: str, value: dict, valid_until: int | None = None) -> None:
        """valid_until: when something the decision rests on expires by itself (a time-limited grant)."""
        if value.get("outcome") not in CACHEABLE:
            return
        blob = json.dumps(value, sort_keys=True, default=str, separators=(",", ":"))
        expires = self.clock.now() + self.ttl_ns
        with self._lock:
            if len(self._entries) >= self.max_entries:
                self._evict()
            self._entries[key] = {"value": blob, "expires_at": expires if valid_until is None else min(expires, valid_until)}

    # ---- invalidation ------------------------------------------------------------------------------------------------
    def invalidate_all(self) -> None:
        """Empties this process's cache (an operator's request, a changed model). Changes to access do not rely on this:
        they move the access generation in the key, which every process sees."""
        with self._lock:
            self.epoch += 1
            self._entries.clear()

    # ---- housekeeping -------------------------------------------------------------------------------------------------
    def _drop(self, key: str) -> None:
        self._entries.pop(key, None)

    def _evict(self) -> None:
        """Expires stale entries; if the cache is still full, drops the entries that expire soonest."""
        now = self.clock.now()
        for key in [k for k, e in self._entries.items() if now >= e["expires_at"]]:
            self._drop(key)
        if len(self._entries) < self.max_entries:
            return
        for key in sorted(self._entries, key=lambda k: self._entries[k]["expires_at"])[: max(1, len(self._entries) - self.max_entries + 1)]:
            self._drop(key)

    def stats(self) -> dict:
        with self._lock:
            total = self.hits + self.misses
            return {"entries": len(self._entries), "hits": self.hits, "misses": self.misses,
                    "hit_ratio": round(self.hits / total, 4) if total else 0.0, "epoch": self.epoch, "ttl_ns": self.ttl_ns}
