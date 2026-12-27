"""SIEM integration (architecture §19.7, §28.0.3): security-relevant platform events exported to a security information
and event management backend or security analytics pipeline through the `SecurityEventSink` contract.

What this is, and what it is not:

- It is a **notification channel**. The platform's evidence ledger is the system of record for security events, with
  its own access control and tamper-evidence. This export tells a SIEM *that* something happened, in a shape it can
  correlate and alert on, so the security team can pivot into the platform for the details.
- It is **not a data export**. Events carry structural facts only: event, category, severity, action, outcome, counts
  and references. No personal data, no client addresses, no tokens, no request bodies (§28.4). The scrubber enforces
  this on the way out, so a misconfigured upstream cannot receive more than it should.
- It **never fails or delays the request that produced the event**. Events are buffered in process and sent in batches by
  a background thread of the same process (`run`, started by serve.py): the buffer is process memory, so a scheduled job
  in another process cannot empty it. A sink that is unreachable is counted and retried, never raised into a request.

Subscribed signals: denied and challenged decisions, authentication failures, break-glass and elevation use, rate-limit
trips, breach workflow events, tokenized-value reveals, and fairness/legal-review events.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import deque

from ucp_contracts import Ctx

from ..core.util import new_uid

# Fields an event is allowed to carry past the process boundary. Anything else is dropped by the scrubber.
ALLOWED = ("event_id", "occurred_at", "tenant", "sovereign", "severity", "category", "action", "actor", "outcome",
           "source", "details")
SCRUBBED = ("ip", "address", "email", "username", "token", "secret", "password", "subject", "value", "client_ip")
SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _scrub(event: dict) -> dict:
    out = {k: v for k, v in event.items() if k in ALLOWED}
    details = out.get("details")
    if isinstance(details, dict):
        out["details"] = {k: v for k, v in details.items()
                          if not any(s in k.lower() for s in SCRUBBED) and not isinstance(v, (bytes, bytearray))}
        out["details_digest"] = hashlib.sha256(json.dumps(details, sort_keys=True, default=str).encode()).hexdigest()[:16]
    return out


class SecurityEventExporter:
    """Collects security events from the platform's observers and batches them to a SecurityEventSink."""

    def __init__(self, sink, clock, max_buffer: int = 100_000, batch_size: int = 500, min_severity: str = "INFO"):
        self.sink, self.clock = sink, clock
        self.max_buffer, self.batch_size = max_buffer, batch_size
        self.min_severity = SEVERITY_ORDER[min_severity]
        self._lock = threading.Lock()          # guards the buffer; held for moments, never while calling the sink
        self._flushing = threading.Lock()      # one flush at a time, so batches leave in order and only once
        self._batch_ready = threading.Event()
        self._buffer: deque = deque()
        self._dropped = 0
        self.exported = 0
        self.export_failures = 0
        self.observers: list = []       # fn(event): tests and integrations can watch what was exported

    # ---- subscription points -----------------------------------------------------------------------------------------------
    def subscribe(self, container) -> None:
        """Wires the exporter into every security signal the platform emits. Called once by the container."""
        c = container
        c.decisions.decision_observers.append(self._on_decision)
        c.authn.failure_observers.append(self._on_authn_failure)
        if getattr(c, "privileged", None) is not None:
            c.privileged.security_observers.append(self._on_privileged)
        if getattr(c, "breaches", None) is not None:
            c.breaches.observers.append(self._on_breach)
        if getattr(c, "tokens", None) is not None:
            c.tokens.on_detokenize.append(self._on_token_reveal)
        if getattr(c, "reviews", None) is not None:
            c.reviews.security_observers.append(self._on_review)

    def _emit(self, ctx, category: str, action: str, severity: str, outcome: str, details: dict | None = None) -> None:
        if SEVERITY_ORDER.get(severity, 0) < self.min_severity:
            return
        event = {"event_id": new_uid("siem", ctx.sovereign, ctx.tenant, self.clock.now()), "occurred_at": self.clock.now(),
                 "tenant": ctx.tenant, "sovereign": ctx.sovereign, "severity": severity, "category": category,
                 "action": action, "actor": "system", "outcome": outcome, "source": "ucp-trust", "details": details or {}}
        with self._lock:
            if len(self._buffer) >= self.max_buffer:
                self._buffer.popleft()       # under pressure, the oldest events go first; the ledger keeps them
                self._dropped += 1
            self._buffer.append(event)
            full = len(self._buffer) >= self.batch_size
        if full:
            self._batch_ready.set()              # the background thread sends it; this is a user's request thread

    def _on_decision(self, request: dict, result: dict) -> None:
        outcome = result.get("outcome")
        if outcome in ("DENY", "DEFER", "INDETERMINATE"):
            severity = "MEDIUM" if outcome == "DENY" else "LOW"
            self._emit(_ctx_of(request), "ACCESS", request.get("action", "?"), severity, outcome,
                       {"deciding_step": result.get("deciding_step"), "decision_id": result.get("decision_id"),
                        "reasons": (result.get("explanation") or {}).get("reasons", [])[:3]})
        elif outcome == "CHALLENGE":
            self._emit(_ctx_of(request), "ACCESS", request.get("action", "?"), "INFO", "CHALLENGE",
                       {"deciding_step": result.get("deciding_step")})

    def _on_authn_failure(self, ctx, ip, username) -> None:
        self._emit(ctx, "AUTHENTICATION", "sign_in", "LOW", "FAILURE",
                   {"reason": "credential rejected", "lockout": False})

    def _on_privileged(self, event: dict) -> None:
        self._emit(event.pop("ctx"), "PRIVILEGED_ACCESS", event.pop("action", "privileged"), event.pop("severity", "HIGH"),
                   event.pop("outcome", "EVENT"), event)

    def _on_breach(self, ctx, event: dict) -> None:
        self._emit(ctx, "BREACH", event.pop("event"), event.pop("severity", "CRITICAL"), "EVENT", event)

    def _on_token_reveal(self, ctx, event: dict) -> None:
        self._emit(ctx, "TOKENIZATION", "token.revealed", "MEDIUM", "EVENT", event)

    def _on_review(self, event: dict) -> None:
        self._emit(event.pop("ctx"), "REVIEW", event.pop("action", "review"), event.pop("severity", "MEDIUM"),
                   event.pop("outcome", "EVENT"), event)

    def record_rate_limit(self, ctx, bucket: str, limited: bool) -> None:
        if limited:
            self._emit(ctx, "ABUSE", f"rate_limit.{bucket}", "MEDIUM", "THROTTLED", {"bucket": bucket})

    def record_integrity(self, ctx, ok: bool, detail: dict | None = None) -> None:
        if not ok:
            self._emit(ctx, "INTEGRITY", "evidence.chain", "CRITICAL", "FAILED", detail or {})

    # ---- flush ----------------------------------------------------------------------------------------------------------------
    def pending(self) -> int:
        with self._lock:
            return len(self._buffer)

    def flush(self, ctx=None) -> int:
        """Sends everything buffered in this process, in batches, each to its own tenant's context. Stops at the first
        failure and keeps what was not accepted, in order. Returns how many were accepted. (`ctx` is not needed: every
        event carries its tenant.)"""
        total = 0
        with self._flushing:
            for _ in range(self.pending() // self.batch_size + 1):      # what is there now; later events wait their turn
                with self._lock:
                    batch = [self._buffer.popleft() for _ in range(min(self.batch_size, len(self._buffer)))]
                if not batch:
                    break
                unsent = []
                for (tenant, sovereign), events in _by_tenant(batch).items():
                    if unsent:                                           # an earlier tenant's export failed: keep the rest
                        unsent += events
                        continue
                    n = self._export(Ctx(tenant, sovereign), events)
                    total += n
                    unsent += events[n:]
                if unsent:
                    with self._lock:
                        self._buffer.extendleft(reversed(unsent))
                        while len(self._buffer) > self.max_buffer:
                            self._buffer.popleft()
                            self._dropped += 1
                    break
        return total

    def _export(self, ctx: Ctx, batch: list[dict]) -> int:
        events = [_scrub(e) for e in batch]
        try:
            n = max(0, min(int(self.sink.export(ctx, events)), len(events)))
        except Exception:  # noqa: BLE001 — the SIEM is downstream of the platform, never the other way round
            self.export_failures += 1
            return 0
        self.exported += n
        for e in events[:n]:
            for fn in self.observers:
                fn(e)
        return n

    def run(self, stop: threading.Event, interval_s: float = 5.0) -> None:
        """Background loop of a server process: flushes every `interval_s`, or sooner once a batch is ready. After a failed
        export it waits the whole interval, so a dead SIEM is not hammered."""
        failures = self.export_failures
        while not stop.is_set():
            if self.export_failures > failures:
                failures = self.export_failures
                stop.wait(interval_s)
            else:
                self._batch_ready.wait(interval_s)
            self._batch_ready.clear()
            if not stop.is_set():
                self.flush()

    def wake(self) -> None:
        """Ends the current wait of `run` (shutdown)."""
        self._batch_ready.set()

    def stats(self) -> dict:
        with self._lock:
            return {"pending": len(self._buffer), "dropped_overflow": self._dropped, "exported": self.exported,
                    "export_failures": self.export_failures}


def _by_tenant(events: list[dict]) -> dict:
    out: dict = {}
    for e in events:
        out.setdefault((e["tenant"], e["sovereign"]), []).append(e)
    return out


def _ctx_of(request: dict):
    """A decision request carries the calling context on its way through the observers."""
    ctx = request.get("ctx")
    if isinstance(ctx, Ctx):
        return ctx
    tenant = request.get("tenant") or "platform"
    sovereign = request.get("sovereign") or "eu"
    return Ctx(tenant, sovereign)
