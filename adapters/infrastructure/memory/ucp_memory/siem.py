"""Reference security event sink (the memory profile and tests): captures exported events in process.

Used by the tests to assert what the platform told the SIEM, and by the demo. Production sinks plug in through the
same contract (`adapters/infrastructure/siem`); the domain never knows which one is listening.
"""
from __future__ import annotations

import threading

from ucp_contracts import SecurityEventSink


class InMemorySecurityEventSink(SecurityEventSink):
    def __init__(self, fail_after: int = 0, available: bool = True, max_events: int = 10_000):
        """`fail_after` makes the sink raise Unavailable after that many events (chaos testing of the retry path)."""
        self.events: list = []
        self.max_events = max_events      # the oldest go first: a server without a SIEM must not grow without bound
        self.fail_after = fail_after
        self.available = available
        self._lock = threading.Lock()
        self.calls = 0

    def export(self, ctx, events: list[dict]) -> int:
        from ucp_contracts import Unavailable
        if not self.available:
            raise Unavailable("the SIEM sink is down (fault injection)")
        with self._lock:
            self.calls += 1
            if self.fail_after and len(self.events) >= self.fail_after:
                raise Unavailable("the SIEM sink is full (fault injection)")
            self.events.extend(events)
            del self.events[:-self.max_events]
        return len(events)

    def for_tenant(self, tenant: str, category: str | None = None) -> list[dict]:
        with self._lock:
            return [e for e in self.events if e["tenant"] == tenant and (category is None or e["category"] == category)]

    def categories(self, tenant: str) -> dict:
        out: dict = {}
        for e in self.for_tenant(tenant):
            out[e["category"]] = out.get(e["category"], 0) + 1
        return out

    def reset(self) -> None:
        with self._lock:
            self.events.clear()
