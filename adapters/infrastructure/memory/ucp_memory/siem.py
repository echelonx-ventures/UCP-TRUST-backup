"""Reference security event sink (the memory profile and tests): captures exported events in process.

Used by the tests to assert what the platform told the SIEM, and by the demo. Production sinks plug in through the
same contract (`adapters/infrastructure/siem`); the domain never knows which one is listening.
"""
from __future__ import annotations

import threading

from ucp_contracts import SecurityEventSink


class InMemorySecurityEventSink(SecurityEventSink):
    def __init__(self, fail_after: int = 0, available: bool = True):
        """`fail_after` makes the sink raise Unavailable after that many events (chaos testing of the retry path)."""
        self.events: list = []
        self.by_tenant: dict = {}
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
            for e in events:
                self.by_tenant.setdefault(e["tenant"], []).append(e)
        return len(events)

    def for_tenant(self, tenant: str, category: str | None = None) -> list[dict]:
        out = list(self.by_tenant.get(tenant, []))
        return [e for e in out if category is None or e["category"] == category]

    def categories(self, tenant: str) -> dict:
        out: dict = {}
        for e in self.for_tenant(tenant):
            out[e["category"]] = out.get(e["category"], 0) + 1
        return out

    def reset(self) -> None:
        with self._lock:
            self.events.clear()
            self.by_tenant.clear()
