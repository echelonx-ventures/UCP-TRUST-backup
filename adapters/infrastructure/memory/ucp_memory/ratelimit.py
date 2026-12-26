"""In-process token buckets (one process: the memory profile, tests)."""
from __future__ import annotations

import threading

from ucp_contracts import Invalid, RateLimiter


def refill(tokens: float, last_ns: int, now_ns: int, rate: float, burst: float) -> float:
    return min(burst, tokens + max(0, now_ns - last_ns) / 1e9 * rate)


def decide(tokens: float, cost: float, rate: float) -> tuple[bool, float, float]:
    if tokens >= cost:
        return True, 0.0, tokens - cost
    return False, (cost - tokens) / rate, tokens


def check_args(rate, burst, cost):
    if rate <= 0 or burst <= 0 or cost <= 0 or cost > burst:
        raise Invalid("rate, burst and cost must be positive, cost ≤ burst")


class MemoryRateLimiter(RateLimiter):
    def __init__(self, max_keys: int = 200_000):
        self._b: dict = {}
        self._lock = threading.Lock()
        self.max_keys = max_keys

    def take(self, key, rate, burst, now_ns, cost=1.0):
        check_args(rate, burst, cost)
        with self._lock:
            tokens, last = self._b.get(key, (burst, now_ns))
            tokens = refill(tokens, last, now_ns, rate, burst)
            ok, retry, tokens = decide(tokens, cost, rate)
            if len(self._b) >= self.max_keys and key not in self._b:
                self._b = {k: v for k, v in self._b.items() if v[0] < burst}       # full buckets carry no state worth keeping
            self._b[key] = (tokens, max(last, now_ns))       # a lagging clock never earns a refill later
            return ok, retry

    def available(self, key, rate, burst, now_ns):
        with self._lock:
            tokens, last = self._b.get(key, (burst, now_ns))
            return refill(tokens, last, now_ns, rate, burst)
