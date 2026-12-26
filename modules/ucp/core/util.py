"""Identifiers, time and canonical serialization (architecture §00.3)."""
from __future__ import annotations

import hashlib
import json
import secrets
import threading
import time

_B32 = "0123456789abcdefghjkmnpqrstvwxyz"   # Crockford base32, lower case


def local_id(now_ns: int | None = None) -> str:
    """26-character, time-ordered, 128-bit opaque identifier (48-bit ms timestamp + 80 random bits)."""
    ms = (now_ns if now_ns is not None else time.time_ns()) // 1_000_000
    n = (ms << 80) | secrets.randbits(80)
    out = []
    for _ in range(26):
        out.append(_B32[n & 31])
        n >>= 5
    return "".join(reversed(out))


def new_uid(kind: str, sovereign: str, realm: str, now_ns: int | None = None) -> str:
    """urn:ucp:<kind>:<sovereign>:<realm>:<local-id> — never encodes personal data."""
    return f"urn:ucp:{kind}:{sovereign}:{realm}:{local_id(now_ns)}"


class SystemClock:
    def now(self) -> int:
        return time.time_ns()


class ManualClock:
    """Deterministic clock for tests and simulations."""

    def __init__(self, start_ns: int = 1_791_100_000_000_000_000):
        self._t = start_ns
        self._lock = threading.Lock()

    def now(self) -> int:
        with self._lock:
            self._t += 1_000      # strictly increasing
            return self._t

    def advance(self, seconds: float) -> None:
        with self._lock:
            self._t += int(seconds * 1_000_000_000)


def canonical_json(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(obj) -> str:
    data = obj if isinstance(obj, bytes) else canonical_json(obj).encode("utf-8")
    return "sha-256:" + hashlib.sha256(data).hexdigest()


SECOND = 1_000_000_000
MINUTE = 60 * SECOND
HOUR = 60 * MINUTE
DAY = 24 * HOUR


def iso(ns: int) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ns / 1e9)) + f".{(ns // 1_000_000) % 1000:03d}Z"
