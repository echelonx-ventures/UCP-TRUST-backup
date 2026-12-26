"""Signed requests for non-human principals that hold keys (devices, agents): `<Scheme> <uid> <ts_ns> <signature>`.

The signature covers method, the full request target (path and query), the timestamp and the body digest. The
timestamp must be within the skew window and strictly greater than the last one accepted, which stops replays.
"""
from __future__ import annotations

import base64
import hashlib

from ucp_kernel.crypto import ed25519

from .errors import Unauthenticated

SKEW = 300 * 1_000_000_000


def message(method: str, target: str, ts: int, body: bytes) -> bytes:
    return f"{method}\n{target}\n{ts}\n{hashlib.sha256(body).hexdigest()}".encode()


def sign(secret: bytes, scheme: str, uid: str, method: str, target: str, body: bytes, ts: int) -> str:
    return f"{scheme} {uid} {ts} {base64.b64encode(ed25519.sign(secret, message(method, target, ts, body))).decode()}"


def parse(header: str) -> tuple[str, int, str]:
    try:
        _, uid, ts, sig = header.split(" ", 3)
        return uid, int(ts), sig
    except ValueError:
        raise Unauthenticated("malformed signed request") from None


def verify(public_hex: str, method: str, target: str, body: bytes, ts: int, sig: str, now: int, last_ts: int) -> None:
    if abs(now - ts) > SKEW or ts <= last_ts:
        raise Unauthenticated("stale or replayed request")
    try:
        ok = ed25519.verify(bytes.fromhex(public_hex), message(method, target, ts, body), base64.b64decode(sig))
    except (ValueError, TypeError):
        ok = False
    if not ok:
        raise Unauthenticated("invalid request signature")
