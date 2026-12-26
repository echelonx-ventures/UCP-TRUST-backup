"""Physical-access artifacts in the canonical binary encoding (architecture §17.14.2, §21.7.2) and the small pure
functions shared by the platform, the reference edge lock and holder wallets.

DIGITAL_KEY constraints map (field 6): 1 user_verification (text), 2 escort_required (bool), 3 emergency_only (bool),
4 schedule (map: 1 timezone text, 2 rules array of maps {1 days array, 2 start "HH:MM", 3 end "HH:MM"}).
"""
from __future__ import annotations

import hashlib
from datetime import datetime
from zoneinfo import ZoneInfo

from ucp_kernel import ucb
from ucp_kernel.crypto import ed25519

DAYS = ("MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN")


def sha256(data: bytes) -> ucb.AlgBytes:
    return ucb.AlgBytes("SHA-256", hashlib.sha256(data).digest())


def constraints_map(c: dict) -> dict:
    m = {1: c.get("user_verification", "NONE"), 2: bool(c.get("escort_required")), 3: bool(c.get("emergency_only"))}
    if c.get("schedule"):
        s = c["schedule"]
        m[4] = {1: s["timezone"], 2: [{1: list(r["days"]), 2: r["start"], 3: r["end"]} for r in s["weekly_rules"]]}
    return m


def constraints_from_map(m: dict) -> dict:
    out = {"user_verification": m.get(1, "NONE"), "escort_required": bool(m.get(2)), "emergency_only": bool(m.get(3))}
    if 4 in m:
        out["schedule"] = {"timezone": m[4][1], "weekly_rules": [{"days": r[1], "start": r[2], "end": r[3]} for r in m[4][2]],
                           "exceptions": []}
    return out


def in_schedule(schedule: dict | None, at_ns: int) -> bool:
    if not schedule:
        return True
    local = datetime.fromtimestamp(at_ns / 1e9, ZoneInfo(schedule["timezone"]))
    day, hhmm, date = DAYS[local.weekday()], local.strftime("%H:%M"), local.strftime("%Y-%m-%d")
    for ex in schedule.get("exceptions", []):
        if ex["date"] == date and ex.get("closed"):
            return False
    return any(day in r["days"] and r["start"] <= hhmm < r["end"] for r in schedule["weekly_rules"])


def challenge(nonce: bytes, portal: str, lock_time_ns: int, lock_seq: int) -> bytes:
    return ucb.sign_artifact_with("ACCESS_CHALLENGE", {3: nonce, 4: portal, 5: ucb.Timestamp(lock_time_ns), 6: lock_seq}, None)


def holder_response(challenge_bytes: bytes, key_artifact: bytes, holder_secret: bytes, user_verified: bool = False) -> bytes:
    """What a holder's wallet returns to a lock: signed by the holder-bound key, carrying the signed digital key."""
    key_id = ucb.decode(key_artifact)[3]
    return ucb.sign_artifact("ACCESS_RESPONSE", {3: key_id, 4: sha256(challenge_bytes), 5: bool(user_verified), 6: key_artifact}, holder_secret)


def holder_public_key(secret: bytes) -> bytes:
    return ed25519.public_key(secret)


def record_hash(prev: bytes, record: dict) -> bytes:
    return hashlib.sha256(prev + ucb.encode({k: v for k, v in record.items() if k != 7})).digest()
