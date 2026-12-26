"""Authentication factor primitives: password verifiers, TOTP (RFC 6238), device-key challenges."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import struct
import threading

from ..core.errors import Overloaded

# Memory-hard password verifier (scrypt). Parameters are stored with each verifier so they can be
# raised later without invalidating existing verifiers (crypto agility, §19.7).
SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32}
MIN_PASSWORD_LENGTH = 12
COMMON_PASSWORDS = {"password1234", "123456789012", "qwertyuiop12", "letmein12345", "welcome12345", "passw0rd1234",
                    "iloveyou1234", "administrator", "changeme1234", "password12345"}


def password_problems(password: str, email: str | None = None) -> list[str]:
    problems = []
    if len(password) < MIN_PASSWORD_LENGTH:
        problems.append(f"must be at least {MIN_PASSWORD_LENGTH} characters")
    if password.casefold() in COMMON_PASSWORDS:
        problems.append("is a commonly used password")
    if email and email.split("@")[0].casefold() in password.casefold() and len(email.split("@")[0]) >= 3:
        problems.append("must not contain your username")
    return problems


# Password hashing is deliberately expensive; a flood of sign-ins must not take every CPU. At most HASH_SLOTS hashes run
# at once; a request that cannot get a slot within a few seconds is answered 503 (Retry-After) instead of queueing.
_HASH_SLOTS = threading.BoundedSemaphore(int(os.environ.get("UCP_HASH_CONCURRENCY", "4")))


def _slot():
    if not _HASH_SLOTS.acquire(timeout=float(os.environ.get("UCP_HASH_WAIT_S", "5"))):
        raise Overloaded("password checks are at capacity")


def _scrypt(password: str, salt: bytes, **params) -> bytes:
    _slot()
    try:
        return hashlib.scrypt(password.encode("utf-8"), salt=salt, **params)
    finally:
        _HASH_SLOTS.release()


def hash_password(password: str) -> dict:
    salt = secrets.token_bytes(16)
    dk = _scrypt(password, salt, **SCRYPT)
    return {"alg": "SCRYPT", "params": dict(SCRYPT), "salt": salt.hex(), "hash": dk.hex()}


def verify_password(password: str, verifier: dict) -> bool:
    p = verifier["params"]
    dk = _scrypt(password, bytes.fromhex(verifier["salt"]), n=p["n"], r=p["r"], p=p["p"], dklen=p["dklen"])
    return hmac.compare_digest(dk.hex(), verifier["hash"])


def hash_secret(secret: str) -> dict:
    """Verifier for machine-generated secrets (≥ 256 bits of entropy). A slow hash adds nothing against guessing a random
    256-bit value, so a salted SHA-256 is used; human passwords always use hash_password (scrypt)."""
    salt = secrets.token_bytes(16)
    return {"alg": "SHA256-SALTED", "salt": salt.hex(), "hash": hashlib.sha256(salt + secret.encode("utf-8")).hexdigest()}


def verify_secret(secret: str, verifier: dict) -> bool:
    if verifier.get("alg") == "SHA256-SALTED":
        return hmac.compare_digest(hashlib.sha256(bytes.fromhex(verifier["salt"]) + secret.encode("utf-8")).hexdigest(), verifier["hash"])
    return verify_password(secret, verifier)            # verifiers written before hash_secret existed


_DUMMY = hash_password("timing-equalization-only")


def burn_password_check(password: str) -> None:
    """Spend the same work for unknown accounts so timing does not reveal which accounts exist."""
    verify_password(password, _DUMMY)


# ---- TOTP (RFC 6238, HMAC-SHA1, 30-second steps, 6 digits) ------------------------------
def totp_at(secret: bytes, step: int, digits: int = 6, algo=hashlib.sha1) -> str:
    mac = hmac.new(secret, struct.pack(">Q", step), algo).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_step(now_ns: int, period: int = 30) -> int:
    return now_ns // 1_000_000_000 // period


def totp_verify(secret: bytes, code: str, now_ns: int, last_used_step: int | None, window: int = 1) -> int | None:
    """Returns the matched step, or None. Rejects reuse of a step at or before last_used_step (replay)."""
    if not code.isdigit() or len(code) != 6:
        return None
    now = totp_step(now_ns)
    for s in range(now - window, now + window + 1):
        if last_used_step is not None and s <= last_used_step:
            continue
        if hmac.compare_digest(totp_at(secret, s), code):
            return s
    return None


def new_totp_secret() -> tuple[bytes, str]:
    raw = secrets.token_bytes(20)
    return raw, base64.b32encode(raw).decode().rstrip("=")
