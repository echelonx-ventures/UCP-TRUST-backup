"""Runtime values for the Canonical Policy Language (CPL) reference engine.

Value model (architecture §14.1.6):
  Bool -> bool, Int -> int, Decimal -> decimal.Decimal, String -> str,
  Code -> Code, Timestamp -> Timestamp (UTC nanoseconds), Duration -> Duration (nanoseconds),
  UID -> UID, Money -> Money, List -> tuple, null -> None, missing -> UNKNOWN.
"""
from __future__ import annotations

import datetime as _dt
import decimal
import re
from dataclasses import dataclass

decimal.getcontext().prec = 38


class _Unknown:
    """Third truth value and the value of any missing attribute."""

    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __repr__(self):
        return "UNKNOWN"

    def __bool__(self):
        raise TypeError("UNKNOWN has no Python truth value")


UNKNOWN = _Unknown()


@dataclass(frozen=True)
class Code:
    value: str

    def __str__(self):
        return self.value


@dataclass(frozen=True)
class UID:
    value: str


@dataclass(frozen=True)
class Timestamp:
    ns: int  # nanoseconds since 1970-01-01T00:00:00Z


@dataclass(frozen=True)
class Duration:
    ns: int


@dataclass(frozen=True)
class Money:
    amount: decimal.Decimal
    currency: str


# ---- Level scales (ordered codes) -------------------------------------------------------
LEVEL_SCALES = [
    ("TRUST", re.compile(r"^T([0-5])$")),
    ("RISK", re.compile(r"^R([0-4])$")),
    ("AAL", re.compile(r"^AAL([1-3])$")),
    ("IAL", re.compile(r"^IAL([0-3])$")),
    ("FAL", re.compile(r"^FAL([1-3])$")),
    ("DAL", re.compile(r"^DAL([0-4])$")),
    ("WAL", re.compile(r"^WAL([0-3])$")),
    ("GAL", re.compile(r"^GAL([0-4])$")),
    ("AUTONOMY", re.compile(r"^L([0-5])$")),
]


def level_of(code: str):
    """Return (scale, rank) if the code belongs to an ordered level scale, else None."""
    for scale, rx in LEVEL_SCALES:
        m = rx.match(code)
        if m:
            return scale, int(m.group(1))
    return None


# ---- Literal parsing -------------------------------------------------------------------
_DUR = re.compile(r"^P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$")
_DUR_ANY = re.compile(r"^P(\d+[YMWD])*(T(\d+[HMS])+)?$")


def is_duration_token(text: str) -> bool:
    return text != "P" and bool(_DUR_ANY.match(text)) and text != "PT"


def parse_duration(text: str) -> Duration:
    """Fixed-length durations only (W, D, H, M, S). Calendar Y/M are rejected (static rule SR-9)."""
    m = _DUR.match(text)
    if not m or text in ("P", "PT"):
        raise ValueError(f"duration {text!r} uses calendar units (Y or M) or is malformed")
    w, d, h, mi, s = (int(x) if x else 0 for x in m.groups())
    seconds = (((w * 7 + d) * 24 + h) * 60 + mi) * 60 + s
    return Duration(seconds * 1_000_000_000)


_TS = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$")


def parse_timestamp(text: str) -> Timestamp:
    m = _TS.match(text)
    if not m:
        raise ValueError(f"timestamp {text!r} is not UTC ISO-8601 with Z")
    y, mo, d, h, mi, s, frac = m.groups()
    base = _dt.datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), tzinfo=_dt.timezone.utc)
    epoch = _dt.datetime(1970, 1, 1, tzinfo=_dt.timezone.utc)
    secs = int((base - epoch).total_seconds())
    ns = int((frac or "").ljust(9, "0"))
    return Timestamp(secs * 1_000_000_000 + ns)


def timestamp_to_datetime(ts: Timestamp) -> _dt.datetime:
    return _dt.datetime(1970, 1, 1, tzinfo=_dt.timezone.utc) + _dt.timedelta(microseconds=ts.ns // 1000)


# ---- JSON decoding for vectors and requests ---------------------------------------------
def from_json(v):
    """Decode typed JSON used by requests and conformance vectors.

    Tagged forms: {"$dec": "1.5"}, {"$money": ["12.50", "EUR"]}, {"$ts": "...Z"},
    {"$dur": "P1D"}, {"$code": "T3"}, {"$uid": "urn:ucp:..."}, {"$unknown": true}.
    Plain JSON: int, bool, str, null, list (-> tuple), object (-> dict of decoded values).
    """
    if isinstance(v, bool) or v is None or isinstance(v, int) or isinstance(v, str):
        return v
    if isinstance(v, float):
        raise ValueError("floats are not permitted; use {'$dec': '...'}")
    if isinstance(v, list):
        return tuple(from_json(x) for x in v)
    if isinstance(v, dict):
        if len(v) == 1:
            (k, x), = v.items()
            if k == "$dec":
                return decimal.Decimal(x)
            if k == "$money":
                return Money(decimal.Decimal(x[0]), x[1])
            if k == "$ts":
                return parse_timestamp(x)
            if k == "$dur":
                return parse_duration(x)
            if k == "$code":
                return Code(x)
            if k == "$uid":
                return UID(x)
            if k == "$unknown":
                return UNKNOWN
        return {k: from_json(x) for k, x in v.items()}
    raise ValueError(f"unsupported JSON value {v!r}")


def to_json(v):
    if v is UNKNOWN:
        return {"$unknown": True}
    if isinstance(v, bool) or v is None or isinstance(v, (int, str)):
        return v
    if isinstance(v, decimal.Decimal):
        return {"$dec": format(v, "f")}
    if isinstance(v, Money):
        return {"$money": [format(v.amount, "f"), v.currency]}
    if isinstance(v, Code):
        return {"$code": v.value}
    if isinstance(v, UID):
        return {"$uid": v.value}
    if isinstance(v, Timestamp):
        return {"$ts_ns": v.ns}
    if isinstance(v, Duration):
        return {"$dur_ns": v.ns}
    if isinstance(v, (tuple, list)):
        return [to_json(x) for x in v]
    if isinstance(v, dict):
        return {k: to_json(x) for k, x in v.items()}
    return repr(v)


def render(v) -> str:
    """Human-readable rendering for explanation templates."""
    if v is UNKNOWN:
        return "unknown"
    if isinstance(v, Money):
        return f"{format(v.amount, 'f')} {v.currency}"
    if isinstance(v, decimal.Decimal):
        return format(v, "f")
    if isinstance(v, (Code, UID)):
        return v.value
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, tuple):
        return ", ".join(render(x) for x in v)
    return str(v)
