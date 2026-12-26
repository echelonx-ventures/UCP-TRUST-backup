"""Function Registry seed functions (architecture §14.1.7) with signatures and reference implementations.

Every function is pure (SR-7): it reads only its arguments and the request's evaluation data
(`ev.data`), never wall-clock time, randomness or external state. Missing data yields UNKNOWN.
"""
from __future__ import annotations

import decimal
import ipaddress
import math

from .values import UNKNOWN, Code, Duration, Money, Timestamp, UID, level_of, timestamp_to_datetime

# signature: (positional param types, {named param: type}, return type)
SIGNATURES = {
    "time_in_schedule": (["Timestamp", "UID"], {}, "Bool"),
    "geo_within": (["Geo", "Geo"], {}, "Bool"),
    "distance": (["Geo", "Geo"], {}, "Decimal"),
    "age_at": (["Timestamp", "Timestamp"], {}, "Int"),
    "ip_in_range": (["String", "String"], {}, "Bool"),
    "cidr_match": (["String", "String"], {}, "Bool"),
    "has_role": (["UID", "String"], {"scope": "UID"}, "Bool"),
    "has_entitlement": (["UID", "Code"], {}, "Bool"),
    "quota_remaining": (["UID", "Code"], {}, "Decimal"),
    "consent_permits": (["Code"], {}, "Bool"),
    "trust_level": (["Code"], {}, "Level:TRUST"),
    "risk_level": ([], {}, "Level:RISK"),
    "attested": (["Code"], {"max_age": "Duration"}, "Bool"),
    "within_ceiling": (["Action", "UID"], {}, "Bool"),
    "isa": (["Code", "Code"], {}, "Bool"),
    "count": (["List<Any>"], {}, "Int"),
    "sum": (["List<Number>"], {}, "Decimal"),
    "min": (["List<Any>"], {}, "Any"),
    "max": (["List<Any>"], {}, "Any"),
    "money": (["Number", "Code"], {}, "Money"),
}


def _uid(v):
    return v.value if isinstance(v, UID) else v


def _code(v):
    return v.value if isinstance(v, Code) else v


def f_time_in_schedule(ev, ts, schedule):
    sch = ev.data.get("schedules", {}).get(_uid(schedule))
    if sch is None or not isinstance(ts, Timestamp):
        return UNKNOWN
    # Schedule: {"utc_offset_minutes": int, "windows": [{"days": ["MON",...], "start": "HH:MM", "end": "HH:MM"}],
    #            "closed_dates": ["YYYY-MM-DD", ...]}
    import datetime as dt
    local = timestamp_to_datetime(ts) + dt.timedelta(minutes=int(sch.get("utc_offset_minutes", 0)))
    if local.strftime("%Y-%m-%d") in tuple(sch.get("closed_dates", ())):
        return False
    day = ("MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN")[local.weekday()]
    minute = local.hour * 60 + local.minute
    for w in sch.get("windows", ()):
        if day in tuple(w["days"]):
            sh, sm = map(int, w["start"].split(":"))
            eh, em = map(int, w["end"].split(":"))
            if sh * 60 + sm <= minute < eh * 60 + em:
                return True
    return False


def _geo(v):
    # Geo values are dicts: {"lat": Decimal, "lon": Decimal} or {"lat","lon","radius_m"}
    if isinstance(v, dict) and "lat" in v and "lon" in v:
        return float(v["lat"]), float(v["lon"]), float(v.get("radius_m", 0))
    return None


def _haversine_m(a, b):
    r = 6371008.8
    p1, p2 = math.radians(a[0]), math.radians(b[0])
    dp, dl = p2 - p1, math.radians(b[1] - a[1])
    h = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(h))


def f_distance(ev, a, b):
    ga, gb = _geo(a), _geo(b)
    if ga is None or gb is None:
        return UNKNOWN
    # Rounded to whole metres so independent implementations agree despite floating-point differences.
    return decimal.Decimal(round(_haversine_m(ga, gb)))


def f_geo_within(ev, point, region):
    gp, gr = _geo(point), _geo(region)
    if gp is None or gr is None:
        return UNKNOWN
    return round(_haversine_m(gp, gr)) <= round(gr[2])


def f_age_at(ev, birth, at):
    if not isinstance(birth, Timestamp) or not isinstance(at, Timestamp):
        return UNKNOWN
    b, a = timestamp_to_datetime(birth), timestamp_to_datetime(at)
    years = a.year - b.year - ((a.month, a.day) < (b.month, b.day))
    return years


def f_cidr(ev, ip, cidr):
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except (ValueError, TypeError):
        return UNKNOWN


def _ancestors(ev, scope):
    parents = ev.data.get("scopes", {})
    out, cur, guard = [], scope, 0
    while cur is not None and guard < 64:
        out.append(cur)
        cur = parents.get(cur)
        guard += 1
    return out


def f_has_role(ev, principal, role, scope=None):
    roles = ev.data.get("roles")
    if roles is None:
        return UNKNOWN
    p = _uid(principal)
    if p is UNKNOWN or role is UNKNOWN:
        return UNKNOWN
    want = _ancestors(ev, _uid(scope)) if scope is not None else None
    for r in roles:
        if r["principal"] == p and r["role"] == role:
            if want is None or r.get("scope") in want:
                return True
    return False


def f_has_entitlement(ev, principal, feature):
    ents = ev.data.get("entitlements")
    if ents is None or principal is UNKNOWN:
        return UNKNOWN
    return _code(feature) in tuple(ents.get(_uid(principal), ()))


def f_quota_remaining(ev, grant, feature):
    q = ev.data.get("quotas", {}).get(_uid(grant), {}).get(_code(feature))
    if q is None:
        return UNKNOWN
    return decimal.Decimal(q["limit"]) - decimal.Decimal(q["used"])


def f_consent_permits(ev, purpose):
    permitted = ev.data.get("consent_permitted")
    if permitted is None:
        return UNKNOWN
    return _code(purpose) in tuple(permitted)


def f_trust_level(ev, purpose):
    lv = ev.data.get("trust", {}).get(_code(purpose))
    return Code(lv) if isinstance(lv, str) else (lv if lv is not None else UNKNOWN)


def f_risk_level(ev):
    lv = ev.data.get("risk_level")
    return Code(lv) if isinstance(lv, str) else (lv if lv is not None else UNKNOWN)


def f_attested(ev, dimension, max_age=None):
    if "attestations" not in ev.data:
        return UNKNOWN
    last = ev.data["attestations"].get(_code(dimension))
    if last is None:
        return False
    now = ev.now
    if now is UNKNOWN:
        return UNKNOWN
    if max_age is None:
        return True
    return 0 <= now.ns - last.ns <= max_age.ns


def _action_match(pattern, action):
    if pattern.endswith("*"):
        return action.startswith(pattern[:-1])
    return pattern == action


def f_within_ceiling(ev, action, scope):
    ceilings = ev.data.get("ceilings")
    if ceilings is None:
        return UNKNOWN
    act = _code(action)
    for s in _ancestors(ev, _uid(scope)):
        allowed = ceilings.get(s)
        if allowed is not None and not any(_action_match(p, act) for p in allowed):
            return False
    return True


def f_isa(ev, code, ancestor):
    c, a = _code(code), _code(ancestor)
    if c is UNKNOWN or a is UNKNOWN:
        return UNKNOWN
    return c == a or c.startswith(a + ".")


def _list(v):
    return v if isinstance(v, tuple) else None


def f_count(ev, xs):
    xs = _list(xs)
    return UNKNOWN if xs is None else len(xs)


def f_sum(ev, xs):
    xs = _list(xs)
    if xs is None or any(x is UNKNOWN for x in xs):
        return UNKNOWN
    return sum((decimal.Decimal(x) for x in xs), decimal.Decimal(0))


def f_min(ev, xs):
    xs = _list(xs)
    if not xs or any(x is UNKNOWN for x in xs):
        return UNKNOWN
    return min(xs, key=_order_key)


def f_max(ev, xs):
    xs = _list(xs)
    if not xs or any(x is UNKNOWN for x in xs):
        return UNKNOWN
    return max(xs, key=_order_key)


def _order_key(x):
    if isinstance(x, (Timestamp, Duration)):
        return x.ns
    if isinstance(x, Code) and level_of(x.value):
        return level_of(x.value)[1]
    return x


def f_money(ev, amount, currency):
    if amount is UNKNOWN or currency is UNKNOWN:
        return UNKNOWN
    return Money(decimal.Decimal(amount), _code(currency))


IMPLS = {
    "time_in_schedule": f_time_in_schedule, "geo_within": f_geo_within, "distance": f_distance,
    "age_at": f_age_at, "ip_in_range": f_cidr, "cidr_match": f_cidr, "has_role": f_has_role,
    "has_entitlement": f_has_entitlement, "quota_remaining": f_quota_remaining,
    "consent_permits": f_consent_permits, "trust_level": f_trust_level, "risk_level": f_risk_level,
    "attested": f_attested, "within_ceiling": f_within_ceiling, "isa": f_isa, "count": f_count,
    "sum": f_sum, "min": f_min, "max": f_max, "money": f_money,
}
