"""Jurisdiction (architecture §05.18, §06.6.5, §20): which law applies, and what it says on a given date.

- A registry of jurisdictions (supranational, national, subnational) with a parent hierarchy. Regimes such as
  EU-GDPR are jurisdictions of type SECTORAL_REGULATOR attached to their territory.
- Parameters are bi-temporal: each value has valid_from/valid_until, non-overlapping, so a change in the law takes
  effect on its effective date and past decisions can be explained with the value in force at the time.
- Tenants may override a parameter (for example a stricter internal deadline) with a second person's approval;
  overrides are bi-temporal too.
- Nexus rules decide which jurisdictions apply to a person and a tenant (residency, establishment, data location);
  conflicts resolve to the strictest value per parameter (earliest deadline, highest consent age, …).
- Holiday calendars are computed from rules (fixed dates, Easter-relative, n-th weekday), so schedules close on
  public holidays without hand-maintained lists.

Default values are configuration, not legal advice (counsel confirms them, scorecard R-4).
"""
from __future__ import annotations

import datetime as dt

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository
from ..core.util import DAY

RIGHTS = ("ACCESS", "PORTABILITY", "ERASURE", "RECTIFICATION", "RESTRICTION", "OBJECTION", "OPT_OUT_SALE")
T0 = 0                                     # "since forever" for default parameter timelines
STRICTEST = {"dsr_days": min, "dsr_extension_days": min, "guardian_below_age": max, "proofing_validity_days": min,
             "succession_waiting_days": max, "breach_notification_hours": min, "retention_min_days": max}

# Registry: code -> {type, parent, name, holidays, nexus, params: {name: [(valid_from_ns, valid_until_ns|None, value)]}}
REGISTRY = {
    "EU": {"type": "SUPRANATIONAL", "parent": None, "name": "European Union", "holidays": None},
    "DE": {"type": "NATIONAL", "parent": "EU", "name": "Germany", "holidays": "DE"},
    "FR": {"type": "NATIONAL", "parent": "EU", "name": "France", "holidays": "FR"},
    "US": {"type": "NATIONAL", "parent": None, "name": "United States", "holidays": "US"},
    "US-CA": {"type": "SUBNATIONAL", "parent": "US", "name": "California", "holidays": "US"},
    "IN": {"type": "NATIONAL", "parent": None, "name": "India", "holidays": None},
    "EU-GDPR": {"type": "SECTORAL_REGULATOR", "parent": "EU", "name": "European Union / EEA (GDPR)", "basis": "GDPR Art. 8, 12(3), 15–22, 33",
                "params": {"dsr_days": 30, "dsr_extension_days": 60, "guardian_below_age": 16, "proofing_validity_days": 365 * 3,
                           "breach_notification_hours": 72, "succession_waiting_days": 14},
                "rights": ("ACCESS", "PORTABILITY", "ERASURE", "RECTIFICATION", "RESTRICTION", "OBJECTION"), "notice_locales": ("en",)},
    "US-CA-CCPA": {"type": "SECTORAL_REGULATOR", "parent": "US-CA", "name": "California (CCPA/CPRA)",
                   "basis": "Cal. Civ. Code §1798.100–1798.199; COPPA for under-13s",
                   "params": {"dsr_days": 45, "dsr_extension_days": 45, "guardian_below_age": 13, "proofing_validity_days": 365 * 3,
                              "breach_notification_hours": 24 * 30, "succession_waiting_days": 14},
                   "rights": ("ACCESS", "PORTABILITY", "ERASURE", "RECTIFICATION", "OPT_OUT_SALE"), "notice_locales": ("en",)},
    "IN-DPDP": {"type": "SECTORAL_REGULATOR", "parent": "IN", "name": "India (DPDP Act 2023)", "basis": "DPDP Act s.5–9, 11–14; DPDP Rules 2025",
                "params": {"dsr_days": 90, "dsr_extension_days": 0, "guardian_below_age": 18, "proofing_validity_days": 365 * 2,
                           "breach_notification_hours": 72, "succession_waiting_days": 30},
                "rights": ("ACCESS", "ERASURE", "RECTIFICATION"), "notice_locales": ("en", "hi")},
}
DEFAULT_FOR_SOVEREIGN = {"eu": "EU-GDPR", "us": "US-CA-CCPA", "in": "IN-DPDP"}
REGIME_FOR_TERRITORY = {"DE": "EU-GDPR", "FR": "EU-GDPR", "EU": "EU-GDPR", "US-CA": "US-CA-CCPA", "IN": "IN-DPDP"}


# ---- holiday rules ---------------------------------------------------------------------------------------------------------
def easter(year: int) -> dt.date:
    """Anonymous Gregorian algorithm (Meeus/Jones/Butcher)."""
    a, b, c = year % 19, year // 100, year % 100
    d, e = b // 4, b % 4
    f = (b + 8) // 25
    g = (b - f + 1) // 3
    h = (19 * a + b - d - g + 15) % 30
    i, k = c // 4, c % 4
    l_ = (32 + 2 * e + 2 * i - h - k) % 7
    m = (a + 11 * h + 22 * l_) // 451
    month = (h + l_ - 7 * m + 114) // 31
    day = ((h + l_ - 7 * m + 114) % 31) + 1
    return dt.date(year, month, day)


def nth_weekday(year: int, month: int, weekday: int, n: int) -> dt.date:
    """n-th weekday (0=Monday) of a month; n = -1 is the last."""
    if n > 0:
        d = dt.date(year, month, 1)
        d += dt.timedelta(days=(weekday - d.weekday()) % 7)
        return d + dt.timedelta(weeks=n - 1)
    nxt = dt.date(year + (month == 12), month % 12 + 1, 1) - dt.timedelta(days=1)
    return nxt - dt.timedelta(days=(nxt.weekday() - weekday) % 7)


def _us_observed(d: dt.date) -> dt.date:
    return d - dt.timedelta(days=1) if d.weekday() == 5 else d + dt.timedelta(days=1) if d.weekday() == 6 else d


CALENDARS = {
    "DE": lambda y: {dt.date(y, 1, 1): "Neujahr", easter(y) - dt.timedelta(days=2): "Karfreitag", easter(y) + dt.timedelta(days=1): "Ostermontag",
                     dt.date(y, 5, 1): "Tag der Arbeit", easter(y) + dt.timedelta(days=39): "Christi Himmelfahrt",
                     easter(y) + dt.timedelta(days=50): "Pfingstmontag", dt.date(y, 10, 3): "Tag der Deutschen Einheit",
                     dt.date(y, 12, 25): "1. Weihnachtstag", dt.date(y, 12, 26): "2. Weihnachtstag"},
    "FR": lambda y: {dt.date(y, 1, 1): "Jour de l'an", easter(y) + dt.timedelta(days=1): "Lundi de Pâques", dt.date(y, 5, 1): "Fête du Travail",
                     dt.date(y, 5, 8): "Victoire 1945", easter(y) + dt.timedelta(days=39): "Ascension", easter(y) + dt.timedelta(days=50): "Lundi de Pentecôte",
                     dt.date(y, 7, 14): "Fête nationale", dt.date(y, 8, 15): "Assomption", dt.date(y, 11, 1): "Toussaint",
                     dt.date(y, 11, 11): "Armistice", dt.date(y, 12, 25): "Noël"},
    "US": lambda y: {_us_observed(dt.date(y, 1, 1)): "New Year's Day", nth_weekday(y, 1, 0, 3): "Martin Luther King Jr. Day",
                     nth_weekday(y, 2, 0, 3): "Washington's Birthday", nth_weekday(y, 5, 0, -1): "Memorial Day",
                     _us_observed(dt.date(y, 6, 19)): "Juneteenth", _us_observed(dt.date(y, 7, 4)): "Independence Day",
                     nth_weekday(y, 9, 0, 1): "Labor Day", nth_weekday(y, 10, 0, 2): "Columbus Day", _us_observed(dt.date(y, 11, 11)): "Veterans Day",
                     nth_weekday(y, 11, 3, 4): "Thanksgiving Day", _us_observed(dt.date(y, 12, 25)): "Christmas Day"},
}


class JurisdictionService:
    def __init__(self, store=None, clock=None, overrides: dict | None = None):
        self.clock = clock
        self.overrides_static = overrides or {}
        self.overrides = Repository(store, "jurisdiction_override", clock) if store is not None else None
        self.calendars = Repository(store, "holiday_calendar", clock) if store is not None else None

    def _now(self) -> int:
        return self.clock.now() if self.clock else 0

    # ---- registry ---------------------------------------------------------------------------------------------------
    def jurisdiction(self, code: str) -> dict:
        if code not in REGISTRY:
            raise InvalidRequest(f"unknown jurisdiction {code}; known: {sorted(REGISTRY)}")
        return {"code": code, **REGISTRY[code]}

    def ancestors(self, code: str) -> list[str]:
        out, c = [], REGISTRY.get(code, {}).get("parent")
        while c:
            out.append(c)
            c = REGISTRY[c]["parent"]
        return out

    def parameter(self, code: str, name: str, at: int | None = None, call: Call | None = None):
        """The value in force at `at` (default now): an approved tenant override if one is effective, else the default."""
        at = self._now() if at is None else at
        if call is not None and self.overrides is not None:
            for u in self.overrides.find(call, "jurisdiction", code):
                o = self.overrides.get(call, u)[0]
                if o["parameter"] == name and o["state"] == "APPROVED" and o["valid_from"] <= at and (o["valid_until"] is None or at < o["valid_until"]):
                    return o["value"]
        if name in self.overrides_static.get(code, {}):
            return self.overrides_static[code][name]
        params = REGISTRY[code].get("params", {})
        if name not in params:
            raise NotFound(f"{code} defines no {name}")
        return params[name]

    def propose_override(self, call: Call, code: str, name: str, value, valid_from: int, valid_until: int | None, basis: str) -> dict:
        self.jurisdiction(code)
        if name not in STRICTEST:
            raise InvalidRequest(f"overridable parameters: {sorted(STRICTEST)}")
        if valid_until is not None and valid_until <= valid_from:
            raise InvalidRequest("valid_until must follow valid_from")
        for u in self.overrides.find(call, "jurisdiction", code):           # non-overlapping per parameter
            o = self.overrides.get(call, u)[0]
            if o["parameter"] == name and o["state"] in ("PROPOSED", "APPROVED") and \
                    (o["valid_until"] is None or valid_from < o["valid_until"]) and (valid_until is None or o["valid_from"] < valid_until):
                raise GuardFailed("this overlaps an existing override for the same parameter")
        from ..core.util import new_uid
        uid = new_uid("jur_override", call.ctx.sovereign, call.ctx.tenant, self._now())
        doc = {"uid": uid, "jurisdiction": code, "parameter": name, "value": value, "valid_from": valid_from, "valid_until": valid_until,
               "basis": basis, "proposed_by": call.actor, "state": "PROPOSED"}
        self.overrides.create(call, uid, doc, "jurisdiction.parameter_proposed", {"jurisdiction": code, "parameter": name})
        return doc

    def approve_override(self, call: Call, uid: str) -> dict:
        d, v = self.overrides.get(call, uid)
        if call.actor == d["proposed_by"]:
            raise GuardFailed("a parameter change needs a second person (legal review)")
        d.update(state="APPROVED", approved_by=call.actor)
        self.overrides.update(call, uid, v, d, "jurisdiction.parameter_changed", {"jurisdiction": d["jurisdiction"], "parameter": d["parameter"]})
        return d

    # ---- nexus and conflict resolution ----------------------------------------------------------------------------------
    def applicable(self, residency: str | None = None, establishment: str | None = None, data_location: str | None = None) -> list[str]:
        """Regimes that apply by residency (the person), establishment (the organization) and data location (sovereign)."""
        codes = []
        for territory in (residency, establishment):
            if territory:
                regime = territory if territory in REGISTRY and REGISTRY[territory]["type"] == "SECTORAL_REGULATOR" else \
                    next((REGIME_FOR_TERRITORY[t] for t in [territory, *self.ancestors(territory)] if t in REGIME_FOR_TERRITORY), None)
                if regime and regime not in codes:
                    codes.append(regime)
        if data_location:
            d = DEFAULT_FOR_SOVEREIGN.get(data_location)
            if d and d not in codes:
                codes.append(d)
        return codes

    def strictest(self, codes: list[str], name: str, at: int | None = None, call: Call | None = None):
        return STRICTEST[name](self.parameter(c, name, at, call) for c in codes)

    # ---- compatibility API used by other domains ---------------------------------------------------------------------------
    def profile(self, code: str) -> dict:
        j = self.jurisdiction(code)
        if j["type"] != "SECTORAL_REGULATOR":
            raise InvalidRequest(f"{code} is a territory; use a regime such as {sorted(k for k, v in REGISTRY.items() if 'params' in v)}")
        return {**{k: self.parameter(code, k) for k in j["params"]}, "name": j["name"], "basis": j["basis"], "rights": j["rights"],
                "notice_locales": j["notice_locales"], "code": code}

    def default_for(self, sovereign: str) -> str:
        return DEFAULT_FOR_SOVEREIGN.get(sovereign, "EU-GDPR")

    def dsr_deadline(self, codes: list[str], received_at: int, call: Call | None = None) -> int:
        return received_at + self.strictest(codes, "dsr_days", received_at, call) * DAY

    def max_extension(self, codes: list[str], call: Call | None = None) -> int:
        return self.strictest(codes, "dsr_extension_days", None, call) * DAY

    def rights(self, codes: list[str]) -> set[str]:
        out = set()
        for c in codes:
            out |= set(self.profile(c)["rights"])
        return out

    def needs_guardian(self, code: str, age_years: int | None) -> bool:
        return age_years is not None and age_years < self.parameter(code, "guardian_below_age")

    def required_locales(self, codes: list[str]) -> set[str]:
        out = set()
        for c in codes:
            out |= set(self.profile(c)["notice_locales"])
        return out

    # ---- holidays ----------------------------------------------------------------------------------------------------
    def holidays(self, code: str, year: int, call: Call | None = None) -> dict:
        cal = None
        for c in [code, *self.ancestors(code)]:
            cal = REGISTRY.get(c, {}).get("holidays")
            if cal:
                break
        out = {d.isoformat(): n for d, n in CALENDARS[cal](year).items()} if cal in CALENDARS else {}
        if call is not None and self.calendars is not None:
            try:
                extra = self.calendars.get(call, code)[0]
                out.update({d: n for d, n in extra["dates"].items() if d.startswith(str(year))})
            except NotFound:
                pass
        return dict(sorted(out.items()))

    def add_holidays(self, call: Call, code: str, dates: dict) -> dict:
        """Tenant-maintained dates (for regions whose holidays follow lunar calendars or local decisions)."""
        self.jurisdiction(code)
        for d, n in dates.items():
            try:
                dt.date.fromisoformat(d)
            except (TypeError, ValueError):
                raise InvalidRequest(f"{d!r} is not a YYYY-MM-DD date") from None
            if not isinstance(n, str) or not n:
                raise InvalidRequest("each date needs a holiday name")
        try:
            doc, v = self.calendars.get(call, code)
            doc["dates"].update(dates)
            self.calendars.update(call, code, v, doc, "jurisdiction.calendar_changed", {"jurisdiction": code})
        except NotFound:
            doc = {"uid": code, "dates": dict(dates), "state": "ACTIVE"}
            self.calendars.create(call, code, doc, "jurisdiction.calendar_changed", {"jurisdiction": code})
        return doc

    def is_holiday(self, code: str, date: dt.date, call: Call | None = None) -> bool:
        return date.isoformat() in self.holidays(code, date.year, call)
