"""Spatial model (architecture §21.1–21.4, §06.7): sites, buildings, floors, zones, portals, schedules.

Every site, building, floor and zone is also a node in the tenant's scope tree, so a role assigned at a
zone's scope grants entry to that zone and the zones inside it, and authority ceilings, joiners, movers
and leavers apply to buildings exactly as they do to software.

Life safety (LAW 13) is checked when portals are created and when a site is commissioned: portals on egress
routes must allow free egress and fail safe, and every zone must have a free-egress path to an assembly point.
"""
from __future__ import annotations

from collections import deque
from zoneinfo import ZoneInfo

from ..core.errors import GuardFailed, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine
from ..core.util import HOUR, new_uid
from .artifacts import DAYS, in_schedule

PORTAL_TYPES = ("DOOR", "GATE", "TURNSTILE", "MANTRAP", "ELEVATOR_FLOOR", "BARRIER", "LOCKER", "SAFE", "CABINET")
LOCK_CLASSES = ("ONLINE", "NETWORKED", "OFFLINE")
MAX_OFFLINE = {0: 24 * HOUR, 1: 24 * HOUR, 2: 24 * HOUR, 3: 8 * HOUR, 4: HOUR, 5: 0}      # §21.3.2, by zone level
SITE_SM = StateMachine("Site", {("PLANNED", "commission"): "ACTIVE", ("ACTIVE", "restrict"): "RESTRICTED",
                                ("RESTRICTED", "commission"): "ACTIVE"})
PAC_ACTIONS = [("pac:portal.open", "LOW"), ("pac:escort.provide", "LOW"), ("pac:emergency.respond", "HIGH")]


class SpatialService:
    def __init__(self, store, tenancy, entitlements, kms, clock, system):
        self.tenancy, self.entitlements, self.kms, self.clock, self.system = tenancy, entitlements, kms, clock, system
        self.sites = Repository(store, "site", clock)
        self.spaces = Repository(store, "space", clock)
        self.portals = Repository(store, "portal", clock)
        self.schedules = Repository(store, "access_schedule", clock)

    # ---- sites and spaces --------------------------------------------------------------------------------
    def create_site(self, call: Call, name: str, timezone: str, jurisdiction: str, networks: list[str] | None = None,
                    parent_scope: str | None = None, l5_fail_secure: bool = True) -> dict:
        try:
            ZoneInfo(timezone)
        except Exception:  # noqa: BLE001
            raise InvalidRequest(f"unknown time zone {timezone}") from None
        for code, crit in PAC_ACTIONS:                       # physical actions exist once a tenant has a site
            try:
                self.entitlements.action(call, code)
            except (NotFound, InvalidRequest):
                self.entitlements.register_action(call, code, ["portal"], crit, "REVERSIBLE")
        uid = self.tenancy.create_scope(call, parent_scope or self.system(call.ctx)["root_scope"], "SITE", name)
        outside = self.tenancy.create_scope(call, uid, "ZONE", f"{name} — outside")
        key = self.kms.generate(call.ctx, "ED25519", {"SIGN"}, "SOFTWARE", f"kd-{call.ctx.sovereign}")
        doc = {"uid": uid, "name": name, "timezone": timezone, "jurisdiction": jurisdiction, "networks": networks or [],
               "life_safety_profile": {"l5_fail_secure_allowed": l5_fail_secure}, "outside_zone": outside, "key_ref": key,
               "key_list_seq": 0, "key_list_log": [], "state": "PLANNED"}
        self.sites.create(call, uid, doc, "physical.site.created", {"site_ref": uid})
        self.spaces.create(call, outside, {"uid": outside, "site": uid, "parent": uid, "node_type": "ZONE", "name": doc["name"] + " — outside",
                                           "security_level": 0, "anti_passback": "NONE", "occupancy_max": None, "schedule": None,
                                           "assembly_point": True, "state": "ACTIVE"}, "physical.zone.created", {"zone_ref": outside})
        return doc

    def site(self, call: Call, uid: str) -> dict:
        return self.sites.get(call, uid)[0]

    def site_public_key(self, call: Call, site: str) -> bytes:
        return self.kms.get_public(call.ctx, self.site(call, site)["key_ref"])

    def create_space(self, call: Call, parent: str, node_type: str, name: str, security_level: int | None = None,
                     anti_passback: str = "NONE", occupancy_max: int | None = None, schedule: str | None = None,
                     assembly_point: bool = False) -> dict:
        if node_type not in ("BUILDING", "FLOOR", "ZONE"):
            raise InvalidRequest("node_type must be BUILDING, FLOOR or ZONE")
        site = self._site_of(call, parent)
        parent_level = self._level(call, parent)
        if node_type == "ZONE":
            if security_level is None or not 0 <= int(security_level) <= 5:
                raise InvalidRequest("a zone needs a security_level from 0 to 5")
            if int(security_level) < parent_level:
                raise GuardFailed(f"a zone's level cannot be below its parent's (L{parent_level})")
            if anti_passback not in ("NONE", "SOFT", "HARD"):
                raise InvalidRequest("anti_passback must be NONE, SOFT or HARD")
        if schedule:
            self.schedules.get(call, schedule)
        uid = self.tenancy.create_scope(call, parent, node_type, name)
        doc = {"uid": uid, "site": site, "parent": parent, "node_type": node_type, "name": name,
               "security_level": int(security_level) if node_type == "ZONE" else parent_level, "anti_passback": anti_passback,
               "occupancy_max": occupancy_max, "schedule": schedule, "assembly_point": bool(assembly_point), "state": "ACTIVE"}
        self.spaces.create(call, uid, doc, f"physical.{node_type.lower()}.created", {"space_ref": uid, "site_ref": site})
        return doc

    def space(self, call: Call, uid: str) -> dict:
        return self.spaces.get(call, uid)[0]

    def _site_of(self, call: Call, uid: str) -> str:
        try:
            self.sites.get(call, uid)
            return uid
        except NotFound:
            return self.space(call, uid)["site"]

    def _level(self, call: Call, uid: str) -> int:
        try:
            return self.space(call, uid)["security_level"]
        except NotFound:
            self.site(call, uid)
            return 0

    # ---- portals -------------------------------------------------------------------------------------------
    def create_portal(self, call: Call, name: str, from_zone: str, to_zone: str, portal_type: str, egress_mode: str, fail_mode: str,
                      lock_class: str, lock_public_key: str, on_egress_route: bool = False, user_verification: str = "NONE",
                      max_offline_window_s: int | None = None) -> dict:
        a, b = self.space(call, from_zone), self.space(call, to_zone)
        if a["site"] != b["site"] or from_zone == to_zone:
            raise InvalidRequest("a portal connects two different zones of one site")
        if portal_type not in PORTAL_TYPES or lock_class not in LOCK_CLASSES:
            raise InvalidRequest(f"portal_type in {PORTAL_TYPES}; lock_class in {LOCK_CLASSES}")
        if egress_mode not in ("FREE_EGRESS", "CONTROLLED") or fail_mode not in ("FAIL_SAFE", "FAIL_SECURE"):
            raise InvalidRequest("egress_mode FREE_EGRESS|CONTROLLED, fail_mode FAIL_SAFE|FAIL_SECURE")
        level = max(a["security_level"], b["security_level"])
        site = self.site(call, a["site"])
        # LAW 13 and the site's life-safety profile
        if on_egress_route and (egress_mode != "FREE_EGRESS" or fail_mode != "FAIL_SAFE"):
            raise GuardFailed("portals on egress routes must allow free egress and fail safe (LAW 13)")
        if fail_mode == "FAIL_SECURE" and level == 5 and not site["life_safety_profile"]["l5_fail_secure_allowed"]:
            raise GuardFailed("this site's life-safety profile does not allow fail-secure vault portals")
        if level >= 4 and user_verification == "NONE":
            raise GuardFailed("L4 and L5 portals need PIN or biometric user verification at the reader")
        if level == 5 and lock_class != "ONLINE":
            raise GuardFailed("L5 portals decide online only (no offline grant)")
        limit = MAX_OFFLINE[level]
        window = limit if max_offline_window_s is None else max_offline_window_s * 1_000_000_000
        if window > limit:
            raise GuardFailed(f"the offline window for an L{level} portal is at most {limit // HOUR} h")
        try:
            pub = bytes.fromhex(lock_public_key)
            assert len(pub) == 32
        except (ValueError, AssertionError):
            raise InvalidRequest("lock_public_key must be a 32-byte Ed25519 key in hex") from None
        uid = new_uid("portal", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "name": name, "site": a["site"], "from_zone": from_zone, "to_zone": to_zone, "portal_type": portal_type,
               "egress_mode": egress_mode, "fail_mode": fail_mode, "lock_class": lock_class, "on_egress_route": bool(on_egress_route),
               "user_verification": user_verification, "security_level": level, "max_offline_window": window,
               "lock_public_key": lock_public_key, "evidence_head": "", "evidence_seq": 0, "state": "SECURED"}
        self.portals.create(call, uid, doc, "physical.portal.created", {"portal_ref": uid, "site_ref": a["site"], "level": level})
        return doc

    def portal(self, call: Call, uid: str) -> dict:
        return self.portals.get(call, uid)[0]

    def portals_of(self, call: Call, site: str) -> list[dict]:
        return [self.portal(call, u) for u in self.portals.find(call, "site", site)]

    # ---- egress and commissioning ----------------------------------------------------------------------------
    def egress_paths(self, call: Call, zone: str) -> list[list[str]]:
        """Paths through free-egress portals from a zone to any assembly point (shortest first)."""
        site = self.space(call, zone)["site"]
        adj = {}
        for p in self.portals_of(call, site):
            if p["egress_mode"] == "FREE_EGRESS":
                adj.setdefault(p["to_zone"], []).append(p["from_zone"])
                adj.setdefault(p["from_zone"], []).append(p["to_zone"])
        if self.space(call, zone)["assembly_point"]:
            return [[zone]]
        paths, frontier = [], deque([[zone]])
        while frontier and len(paths) < 5:
            path = frontier.popleft()
            for nxt in adj.get(path[-1], []):
                if nxt in path:
                    continue
                (paths if self.space(call, nxt)["assembly_point"] else frontier).append(path + [nxt])
        return paths

    def commission(self, call: Call, site: str) -> dict:
        zones = [self.space(call, u) for u in self.spaces.find(call, "site", site)]
        trapped = [z["name"] for z in zones if z["node_type"] == "ZONE" and z["security_level"] < 5 and not self.egress_paths(call, z["uid"])]
        if trapped:
            raise GuardFailed(f"zones without a free-egress path to an assembly point (LAW 13): {sorted(trapped)}")
        return self.sites.transition(call, site, SITE_SM, "commission", "physical.site.commissioned", payload={"site_ref": site})

    # ---- schedules --------------------------------------------------------------------------------------------
    def create_schedule(self, call: Call, name: str, timezone: str, weekly_rules: list[dict], exceptions: list[dict] | None = None) -> dict:
        ZoneInfo(timezone)
        for r in weekly_rules:
            if not set(r["days"]) <= set(DAYS) or not (r["start"] < r["end"]):
                raise InvalidRequest("weekly rules need days from MON..SUN and start < end (HH:MM)")
        uid = new_uid("schedule", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "name": name, "timezone": timezone, "weekly_rules": weekly_rules, "exceptions": exceptions or [], "state": "ACTIVE"}
        self.schedules.create(call, uid, doc, "physical.schedule.created", {"schedule_ref": uid})
        return doc

    in_schedule = staticmethod(in_schedule)

    def zone_schedule(self, call: Call, zone: str) -> dict | None:
        z = self.space(call, zone)
        while z:
            if z.get("schedule"):
                return self.schedules.get(call, z["schedule"])[0]
            try:
                z = self.space(call, z["parent"])
            except NotFound:
                return None
        return None
