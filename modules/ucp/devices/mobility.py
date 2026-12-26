"""Vehicles, robots and drones (architecture §05.24–05.26, §06.7.5, §07.23, §13.10.2, LAW 14).

- Vehicles are principals with a VIN. A DriverAuthorization needs a licence that is valid for the whole period and
  the right category, and is backed by a DIGITAL_KEY for the vehicle (the same holder-bound protocol as doors; the
  vehicle's key unit verifies it offline). Constraints (speed, hours) travel in the key; telemetry above the
  vehicle's speed limit is recorded as a constraint violation.
- Robots and drones are principals bound to a safety-critical controller device. Each has a safety envelope (speed,
  zones, altitude band) and a default safe state.
- Missions: the operator must be assigned to the asset and hold a valid competence credential; the asset's
  controller must be ACTIVE with an attestation fresher than the mission freshness bound; zones must sit inside
  the envelope. Drones in controlled airspace wait for the airspace authority. An authorized mission gets a
  signed MISSION_TOKEN. Telemetry outside the envelope suspends the mission and commands the safe state; an abort
  condition aborts it.
- LAW 14: recall works in every state, never needs the asset's cooperation, and always reaches the device as an
  override command.
"""
from __future__ import annotations

import base64
import re

from ucp_kernel import ucb

from ..core.errors import ConflictVersion, GuardFailed, IllegalTransition, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import HOUR, new_uid
from ..physical.artifacts import constraints_map, sha256
from ..physical.keys import HEARTBEAT_NS

DRIVER_SM = StateMachine("DriverAuthorization", {("LICENSE_VERIFIED", "activate"): "ACTIVE", ("ACTIVE", "suspend"): "SUSPENDED",
                                                 ("SUSPENDED", "resume"): "ACTIVE", ("ACTIVE", "revoke"): "REVOKED",
                                                 ("SUSPENDED", "revoke"): "REVOKED", ("LICENSE_VERIFIED", "revoke"): "REVOKED"})
MISSION_SM = StateMachine("MissionAuthorization", {
    ("PRE_CHECKED", "external"): "PENDING_EXTERNAL", ("PRE_CHECKED", "authorize"): "AUTHORIZED", ("PENDING_EXTERNAL", "authorize"): "AUTHORIZED",
    ("PENDING_EXTERNAL", "deny"): "DENIED", ("AUTHORIZED", "start"): "IN_PROGRESS", ("IN_PROGRESS", "suspend"): "SUSPENDED",
    ("SUSPENDED", "resume"): "IN_PROGRESS", ("IN_PROGRESS", "complete"): "COMPLETED", ("IN_PROGRESS", "abort"): "ABORTED",
    ("SUSPENDED", "abort"): "ABORTED", ("AUTHORIZED", "abort"): "ABORTED", ("PENDING_EXTERNAL", "abort"): "ABORTED",
    ("PRE_CHECKED", "abort"): "ABORTED", ("AUTHORIZED", "expire"): "EXPIRED"})
SAFE_STATES = ("STOP", "RETURN_HOME", "LAND", "HOVER", "PULL_OVER")
MISSION_FRESHNESS = HOUR
ABORT_RE = re.compile(r"^\s*([a-z_]+)\s*(<|>|<=|>=)\s*(-?\d+(?:\.\d+)?)\s*$")
OPS = {"<": lambda a, b: a < b, ">": lambda a, b: a > b, "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b}


class MobilityService:
    def __init__(self, store, identity, devices, spatial, kms, clock, tenant_keys):
        self.identity, self.devices, self.spatial, self.kms, self.clock, self.tenant_keys = identity, devices, spatial, kms, clock, tenant_keys
        self.assets = Repository(store, "autonomous_asset", clock)
        self.drivers = Repository(store, "driver_authorization", clock)
        self.missions = Repository(store, "mission", clock)
        devices.telemetry_observers.append(self._on_telemetry)

    def _key(self, call: Call) -> str:
        keys = self.tenant_keys(call.ctx)
        return keys.get("mobility") or keys["authority"]

    def signing_public_key(self, call: Call) -> bytes:
        return self.kms.get_public(call.ctx, self._key(call))

    # ---- assets ---------------------------------------------------------------------------------------------------
    def register(self, call: Call, kind: str, name: str, device: str, identifier: str, owner: str, envelope: dict | None = None,
                 safe_state: str = "STOP", certifications: list[dict] | None = None, asset_class: str = "COMMERCIAL",
                 jurisdiction: str | None = None, registration_expires: int | None = None) -> dict:
        if kind not in ("VEHICLE", "ROBOT", "DRONE"):
            raise InvalidRequest("kind must be VEHICLE, ROBOT or DRONE")
        if safe_state not in SAFE_STATES:
            raise InvalidRequest(f"safe_state must be one of {SAFE_STATES}")
        d = self.devices.get(call, device)
        if d["state"] != "ACTIVE":
            raise GuardFailed("the asset's controller device must be ACTIVE (enrolled and attested)")
        env = dict(envelope or {})
        for z in env.get("allowed_zones", []):
            self.spatial.space(call, z)
        if kind in ("ROBOT", "DRONE") and "max_speed" not in env:
            raise InvalidRequest("robots and drones need a safety envelope with max_speed")
        ns = {"VEHICLE": "VIN", "ROBOT": "SERIAL", "DRONE": "DRONE_REMOTE_ID"}[kind]
        ptype = {"VEHICLE": "PRN.AUT.VEH", "ROBOT": "PRN.AUT.ROB", "DRONE": "PRN.AUT.DRN"}[kind] + f".{asset_class}"
        sc = system_call(call.ctx, "mobility")
        uid = self.identity.create_principal(sc, ptype, name, [{"namespace": ns, "value": identifier}],
                                             verified_by="REGISTRATION", accountable=[owner])
        self.identity.activate(sc, uid)
        doc = {"uid": uid, "kind": kind, "name": name, "device": device, "owner": owner, "operators": [], "envelope": env, "safe_state": safe_state,
               "certifications": certifications or [], "jurisdiction": jurisdiction, "registration_expires": registration_expires,
               "key_ref": self._key(call), "key_list_seq": 0, "key_list_log": [], "safety_state": "NORMAL", "state": "IN_SERVICE"}
        self.assets.create(call, uid, doc, f"{kind.lower()}.registered", {"asset_ref": uid, "device_ref": device})
        return doc

    def asset(self, call: Call, uid: str) -> dict:
        return self.assets.get(call, uid)[0]

    def assign_operator(self, call: Call, asset: str, operator: str, valid_until: int) -> dict:
        self.identity.get(call, operator)
        d, v = self.assets.get(call, asset)
        d["operators"] = [o for o in d["operators"] if o["operator"] != operator] + [{"operator": operator, "valid_until": valid_until}]
        self.assets.update(call, asset, v, d, f"{d['kind'].lower()}.operator_assigned", {"asset_ref": asset, "operator_ref": operator})
        return d

    def _in_service(self, call: Call, a: dict) -> None:
        now = self.clock.now()
        if a["kind"] == "VEHICLE" and a["registration_expires"] and now >= a["registration_expires"]:
            raise GuardFailed("the vehicle's registration has expired")
        if a["kind"] == "ROBOT" and not any(c.get("valid_until", 0) > now for c in a["certifications"]):
            raise GuardFailed("the robot has no valid safety certification")

    # ---- vehicles: driver authorizations backed by digital keys -----------------------------------------------------
    LICENCE_VCT = "urn:ucp:vct:driving_licence"

    def licence_from_credential(self, result: dict) -> dict:
        """Maps a verified driving-licence credential (claims document_number, categories, expiry_date) to the licence check."""
        from datetime import datetime, timezone
        c = result["claims"]
        expires = int(datetime.strptime(c["expiry_date"], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()) * 1_000_000_000
        return {"number": c["document_number"], "categories": c["categories"], "expires_at": expires, "source": f"vc:{result['issuer']}"}

    def authorize_driver(self, call: Call, vehicle: str, driver: str, licence: dict, valid_until: int, constraints: dict | None = None) -> dict:
        a = self.asset(call, vehicle)
        if a["kind"] != "VEHICLE":
            raise InvalidRequest("driver authorizations are for vehicles")
        self._in_service(call, a)
        if self.identity.get(call, driver)["state"] != "ACTIVE":
            raise GuardFailed("the driver is not active")
        now = self.clock.now()
        if not licence.get("number") or "B" not in licence.get("categories", []):
            raise GuardFailed("a licence with category B is required")
        if licence.get("expires_at", 0) < valid_until:
            raise GuardFailed("the authorization cannot outlast the driver's licence")
        if not now < valid_until:
            raise InvalidRequest("valid_until must be in the future")
        uid = new_uid("driver_authorization", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "vehicle": vehicle, "driver": driver, "licence": {"number_digest": sha256(licence["number"].encode()).data.hex(),
                                                                            "categories": licence["categories"], "expires_at": licence["expires_at"],
                                                                            "source": licence.get("source", "DECLARED")},
               "constraints": constraints or {}, "valid_from": now, "valid_until": valid_until, "key": None, "state": "LICENSE_VERIFIED"}
        self.drivers.create(call, uid, doc, "vehicle.driver_authorized", {"authorization_ref": uid, "vehicle_ref": vehicle, "driver_ref": driver},
                            evidence={"evidence_class": "DEVICE", "subject_refs": [vehicle, driver, uid]})
        return doc

    def bind_driver_key(self, call: Call, uid: str, public_key_hex: str) -> dict:
        auth = self.drivers.get(call, uid)[0]
        if call.actor != auth["driver"]:
            raise GuardFailed("only the driver can bind the key")
        c = auth["constraints"]
        artifact = ucb.sign_artifact_with("DIGITAL_KEY", {
            3: uid, 4: [auth["vehicle"]], 5: ["veh:vehicle.drive"],
            6: constraints_map({"user_verification": "PIN", "schedule": c.get("hours")}), 7: ucb.Timestamp(auth["valid_from"]),
            8: ucb.Timestamp(auth["valid_until"]), 9: ucb.AlgBytes("ED25519", bytes.fromhex(public_key_hex)), 10: None, 11: None,
            64: str(c.get("max_speed_kmh", ""))}, lambda data: self.kms.sign(call.ctx, self._key(call), data))
        self._log(call, auth["vehicle"], "add", uid, public_key_hex, auth["valid_until"], {"user_verification": "PIN", "schedule": c.get("hours")})
        return self.drivers.transition(call, uid, DRIVER_SM, "activate", "vehicle.driver_key_bound",
                                       mutate=lambda d: d.update(key=base64.b64encode(artifact).decode(), holder_key=public_key_hex),
                                       payload={"authorization_ref": uid})

    def revoke_driver(self, call: Call, uid: str, reason: str) -> dict:
        auth = self.drivers.get(call, uid)[0]
        self._log(call, auth["vehicle"], "remove", uid)
        return self.drivers.transition(call, uid, DRIVER_SM, "revoke", "vehicle.driver_revoked", payload={"authorization_ref": uid, "reason": reason})

    def _log(self, call, vehicle, op, key_id, holder_key=None, not_after=None, constraints=None):
        d, v = self.assets.get(call, vehicle)
        seq = d["key_list_seq"] + 1
        e = {"seq": seq, "op": op, "key_id": key_id}
        if op == "add":
            e.update(holder_key=holder_key, not_after=not_after, constraints=constraints)
        d["key_list_seq"], d["key_list_log"] = seq, (d["key_list_log"] + [e])[-2000:]
        self.assets.update(call, vehicle, v, d, "vehicle.key_list.changed", {"vehicle_ref": vehicle, "seq": seq})

    def key_list_delta(self, call: Call, vehicle: str, from_seq: int) -> bytes | None:
        """As for doors: changes since from_seq stamped with the issue time, or a heartbeat when up to date (proof of contact)."""
        now = self.clock.now()
        for _ in range(5):
            d, v = self.assets.get(call, vehicle)
            if from_seq > d["key_list_seq"]:
                return None
            if from_seq == d["key_list_seq"]:
                if now - d.get("heartbeat_at", 0) < HEARTBEAT_NS:
                    return None
                d["key_list_seq"], d["heartbeat_at"] = d["key_list_seq"] + 1, now
                try:
                    self.assets.update(call, vehicle, v, d, "vehicle.key_list.heartbeat", {"vehicle_ref": vehicle, "seq": d["key_list_seq"]})
                except ConflictVersion:
                    continue
            break
        latest = {}
        for e in d["key_list_log"]:
            if e["seq"] > from_seq:
                latest[e["key_id"]] = e
        added = [{1: e["key_id"], 2: sha256(bytes.fromhex(e["holder_key"])), 3: constraints_map(e["constraints"]), 4: ucb.Timestamp(e["not_after"])}
                 for e in latest.values() if e["op"] == "add"]
        removed = [e["key_id"] for e in latest.values() if e["op"] == "remove"]
        return ucb.sign_artifact_with("KEY_LIST_DELTA", {3: vehicle, 4: from_seq, 5: d["key_list_seq"], 6: added, 7: removed,
                                                         64: ucb.Timestamp(now)},
                                      lambda data: self.kms.sign(call.ctx, self._key(call), data))

    # ---- missions (robots, drones) -----------------------------------------------------------------------------------------
    def request_mission(self, call: Call, asset: str, objective: str, zones: list[str], start: int, end: int, abort_conditions: list[str],
                        controlled_airspace: bool = False) -> dict:
        a = self.asset(call, asset)
        if a["kind"] not in ("ROBOT", "DRONE"):
            raise InvalidRequest("missions are for robots and drones")
        now = self.clock.now()
        self._in_service(call, a)
        if not any(o["operator"] == call.actor and o["valid_until"] > now for o in a["operators"]):
            raise GuardFailed("you are not an assigned operator of this asset")
        cred = "pilot_certified_until" if a["kind"] == "DRONE" else "robot_operator_certified_until"
        if (self.identity.attr(self.identity.get(call, call.actor), cred) or 0) <= end:
            raise GuardFailed(f"the operator's competence credential ({cred}) does not cover the mission window")
        dev = self.devices.get(call, a["device"])
        p = dev["posture"]
        if dev["state"] != "ACTIVE" or p.get("status") != "PASS" or now - p.get("evaluated_at", 0) > MISSION_FRESHNESS:
            raise GuardFailed("the controller needs a passing attestation within the last hour (per-mission freshness)")
        allowed = set(a["envelope"].get("allowed_zones", []))
        if not zones or not set(zones) <= allowed:
            raise GuardFailed("mission zones must lie inside the asset's safety envelope")
        if not now <= start < end or end - start > 24 * HOUR:
            raise InvalidRequest("the window must start now or later and last at most 24 h")
        for cond in abort_conditions:
            if not ABORT_RE.match(cond):
                raise InvalidRequest(f"abort conditions look like 'battery_pct < 15', got {cond!r}")
        if not abort_conditions:
            raise InvalidRequest("at least one abort condition is required")
        uid = new_uid("mission", call.ctx.sovereign, call.ctx.tenant, now)
        doc = {"uid": uid, "asset": asset, "kind": a["kind"], "operator": call.actor, "objective": objective, "zones": sorted(zones),
               "window": {"start": start, "end": end}, "envelope": a["envelope"], "abort_conditions": abort_conditions,
               "controlled_airspace": bool(controlled_airspace), "airspace_ref": None, "token": None, "breaches": [], "state": "PRE_CHECKED"}
        self.missions.create(call, uid, doc, f"{a['kind'].lower()}.mission_requested", {"mission_ref": uid, "asset_ref": asset},
                             evidence={"evidence_class": "DEVICE", "subject_refs": [asset, uid, call.actor]})
        if a["kind"] == "DRONE" and controlled_airspace:
            return self.missions.transition(call, uid, MISSION_SM, "external", "drone.airspace_requested", payload={"mission_ref": uid})
        return self._authorize(call, uid)

    def _authorize(self, call: Call, uid: str, airspace_ref: str | None = None) -> dict:
        m = self.missions.get(call, uid)[0]
        env = m["envelope"]
        token = ucb.sign_artifact_with("MISSION_TOKEN", {
            3: uid, 4: m["asset"], 5: m["operator"], 6: m["zones"], 7: ucb.Timestamp(m["window"]["start"]), 8: ucb.Timestamp(m["window"]["end"]),
            9: {1: str(env.get("max_speed", "")), 2: str(env.get("min_altitude_m", "")), 3: str(env.get("max_altitude_m", ""))},
            10: m["abort_conditions"]}, lambda data: self.kms.sign(call.ctx, self._key(call), data))
        return self.missions.transition(call, uid, MISSION_SM, "authorize", f"{m['kind'].lower()}.mission_authorized",
                                        mutate=lambda d: d.update(token=base64.b64encode(token).decode(), airspace_ref=airspace_ref),
                                        payload={"mission_ref": uid, "airspace_ref": airspace_ref})

    def airspace_decision(self, call: Call, uid: str, decision: str, reference: str) -> dict:
        m = self.missions.get(call, uid)[0]
        if m["state"] != "PENDING_EXTERNAL":
            raise IllegalTransition(f"mission is {m['state']}")
        if decision == "APPROVE":
            return self._authorize(call, uid, airspace_ref=reference)
        if decision == "DENY":
            return self.missions.transition(call, uid, MISSION_SM, "deny", "drone.airspace_denied", payload={"mission_ref": uid, "reference": reference})
        raise InvalidRequest("decision must be APPROVE or DENY")

    def start_mission(self, call: Call, uid: str) -> dict:
        m = self.missions.get(call, uid)[0]
        now = self.clock.now()
        if call.actor != m["operator"]:
            raise GuardFailed("only the mission's operator can start it")
        if not m["window"]["start"] <= now < m["window"]["end"]:
            raise GuardFailed("outside the mission window")
        dev = self.devices.get(call, self.asset(call, m["asset"])["device"])
        if dev["state"] != "ACTIVE" or now - dev["posture"].get("evaluated_at", 0) > MISSION_FRESHNESS:
            raise GuardFailed("the controller needs a fresh attestation before starting")
        return self.missions.transition(call, uid, MISSION_SM, "start", f"{m['kind'].lower()}.mission_started", payload={"mission_ref": uid})

    def complete_mission(self, call: Call, uid: str) -> dict:
        if call.actor != self.missions.get(call, uid)[0]["operator"]:
            raise GuardFailed("only the mission's operator can complete it")
        return self.missions.transition(call, uid, MISSION_SM, "complete", "mission.completed", payload={"mission_ref": uid})

    def resume_mission(self, call: Call, uid: str) -> dict:
        m = self.missions.get(call, uid)[0]
        if call.actor != m["operator"]:
            raise GuardFailed("only the operator can resume a mission")
        return self.missions.transition(call, uid, MISSION_SM, "resume", "mission.resumed", payload={"mission_ref": uid})

    def recall(self, call: Call, asset: str, reason: str) -> dict:
        """LAW 14 override: aborts every live mission and commands the safe state, whatever the asset or mission state."""
        a = self.asset(call, asset)
        aborted = []
        for u in self.missions.find(call, "asset", asset):
            m = self.missions.get(call, u)[0]
            if m["state"] in ("PRE_CHECKED", "PENDING_EXTERNAL", "AUTHORIZED", "IN_PROGRESS", "SUSPENDED"):
                self.missions.transition(call, u, MISSION_SM, "abort", f"{a['kind'].lower()}.recalled",
                                         mutate=lambda d: d.update(abort_reason=reason, aborted_by=call.actor), payload={"mission_ref": u, "reason": reason})
                aborted.append(u)
        cmd = self.devices.command(system_call(call.ctx, "mobility"), a["device"], "recall", {"safe_state": a["safe_state"], "reason": reason})
        return {"asset": asset, "aborted": aborted, "command": cmd["uid"], "safe_state": a["safe_state"]}

    def get_mission(self, call: Call, uid: str) -> dict:
        return self.missions.get(call, uid)[0]

    # ---- telemetry: envelopes, constraints, abort conditions ------------------------------------------------------------
    def _on_telemetry(self, call: Call, device: dict, metric: str, value, at: int) -> None:
        sc = system_call(call.ctx, "mobility")
        try:
            asset = next(self.asset(sc, u) for u in self.assets.find(sc, "device", device["uid"]))
        except StopIteration:
            return
        except NotFound:
            return
        v = float(value)
        if asset["kind"] == "VEHICLE":
            limit = asset["envelope"].get("max_speed_kmh")
            if metric == "speed_kmh" and limit is not None and v > float(limit):
                d, ver = self.assets.get(sc, asset["uid"])
                d["violations"] = (d.get("violations", []) + [{"at": at, "speed_kmh": v, "limit": limit}])[-100:]
                self.assets.update(sc, asset["uid"], ver, d, "vehicle.constraint_violated",
                                   {"vehicle_ref": asset["uid"], "speed_kmh": v, "limit": limit},
                                   evidence={"evidence_class": "DEVICE", "subject_refs": [asset["uid"]]})
            return
        for u in self.missions.find(sc, "asset", asset["uid"]):
            m = self.missions.get(sc, u)[0]
            if m["state"] != "IN_PROGRESS":
                continue
            for cond in m["abort_conditions"]:
                name, op, threshold = ABORT_RE.match(cond).groups()
                if name == metric and OPS[op](v, float(threshold)):
                    self.missions.transition(sc, u, MISSION_SM, "abort", "mission.aborted", mutate=lambda d: d.update(abort_reason=cond),
                                             payload={"mission_ref": u, "condition": cond})
                    self.devices.command(sc, asset["device"], "safe_state", {"safe_state": asset["safe_state"], "reason": cond})
                    return
            env = m["envelope"]
            breach = None
            if metric == "speed" and v > float(env["max_speed"]):
                breach = f"speed {v} > {env['max_speed']}"
            elif metric == "altitude_m" and (("max_altitude_m" in env and v > float(env["max_altitude_m"])) or
                                              ("min_altitude_m" in env and v < float(env["min_altitude_m"]))):
                breach = f"altitude {v} outside the band"
            if breach:
                self.missions.transition(sc, u, MISSION_SM, "suspend", f"{asset['kind'].lower()}.envelope_breached",
                                         mutate=lambda d: d.update(breaches=d["breaches"] + [{"at": at, "what": breach}]),
                                         payload={"mission_ref": u, "breach": breach}, evidence={"evidence_class": "DEVICE", "subject_refs": [asset["uid"], u]})
                self.devices.command(sc, asset["device"], "safe_state", {"safe_state": asset["safe_state"], "reason": breach})
