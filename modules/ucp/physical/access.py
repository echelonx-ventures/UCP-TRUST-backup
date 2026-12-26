"""Physical access operations (architecture §21.4–21.10, §07.20–07.22): threat levels, online decisions, lock
evidence, presence and occupancy, muster, visits, and the link back to digital risk.

- Threat levels: declaring needs emergency authority; LOCKDOWN and EVACUATION go out as signed STATUS_DELTAs on
  the priority lane, and controllers that do not acknowledge are listed for alarm. ALL_CLEAR needs a second
  person (SoD). Egress is never blocked (LAW 13).
- Online decisions (ONLINE locks, L5): the controller forwards challenge and response; the platform verifies them
  against the key's current state, asks the decision engine, applies threat, schedule, occupancy, anti-passback,
  escort and the L5 two-person rule (two different holders within 30 s), and records evidence.
- Lock evidence: uploaded EVIDENCE_SEGMENTs must be signed by the lock and continue its chain; a gap or a broken
  hash raises an integrity alert. Valid records join the tenant's evidence ledger and update presence.
- Presence: last zone per person, kept 24 h unless an incident needs it; occupancy counts per zone; the muster
  list is available only during an evacuation.
- Visits: the host can invite only to zones they can enter; visitors get a guest key at check-in, valid only
  while checked in, with an escort obligation above L1.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress

from ucp_kernel import ucb

from ..core.errors import AlreadyExists, GuardFailed, IllegalTransition, InvalidRequest, NotFound
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import HOUR, SECOND, new_uid
from .artifacts import in_schedule, record_hash, sha256

LEVELS = ("NORMAL", "ELEVATED", "HIGH", "LOCKDOWN", "EVACUATION", "SHELTER_IN_PLACE")
EMERGENCY = ("LOCKDOWN", "EVACUATION")
VISIT_SM = StateMachine("Visit", {("PRE_REGISTERED", "approve"): "APPROVED", ("PRE_REGISTERED", "deny"): "DENIED",
                                  ("APPROVED", "check_in"): "CHECKED_IN", ("CHECKED_IN", "on_site"): "ON_SITE",
                                  ("CHECKED_IN", "check_out"): "CHECKED_OUT", ("ON_SITE", "check_out"): "CHECKED_OUT",
                                  ("APPROVED", "no_show"): "NO_SHOW", ("APPROVED", "deny"): "DENIED"})
TWO_PERSON_WINDOW, NONCE_TTL, PRESENCE_TTL = 30 * SECOND, 60 * SECOND, 24 * HOUR
VISITOR_POLICY_LEVEL = 1


class PhysicalAccessService:
    def __init__(self, store, spatial, keys, identity, evidence, decisions, kms, clock, system):
        self.spatial, self.keys, self.identity, self.evidence = spatial, keys, identity, evidence
        self.decisions, self.kms, self.clock, self.system = decisions, kms, clock, system
        self.threats = Repository(store, "threat_level", clock)
        self.presence = Repository(store, "presence", clock)
        self.pending = Repository(store, "two_person_pending", clock)
        self.nonces = Repository(store, "access_nonce", clock)
        self.visits = Repository(store, "visit", clock)
        self.integrity = Repository(store, "lock_integrity", clock)
        self.escorts = Repository(store, "escort_presence", clock)

    # ---- threat levels -------------------------------------------------------------------------------------------
    def threat(self, call: Call, site: str) -> dict:
        try:
            return self.threats.get(call, site)[0]
        except NotFound:
            return {"site": site, "level": "NORMAL", "seq": 0, "declared_by": None, "acks": {}, "state": "ACTIVE"}

    def declare(self, call: Call, site: str, level: str, reason: str) -> dict:
        if level not in LEVELS:
            raise InvalidRequest(f"level must be one of {LEVELS}")
        cur = self.threat(call, site)
        s = self.spatial.site(call, site)
        if level == "NORMAL" and cur["level"] in EMERGENCY + ("SHELTER_IN_PLACE",) and call.actor == cur["declared_by"]:
            raise GuardFailed("all clear must come from someone other than the person who declared the emergency (SoD)")
        doc = {"site": site, "level": level, "previous": cur["level"], "reason": reason, "declared_by": call.actor if level != "NORMAL" else cur["declared_by"],
               "all_clear_by": call.actor if level == "NORMAL" else None, "declared_at": self.clock.now(), "seq": cur["seq"] + 1,
               "acks": {}, "state": "ACTIVE"}
        doc["status_artifact"] = base64.b64encode(ucb.sign_artifact_with("STATUS_DELTA", {
            3: f"threat:{site}", 4: cur["seq"], 5: doc["seq"], 6: [{1: 0, 2: level}], 7: ucb.Timestamp(doc["declared_at"])},
            lambda data: self.kms.sign(call.ctx, s["key_ref"], data))).decode()
        if cur["seq"]:
            _, v = self.threats.get(call, site)
            self.threats.update(call, site, v, doc, f"physical.threat_level.changed", {"site_ref": site, "level": level, "previous": cur["level"]},
                                evidence={"evidence_class": "PHYSICAL", "subject_refs": [site]})
        else:
            self.threats.create(call, site, doc, "physical.threat_level.changed", {"site_ref": site, "level": level, "previous": "NORMAL"},
                                evidence={"evidence_class": "PHYSICAL", "subject_refs": [site]})
        return doc

    def acknowledge(self, call: Call, site: str, controller: str, seq: int) -> dict:
        d, v = self.threats.get(call, site)
        if seq == d["seq"]:
            d["acks"][controller] = self.clock.now()
            self.threats.update(call, site, v, d, "physical.threat_level.acknowledged", {"site_ref": site, "controller_ref": controller})
        return d

    def missing_acks(self, call: Call, site: str) -> list[str]:
        d = self.threat(call, site)
        return sorted(p["uid"] for p in self.spatial.portals_of(call, site) if p["uid"] not in d["acks"]) if d["seq"] else []

    # ---- online decisions -----------------------------------------------------------------------------------------
    def decide_online(self, call: Call, portal_uid: str, challenge_b: bytes, response_b: bytes, direction: str = "IN") -> dict:
        portal = self.spatial.portal(call, portal_uid)
        threat = self.threat(call, portal["site"])
        now = self.clock.now()
        if direction == "OUT" and (portal["egress_mode"] == "FREE_EGRESS" or threat["level"] == "EVACUATION"):
            return self._outcome(call, portal, None, "GRANT", "free egress (LAW 13)", direction)
        out = self._verify(call, portal, threat, challenge_b, response_b, now)
        if out[0] != "OK":
            return self._outcome(call, portal, out[1], "DENY", out[0], direction)
        key = out[1]
        if portal["security_level"] >= 5 and direction == "IN":
            return self._two_person(call, portal, key, direction)
        return self._grant(call, portal, key, direction)

    def _verify(self, call, portal, threat, challenge_b, response_b, now):
        try:
            ch, r = ucb.decode(challenge_b), ucb.decode(response_b)
            nonce, lock_time, key_id = ch[3], ch[5].ns, r[3]
        except (ucb.NonCanonical, KeyError, TypeError, AttributeError):
            return ("malformed challenge or response", None)
        if ch[4] != portal["uid"] or abs(now - lock_time) > NONCE_TTL:
            return ("challenge is for another portal or too old", None)
        nkey = hashlib.sha256(portal["uid"].encode() + nonce).hexdigest()
        try:
            self.nonces.create(system_call(call.ctx, "physical"), nkey, {"at": now, "state": "USED"}, "physical.nonce.used", {})
        except AlreadyExists:
            return ("challenge already used (replay)", None)
        try:
            key = self.keys.get(call, key_id)
        except NotFound:
            return ("unknown key", None)
        if key["state"] != "ACTIVE" or not key["holder_device"]:
            return (f"key is {key['state'].lower()}", key)
        if self.identity.get(call, key["holder"])["state"] != "ACTIVE":
            return ("holder is not active", key)
        pub = bytes.fromhex(key["holder_device"]["public_key"])
        if not ucb.verify_artifact(response_b, pub, now).ok or r[4] != sha256(challenge_b):
            return ("holder signature or challenge binding invalid", key)
        if portal["uid"] not in key["targets"]:
            return ("key is not for this portal", key)
        if not key["not_before"] <= now < key["not_after"]:
            return ("key is outside its validity window", key)
        c = key["constraints"]
        responder = "pac:emergency.respond" in key["permissions"]
        if threat["level"] in EMERGENCY and not responder:
            return (f"{threat['level'].lower()}: responders only", key)
        if c.get("emergency_only") and threat["level"] not in EMERGENCY:
            return ("emergency key outside an emergency", key)
        if threat["level"] == "HIGH" and c.get("escort_required"):
            return ("high threat: no visitors", key)
        if (portal["security_level"] >= 4 or c.get("user_verification", "NONE") != "NONE") and not r[5]:
            return ("user verification (PIN or biometric) required", key)
        if not responder and not in_schedule(c.get("schedule") or self.spatial.zone_schedule(call, portal["to_zone"]), now):
            return ("outside the zone's schedule", key)
        if key["key_type"] not in ("GUEST", "SHARED"):
            ok, why = self.keys.may_open(call, key["holder"], portal, "pac:emergency.respond" if responder else "pac:portal.open")
            if not ok:
                return (f"not permitted now: {why}", key)
        if key["visit"]:
            v = self.visits.get(call, key["visit"])[0]
            if v["state"] not in ("CHECKED_IN", "ON_SITE"):
                return ("visit is not checked in", key)
        if c.get("escort_required") and not self._escort_present(call, portal, now):
            return ("escort must present first", key)
        zone = self.spatial.space(call, portal["to_zone"])
        if zone["occupancy_max"] is not None and not responder and self.occupancy(call, zone["uid"]) >= zone["occupancy_max"]:
            return ("zone is at maximum occupancy", key)
        if zone["anti_passback"] == "HARD" and self._where(call, key["holder"]) == zone["uid"]:
            return ("anti-passback: no exit recorded", key)
        return ("OK", key)

    def _escort_present(self, call, portal, now) -> bool:
        try:
            return now - self.escorts.get(call, portal["uid"])[0]["at"] <= TWO_PERSON_WINDOW
        except NotFound:
            return False

    def _two_person(self, call, portal, key, direction):
        sc = system_call(call.ctx, "physical")
        now = self.clock.now()
        try:
            pend, v = self.pending.get(sc, portal["uid"])
        except NotFound:
            pend, v = None, 0
        if pend and pend["state"] == "WAITING" and now - pend["at"] <= TWO_PERSON_WINDOW and pend["holder"] != key["holder"]:
            pend.update(state="DONE", second=key["uid"])
            self.pending.update(sc, portal["uid"], v, pend, "physical.two_person.completed", {"portal_ref": portal["uid"]})
            first = self.keys.get(call, pend["key"])
            self._grant(call, portal, first, direction, linked=key["uid"])
            return self._grant(call, portal, key, direction, linked=first["uid"])
        doc = {"portal": portal["uid"], "key": key["uid"], "holder": key["holder"], "at": now, "state": "WAITING"}
        if v:
            self.pending.update(sc, portal["uid"], v, doc, "physical.two_person.waiting", {"portal_ref": portal["uid"]})
        else:
            self.pending.create(sc, portal["uid"], doc, "physical.two_person.waiting", {"portal_ref": portal["uid"]})
        return self._outcome(call, portal, key, "PENDING_SECOND_PERSON", "two-person rule: a second authorized person must present within 30 s",
                             direction)

    def _grant(self, call, portal, key, direction, linked: str | None = None):
        if "pac:escort.provide" in key["permissions"]:
            sc = system_call(call.ctx, "physical")
            doc = {"portal": portal["uid"], "key": key["uid"], "at": self.clock.now(), "state": "ACTIVE"}
            try:
                _, v = self.escorts.get(sc, portal["uid"])
                self.escorts.update(sc, portal["uid"], v, doc, "physical.escort.presented", {"portal_ref": portal["uid"]})
            except NotFound:
                self.escorts.create(sc, portal["uid"], doc, "physical.escort.presented", {"portal_ref": portal["uid"]})
        self.keys.record_use(call, key["uid"])
        self._move(call, key["holder"], portal, direction)
        return self._outcome(call, portal, key, "GRANT", "valid key and policy" + (f"; second person {linked}" if linked else ""), direction)

    def _outcome(self, call, portal, key, outcome, reason, direction):
        holder = key["holder"] if key else None
        self.evidence.append(call.ctx, {"evidence_class": "PHYSICAL", "action": f"physical.access.{'granted' if outcome == 'GRANT' else outcome.lower()}",
                                        "actor_ref": holder or "anonymous", "on_behalf_of_ref": None,
                                        "subject_refs": [x for x in (holder, portal["uid"], key and key["uid"]) if x], "outcome": outcome,
                                        "occurred_at": self.clock.now(), "correlation_id": call.correlation_id,
                                        "details": {"portal": portal["uid"], "direction": direction, "reason": reason, "decided": "ONLINE"}})
        return {"outcome": outcome, "reason": reason, "portal": portal["uid"], "key_id": key and key["uid"]}

    # ---- presence, occupancy, muster ------------------------------------------------------------------------------
    def _move(self, call, holder, portal, direction):
        zone = portal["to_zone"] if direction == "IN" else portal["from_zone"]
        sc = system_call(call.ctx, "physical")
        doc = {"holder": holder, "site": portal["site"], "zone": zone, "at": self.clock.now(), "state": "PRESENT"}
        try:
            _, v = self.presence.get(sc, holder)
            self.presence.update(sc, holder, v, doc, "physical.presence.changed", {"zone_ref": zone})
        except NotFound:
            self.presence.create(sc, holder, doc, "physical.presence.changed", {"zone_ref": zone})

    def _where(self, call, holder) -> str | None:
        try:
            p = self.presence.get(call, holder)[0]
        except NotFound:
            return None
        return p["zone"] if self.clock.now() - p["at"] < PRESENCE_TTL else None

    def occupancy(self, call: Call, zone: str) -> int:
        now = self.clock.now()
        return sum(1 for u in self.presence.find(call, "zone", zone) if now - self.presence.get(call, u)[0]["at"] < PRESENCE_TTL)

    def muster(self, call: Call, site: str) -> dict:
        if self.threat(call, site)["level"] != "EVACUATION":
            raise GuardFailed("the muster list exists only during an evacuation")
        now, accounted, missing = self.clock.now(), [], []
        for u in self.presence.find(call, "site", site):
            p = self.presence.get(call, u)[0]
            if now - p["at"] >= PRESENCE_TTL:
                continue
            (accounted if self.spatial.space(call, p["zone"])["assembly_point"] else missing).append(
                {"principal": p["holder"], "last_zone": p["zone"], "at": p["at"]})
        return {"accounted": len(accounted), "unaccounted": missing}

    def risk_factors(self, call: Call, subject: str | None, ip: str | None) -> list[dict]:
        """Physical presence as digital risk context (§21.10): signing in from outside the site's networks while
        badged in on site is suspicious."""
        if not subject or not ip:
            return []
        try:
            p = self.presence.get(call, subject)[0]
        except NotFound:
            return []
        if self.clock.now() - p["at"] > 12 * HOUR or self.spatial.space(call, p["zone"])["assembly_point"]:
            return []
        nets = self.spatial.site(call, p["site"])["networks"]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return []
        if nets and not any(addr in ipaddress.ip_network(n) for n in nets):
            return [{"code": "F-PRES-01", "group": "Context", "x": 0.8, "reason": "signed in remotely while badged in on site"}]
        return []

    # ---- lock evidence -------------------------------------------------------------------------------------------
    def upload_segment(self, call: Call, portal_uid: str, segment: bytes) -> dict:
        portal = self.spatial.portal(call, portal_uid)
        v = ucb.verify_artifact(segment, bytes.fromhex(portal["lock_public_key"]), self.clock.now())
        if not v.ok:
            return self._integrity(call, portal, f"segment rejected: {v.detail or v.code}")
        f = v.fields
        expected = bytes.fromhex(portal["evidence_head"]) if portal["evidence_head"] else b"\x00" * 32
        if f[3] != portal_uid:
            return self._integrity(call, portal, "segment produced by another lock")
        if f[4].data != expected:
            return self._integrity(call, portal, "gap in the lock's evidence chain (records missing or replayed)")
        prev = expected
        for rec in f[5]:
            if rec[7].data != record_hash(prev, rec):
                return self._integrity(call, portal, f"record {rec[1]} does not match its hash")
            prev = rec[7].data
        if prev != f[6].data:
            return self._integrity(call, portal, "segment head does not match its last record")
        sc = system_call(call.ctx, "physical")
        for rec in f[5]:
            key = None
            if rec[4].startswith("urn:ucp:digital_key:"):
                try:
                    key = self.keys.get(sc, rec[4])
                except NotFound:
                    key = None
            granted = rec[5] == "GRANT"
            if key and granted and rec[3] in ("ACCESS_IN", "ACCESS_OUT"):
                self._move(sc, key["holder"], portal, "IN" if rec[3] == "ACCESS_IN" else "OUT")
                self.keys.record_use(sc, key["uid"])
            self.evidence.append(call.ctx, {
                "evidence_class": "PHYSICAL", "action": f"physical.{rec[3].lower()}", "actor_ref": key["holder"] if key else "anonymous",
                "on_behalf_of_ref": None, "subject_refs": [x for x in (key and key["holder"], portal_uid, key and key["uid"]) if x],
                "outcome": rec[5], "occurred_at": rec[2].ns, "correlation_id": call.correlation_id,
                "details": {"portal": portal_uid, "lock_seq": rec[1], "decided": "EDGE", "record_hash": rec[7].data.hex()}})
        _, ver = self.spatial.portals.get(sc, portal_uid)
        portal.update(evidence_head=prev.hex(), evidence_seq=f[5][-1][1] if f[5] else portal["evidence_seq"])
        self.spatial.portals.update(sc, portal_uid, ver, portal, "physical.lock.evidence_uploaded", {"portal_ref": portal_uid, "records": len(f[5])})
        return {"accepted": len(f[5]), "head": prev.hex()}

    def _integrity(self, call, portal, problem: str) -> dict:
        uid = new_uid("lock_integrity", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        self.integrity.create(call, uid, {"uid": uid, "portal": portal["uid"], "problem": problem, "state": "OPEN"},
                              "physical.integrity.alert", {"portal_ref": portal["uid"], "problem": problem},
                              evidence={"evidence_class": "PHYSICAL", "subject_refs": [portal["uid"]], "outcome": "INTEGRITY_ALERT"})
        return {"accepted": 0, "integrity_alert": problem}

    # ---- visits ---------------------------------------------------------------------------------------------------
    def create_visit(self, call: Call, visitor_name: str, visitor_email: str, site: str, start: int, end: int, zones: list[str]) -> dict:
        if not start < end or not zones:
            raise InvalidRequest("a visit needs a window (start < end) and at least one zone")
        portals = [p for p in self.spatial.portals_of(call, site) if p["to_zone"] in zones]
        for z in zones:
            if not any(self.keys.may_open(call, call.actor, p)[0] for p in portals if p["to_zone"] == z):
                raise GuardFailed(f"you can invite visitors only to zones you can enter yourself ({self.spatial.space(call, z)['name']})")
        sc = system_call(call.ctx, "visits")
        try:
            visitor = self.identity.resolve(sc, "EMAIL", visitor_email)
        except NotFound:
            # pending until reception verifies who arrived (LAW 6: no active human without a verified identifier)
            visitor = self.identity.create_principal(sc, "PRN.HUM.VIS", visitor_name, [{"namespace": "EMAIL", "value": visitor_email}],
                                                     accountable=[call.actor])
        level = max(self.spatial.space(call, z)["security_level"] for z in zones)
        uid = new_uid("visit", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "visitor": visitor, "host": call.actor, "site": site, "window": {"start": start, "end": end}, "zones": sorted(zones),
               "escort_required": level > VISITOR_POLICY_LEVEL, "identity_assurance": "IAL2" if level >= 3 else "IAL1",
               "credential": None, "state": "PRE_REGISTERED" if level >= 3 else "APPROVED"}
        self.visits.create(call, uid, doc, "physical.visit.created", {"visit_ref": uid, "host_ref": call.actor, "visitor_ref": visitor},
                           evidence={"evidence_class": "PHYSICAL", "subject_refs": [uid, visitor, call.actor]})
        return doc

    def approve_visit(self, call: Call, uid: str) -> dict:
        v = self.visits.get(call, uid)[0]
        if call.actor == v["host"]:
            raise GuardFailed("the host cannot approve their own visitor for secure zones (SoD)")
        return self.visits.transition(call, uid, VISIT_SM, "approve", "physical.visit.approved", payload={"visit_ref": uid, "by": call.actor})

    def check_in(self, call: Call, uid: str, visitor_public_key: str, id_verified: bool = False, attestation: dict | None = None,
                 device_id: str = "reception-kiosk") -> dict:
        """attestation: from the reception device that provisions the visitor's credential (needed for L3+ zones)."""
        v = self.visits.get(call, uid)[0]
        now = self.clock.now()
        if v["state"] != "APPROVED":
            raise IllegalTransition(f"visit is {v['state']}")
        if not v["window"]["start"] - HOUR <= now < v["window"]["end"]:
            raise GuardFailed("outside the visit window")
        if self.threat(call, v["site"])["level"] in ("HIGH",) + EMERGENCY:
            raise GuardFailed("no visitor check-ins at this threat level")
        if v["identity_assurance"] == "IAL2" and not id_verified:
            raise GuardFailed("this visit needs a checked identity document at reception")
        targets = [p["uid"] for p in self.spatial.portals_of(call, v["site"]) if p["to_zone"] in v["zones"]]
        sc = system_call(call.ctx, "visits")
        person = self.identity.get(sc, v["visitor"])
        if person["state"] == "PENDING":
            self.identity.verify_identifier(sc, v["visitor"], "EMAIL", "RECEPTION_ID_CHECK" if id_verified else "HOST_ASSERTED")
            self.identity.activate(sc, v["visitor"])
        elif person["state"] != "ACTIVE":
            raise GuardFailed(f"the visitor's account is {person['state'].lower()}")
        key = self.keys.issue(sc, v["visitor"], targets, now, v["window"]["end"], "GUEST", {"escort_required": v["escort_required"]}, visit=uid)
        self.visits.transition(call, uid, VISIT_SM, "check_in", "physical.visit.checked_in",
                               mutate=lambda d: d.update(credential=key["uid"], checked_in_by=call.actor, checked_in_at=now),
                               payload={"visit_ref": uid, "key_ref": key["uid"]})
        bound = self.keys.bind(sc, key["uid"], visitor_public_key, device_id=device_id, attestation=attestation)
        return {"visit": self.visits.get(call, uid)[0], "key": bound}

    def check_out(self, call: Call, uid: str) -> dict:
        v = self.visits.get(call, uid)[0]
        if v["credential"]:
            self.keys.revoke(system_call(call.ctx, "visits"), v["credential"], "VISIT_ENDED")
        return self.visits.transition(call, uid, VISIT_SM, "check_out", "physical.visit.checked_out",
                                      mutate=lambda d: d.update(checked_out_at=self.clock.now()), payload={"visit_ref": uid})
