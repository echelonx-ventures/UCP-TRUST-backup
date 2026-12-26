"""Devices and attestation (architecture §05.20, §05.31, §22.1–22.6, §22.8, §07.17).

Identity layers: birth identity (a manufacturer-endorsed attestation key, never rotated), the platform UID (the
device is a principal), and a rotatable operational key. Trust comes from hardware-rooted attestation:

- Manufacturers register a trust anchor; endorsements (serial → attestation key) and reference values (firmware
  and configuration digests per release) must be signed by it.
- Ownership is claimed with a voucher chain rooted at the manufacturer and ending at this tenant. A device
  reported lost, or already claimed, cannot be claimed.
- Attestation evidence (ATTESTATION_EVIDENCE, §17.14) answers a single-use nonce, is signed by the endorsed key,
  and is appraised against the model's reference values: secure boot on, debug off, known firmware and
  configuration. The verifier issues a signed AttestationResult with a Device Assurance Level (DAL3 for a pass,
  DAL4 with a valid security certification; past end of support caps at DAL2). Gateways attest constrained
  children, whose DAL never exceeds the gateway's.
- Operational credentials are issued against a KEY_REQUEST whose key the device bound into a passing attestation
  (field 64), so the platform knows the new key lives on that genuine device. Devices then sign their API requests.
- Lifecycle: MANUFACTURED → ENROLLED → PROVISIONED → ACTIVE ⇄ QUARANTINED | SUSPENDED | LOST; COMPROMISED;
  TRANSFER_PENDING → ENROLLED (new owner, credentials rotated); DECOMMISSIONING → DECOMMISSIONED (attested wipe)
  → RETIRED.
- Commands are decisions; dangerous ones need a second person; override commands (LAW 14: stop, recall, safe
  state) skip dual control and reach the device in any live state.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

from ucp_kernel import ucb
from ucp_kernel.crypto import ed25519

from ..core.errors import ConflictVersion, GuardFailed, IllegalTransition, InvalidRequest, NotFound, Unauthenticated
from ..core.store import Call, Repository, StateMachine, system_call
from ..core.util import DAY, MINUTE, SECOND, canonical_json, new_uid

PROFILES = ("DP_A", "DP_B", "DP_C", "DP_D")
DEVICE_SM = StateMachine("Device", {
    ("MANUFACTURED", "claim"): "ENROLLED", ("ENROLLED", "provision"): "PROVISIONED", ("PROVISIONED", "activate"): "ACTIVE",
    ("ACTIVE", "quarantine"): "QUARANTINED", ("QUARANTINED", "remediate"): "ACTIVE", ("ACTIVE", "suspend"): "SUSPENDED",
    ("SUSPENDED", "resume"): "ACTIVE", ("ACTIVE", "lost"): "LOST", ("SUSPENDED", "lost"): "LOST", ("QUARANTINED", "lost"): "LOST",
    ("LOST", "found"): "ACTIVE", ("ACTIVE", "compromise"): "COMPROMISED", ("QUARANTINED", "compromise"): "COMPROMISED",
    ("LOST", "compromise"): "COMPROMISED", ("SUSPENDED", "compromise"): "COMPROMISED",
    ("COMPROMISED", "decommission"): "DECOMMISSIONING", ("ACTIVE", "transfer"): "TRANSFER_PENDING",
    ("TRANSFER_PENDING", "accept"): "ENROLLED", ("TRANSFER_PENDING", "cancel"): "ACTIVE",
    ("ACTIVE", "decommission"): "DECOMMISSIONING", ("SUSPENDED", "decommission"): "DECOMMISSIONING",
    ("QUARANTINED", "decommission"): "DECOMMISSIONING", ("DECOMMISSIONING", "wiped"): "DECOMMISSIONED",
    ("DECOMMISSIONED", "retire"): "RETIRED", ("ACTIVE", "update"): "ACTIVE", ("QUARANTINED", "update"): "QUARANTINED",
    ("ENROLLED", "update"): "ENROLLED", ("PROVISIONED", "update"): "PROVISIONED", ("SUSPENDED", "update"): "SUSPENDED",
    ("LOST", "update"): "LOST", ("TRANSFER_PENDING", "update"): "TRANSFER_PENDING", ("DECOMMISSIONING", "update"): "DECOMMISSIONING"})
COMMAND_SM = StateMachine("DeviceCommand", {("PENDING_APPROVAL", "approve"): "RELEASED", ("PENDING_APPROVAL", "reject"): "REJECTED",
                                            ("RELEASED", "ack"): "EXECUTED", ("RELEASED", "fail"): "FAILED"})
DANGEROUS = {"wipe", "unlock", "disable_safety", "firmware_rollback", "factory_reset"}
OVERRIDE = {"estop", "recall", "safe_state", "suspend_operation"}            # LAW 14 human override
LIVE = ("ENROLLED", "PROVISIONED", "ACTIVE", "QUARANTINED", "SUSPENDED", "LOST", "TRANSFER_PENDING", "COMPROMISED", "DECOMMISSIONING")
NONCE_TTL, REQUEST_SKEW, TELEMETRY_SKEW = 5 * MINUTE, 300 * SECOND, 5 * MINUTE
FRESHNESS = {"DP_A": DAY, "DP_B": DAY, "DP_C": DAY, "DP_D": 1 * 3600 * SECOND}
CREDENTIAL_LIFETIME = {"DP_A": 365 * DAY, "DP_B": 90 * DAY, "DP_C": 365 * DAY, "DP_D": 30 * DAY}
DAL_RANK = {f"DAL{i}": i for i in range(5)}


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _verify_json(public_hex: str, signed: dict) -> bool:
    body = {k: v for k, v in signed.items() if k != "signature"}
    try:
        return ed25519.verify(bytes.fromhex(public_hex), _canonical(body), base64.b64decode(signed.get("signature", "")))
    except (ValueError, TypeError):
        return False


class DeviceService:
    def __init__(self, store, identity, kms, decisions, entitlements, clock, tenant_keys, system):
        self.identity, self.kms, self.decisions, self.entitlements = identity, kms, decisions, entitlements
        self.clock, self.tenant_keys, self.system = clock, tenant_keys, system
        self.manufacturers = Repository(store, "manufacturer", clock)
        self.models = Repository(store, "device_model", clock)
        self.devices = Repository(store, "device", clock)
        self.nonces = Repository(store, "attestation_nonce", clock)
        self.results = Repository(store, "attestation_result", clock)
        self.commands = Repository(store, "device_command", clock)
        self.telemetry_observers: list = []        # fn(call, device_doc, metric, value, at): vehicles, robots, drones
        self.attestation_observers: list = []      # fn(call, device_uid, signed_result): OTA health gates

    def _key(self, call: Call, name: str) -> str:
        keys = self.tenant_keys(call.ctx)
        return keys.get(name) or keys["evidence"]

    def _sign(self, call: Call, name: str, obj: dict) -> dict:
        sig = self.kms.sign(call.ctx, self._key(call, name), canonical_json(obj).encode())
        return {**obj, "signature": base64.b64encode(sig).decode(), "signer_key": self.kms.get_public(call.ctx, self._key(call, name)).hex()}

    def verifier_public_key(self, call: Call) -> bytes:
        return self.kms.get_public(call.ctx, self._key(call, "attestation"))

    # ---- manufacturers, models, reference values ------------------------------------------------------------------
    def register_manufacturer(self, call: Call, name: str, anchor_hex: str) -> dict:
        if len(bytes.fromhex(anchor_hex)) != 32:
            raise InvalidRequest("the trust anchor must be a 32-byte Ed25519 public key in hex")
        doc = {"uid": name, "name": name, "anchor": anchor_hex, "state": "ACTIVE"}
        self.manufacturers.create(call, name, doc, "device.manufacturer.registered", {"manufacturer": name})
        try:
            self.entitlements.action(call, "iot:device.command")
        except (NotFound, InvalidRequest):
            self.entitlements.register_action(call, "iot:device.command", ["device"], "MEDIUM", "IRREVERSIBLE")
        return doc

    def register_model(self, call: Call, manufacturer: str, model_code: str, device_class: str, profile: str, end_of_support: int,
                       security_certifications: list[dict] | None = None, safety_critical: bool = False) -> dict:
        self.manufacturers.get(call, manufacturer)
        if profile not in PROFILES:
            raise InvalidRequest(f"capability profile must be one of {PROFILES}")
        if not device_class.isalpha():
            raise InvalidRequest("device_class must be a word such as LOCK, PHONE, SENSOR, GATEWAY, ROBOT, DRONE, VEHICLE")
        key = f"{manufacturer}:{model_code}"
        doc = {"uid": key, "manufacturer": manufacturer, "model_code": model_code, "device_class": device_class.upper(), "profile": profile,
               "end_of_support": end_of_support, "security_certifications": security_certifications or [], "reference_values": {},
               "safety_critical": safety_critical or profile == "DP_D", "state": "ACTIVE"}
        self.models.create(call, key, doc, "device.model.registered", {"model_ref": key, "profile": profile})
        return doc

    def add_reference_values(self, call: Call, manufacturer: str, signed: dict) -> dict:
        m = self.manufacturers.get(call, manufacturer)[0]
        if not _verify_json(m["anchor"], signed):
            raise GuardFailed("reference values are not signed by the manufacturer's trust anchor")
        key = f"{manufacturer}:{signed['model_code']}"
        model, v = self.models.get(call, key)
        model["reference_values"][signed["firmware_version"]] = {"firmware_digest": signed["firmware_digest"], "config_digest": signed["config_digest"]}
        self.models.update(call, key, v, model, "attestation.reference_values_updated", {"model_ref": key, "version": signed["firmware_version"]})
        return model

    # ---- birth identity and ownership ------------------------------------------------------------------------------
    def import_birth(self, call: Call, endorsement: dict) -> dict:
        m = self.manufacturers.get(call, endorsement.get("manufacturer", ""))[0]
        if not _verify_json(m["anchor"], endorsement):
            raise GuardFailed("the endorsement is not signed by the manufacturer's trust anchor")
        model = self.models.get(call, f"{m['name']}:{endorsement['model_code']}")[0]
        sc = system_call(call.ctx, "devices")
        uid = self.identity.create_principal(sc, f"PRN.DEV.{model['device_class']}", f"{model['model_code']} {endorsement['serial']}",
                                             [{"namespace": "SERIAL", "value": endorsement["serial"]}], verified_by="MANUFACTURER_ENDORSEMENT")
        doc = {"uid": uid, "serial": endorsement["serial"].upper(), "model": model["uid"], "manufacturer": m["name"], "profile": model["profile"],
               "device_class": model["device_class"], "safety_critical": model["safety_critical"],
               "birth": {"attestation_key": endorsement["attestation_key"], "endorsement_digest": hashlib.sha256(_canonical(endorsement)).hexdigest()},
               "owner": None, "custodian": None, "gateway": None, "operational": None, "posture": {"status": "UNKNOWN", "dal": "DAL0"},
               "flags": [], "telemetry": {"boot_counter": 0, "seq": 0}, "twin": {}, "last_request_ts": 0, "found": False, "wipe_nonce": None,
               "state": "MANUFACTURED"}
        self.devices.create(call, uid, doc, "device.manufactured_identity.imported", {"device_ref": uid, "model_ref": model["uid"]})
        return doc

    def by_serial(self, call: Call, serial: str) -> dict:
        return self.get(call, self.identity.resolve(call, "SERIAL", serial))

    def get(self, call: Call, uid: str) -> dict:
        return self.devices.get(call, uid)[0]

    def claim(self, call: Call, serial: str, vouchers: list[dict], owner: str | None = None, gateway: str | None = None) -> dict:
        d = self.by_serial(call, serial)
        if "LOST" in d["flags"] or d["state"] == "LOST":
            raise GuardFailed("this device is reported lost or stolen and cannot be claimed")
        if d["state"] != "MANUFACTURED":
            raise GuardFailed("this device is already claimed or retired")
        self._verify_vouchers(call, d, vouchers)
        if gateway:
            g = self.get(call, gateway)
            if g["device_class"] != "GATEWAY":
                raise InvalidRequest("only gateways can vouch for child devices")
        return self._move(call, d["uid"], "claim", "device.enrolled", owner=owner or call.actor, custodian=owner or call.actor, gateway=gateway)

    def _verify_vouchers(self, call: Call, d: dict, vouchers: list[dict]) -> None:
        if not vouchers:
            raise GuardFailed("an ownership voucher chain is required")
        m = self.manufacturers.get(call, d["manufacturer"])[0]
        expected_signer, prev = m["anchor"], None
        for i, v in enumerate(vouchers):
            if v.get("serial", "").upper() != d["serial"]:
                raise GuardFailed("a voucher names a different device")
            if not _verify_json(expected_signer, v):
                raise GuardFailed(f"voucher {i} is not signed by the previous holder")
            if v.get("prev") != (hashlib.sha256(_canonical(prev)).hexdigest() if prev else None):
                raise GuardFailed(f"voucher {i} does not continue the chain")
            prev, expected_signer = v, v.get("to_key")
            if v.get("to_tenant"):
                if i != len(vouchers) - 1:
                    raise GuardFailed("the chain continues after it was handed to an owner")
                if v["to_tenant"] != call.ctx.tenant:
                    raise GuardFailed("the voucher chain ends at a different owner")
                return
            if not expected_signer:
                raise GuardFailed("a voucher hands the device to nobody")
        raise GuardFailed("the voucher chain does not end at this organization")

    def _move(self, call: Call, uid: str, event: str, event_type: str, **changes) -> dict:
        return self.devices.transition(call, uid, DEVICE_SM, event, event_type, mutate=lambda d: d.update(changes),
                                       payload={"device_ref": uid, "event": event}, evidence={"evidence_class": "DEVICE", "subject_refs": [uid]})

    # ---- attestation ---------------------------------------------------------------------------------------------
    def challenge(self, call: Call, uid: str) -> str:
        self.get(call, uid)
        nonce = os.urandom(32).hex()
        self.nonces.create(system_call(call.ctx, "attestation"), nonce, {"device": uid, "expires_at": self.clock.now() + NONCE_TTL, "state": "ISSUED"},
                           "attestation.nonce.issued", {"device_ref": uid})
        return nonce

    def attest(self, call: Call, uid: str, evidence: bytes) -> dict:
        """Appraises evidence and records a signed AttestationResult; drives quarantine and activation."""
        d = self.get(call, uid)
        now = self.clock.now()
        try:
            raw = ucb.decode(evidence)
            fmt, nonce = raw[5], raw[4].hex()
        except (ucb.NonCanonical, KeyError, TypeError, AttributeError):
            raise InvalidRequest("malformed attestation evidence") from None
        delegated = fmt == "GATEWAY-DELEGATED"
        if delegated:
            if not d["gateway"]:
                raise GuardFailed("this device has no gateway to attest for it")
            g = self.get(call, d["gateway"])
            gres = g["posture"]
            if gres["status"] != "PASS" or now > gres.get("expires_at", 0) or DAL_RANK[gres["dal"]] < 3:
                raise GuardFailed("the gateway itself lacks a fresh DAL3 attestation")
            signer = g["birth"]["attestation_key"]
        else:
            signer = d["birth"]["attestation_key"]
        failed, ok = [], []
        v = ucb.verify_artifact(evidence, bytes.fromhex(signer), now)
        if not v.ok:
            failed.append("signature")
        else:
            ok.append("signature_chain")
        sc = system_call(call.ctx, "attestation")
        try:
            n, nv = self.nonces.get(sc, nonce)
            if n["device"] != uid or n["state"] != "ISSUED" or now > n["expires_at"]:
                raise NotFound("stale")
            n["state"] = "USED"
            self.nonces.update(sc, nonce, nv, n, "attestation.nonce.used", {"device_ref": uid})
            ok.append("freshness")
        except (NotFound, ConflictVersion):
            failed.append("freshness")
        if raw.get(3) != uid:
            failed.append("attester_identity")
        model = self.models.get(call, d["model"])[0]
        claims = raw.get(7, {})
        version = None
        if v.ok:
            (ok if claims.get(2) is True else failed).append("secure_boot")
            (ok if claims.get(3) is False else failed).append("debug_disabled")
            fw, cfg = claims[1].data.hex(), claims[4].data.hex()
            version = next((ver for ver, rv in model["reference_values"].items() if rv["firmware_digest"] == fw), None)
            (ok if version else failed).append("firmware_reference_value")
            (ok if version and model["reference_values"][version]["config_digest"] == cfg else failed).append("configuration")
        supported = now < model["end_of_support"]
        (ok if supported else failed).append("supported")
        critical = [c for c in failed if c != "supported"]
        status = "FAIL" if critical else ("PARTIAL" if failed else "PASS")
        dal = "DAL2"
        if status == "PASS":
            certified = any(c.get("valid_until", 0) > now for c in model["security_certifications"])
            dal = "DAL4" if certified else "DAL3"
            if delegated:
                dal = f"DAL{min(DAL_RANK[g['posture']['dal']], 2)}"
        if not supported:
            dal = f"DAL{min(DAL_RANK[dal], 2)}"
        result = {"uid": new_uid("attestation", call.ctx.sovereign, call.ctx.tenant, now), "target": uid, "attestation_type": "DEVICE",
                  "status": status, "claims_ok": ok, "claims_failed": failed, "assurance": dal, "firmware_version": version,
                  "reference_values_version": version or "-", "nonce_digest": hashlib.sha256(bytes.fromhex(nonce)).hexdigest() if nonce else None,
                  "bound_key_digest": raw[64].data.hex() if 64 in raw and hasattr(raw[64], "data") else None,
                  "expires_at": now + FRESHNESS[d["profile"]], "issued_at": now}
        signed = self._sign(call, "attestation", result)
        self.results.create(sc, result["uid"], {**signed, "state": "FINAL"}, f"attestation.{'verified' if status == 'PASS' else 'failed'}",
                            {"target_ref": uid, "status": status, "dal": dal}, evidence={"evidence_class": "ATTESTATION", "subject_refs": [uid]})
        posture = {"status": status, "dal": dal, "last_result": result["uid"], "firmware_version": version, "evaluated_at": now,
                   "expires_at": result["expires_at"]}
        state = d["state"]
        if status == "PASS" and state == "PROVISIONED":
            self._move(call, uid, "activate", "device.activated", posture=posture)
            self._principal(call, uid, "ACTIVE")
        elif status == "PASS" and state == "QUARANTINED":
            self._move(call, uid, "remediate", "device.remediated", posture=posture)
            self._principal(call, uid, "ACTIVE")
        elif status == "PASS" and state == "LOST" and d["found"]:
            self._move(call, uid, "found", "device.found", posture=posture, found=False, flags=[f for f in d["flags"] if f != "LOST"])
            self._principal(call, uid, "ACTIVE")
        elif status == "FAIL" and state == "ACTIVE":
            self._move(call, uid, "quarantine", "device.quarantined", posture=posture)
            self._principal(call, uid, "SUSPENDED")
        else:
            self._move(call, uid, "update", "device.posture.changed", posture=posture)
        for fn in self.attestation_observers:
            fn(call, uid, signed)
        return signed

    def _principal(self, call: Call, uid: str, target: str) -> None:
        sc = system_call(call.ctx, "devices")
        p = self.identity.get(sc, uid)
        if target == "ACTIVE":
            if p["state"] == "PENDING":
                d = self.get(sc, uid)
                if d["owner"] and d["owner"] not in p["accountable_parties"]:
                    p2, v = self.identity.principals.get(sc, uid)
                    p2["accountable_parties"] = [d["owner"]]
                    self.identity.principals.update(sc, uid, v, p2, "identity.accountability.bound", {"accountable_ref": d["owner"]})
                self.identity.activate(sc, uid)
            elif p["state"] == "SUSPENDED":
                self.identity.reactivate(sc, uid, "DEVICE_TRUSTED_AGAIN")
        elif target == "SUSPENDED" and p["state"] == "ACTIVE":
            self.identity.suspend(sc, uid, "DEVICE_NOT_TRUSTED")
        elif target == "DEACTIVATED" and p["state"] in ("ACTIVE", "SUSPENDED", "LOCKED"):
            self.identity.deactivate(sc, uid, "DEVICE_RETIRED")

    def latest_result(self, call: Call, uid: str) -> dict | None:
        d = self.get(call, uid)
        ref = d["posture"].get("last_result")
        return self.results.get(system_call(call.ctx, "attestation"), ref)[0] if ref else None

    def verify_result(self, call: Call, result: dict) -> bool:
        body = {k: v for k, v in result.items() if k not in ("signature", "signer_key", "state")}
        try:
            return ed25519.verify(self.verifier_public_key(call), canonical_json(body).encode(), base64.b64decode(result["signature"]))
        except (KeyError, ValueError, TypeError):
            return False

    def fresh_dal(self, call: Call, uid: str) -> str:
        d = self.get(call, uid)
        p = d["posture"]
        if d["state"] != "ACTIVE" or p.get("status") != "PASS" or self.clock.now() > p.get("expires_at", 0):
            return "DAL0"
        return p["dal"]

    # ---- operational credentials and device authentication ----------------------------------------------------------
    def issue_credential(self, call: Call, uid: str, key_request: bytes) -> dict:
        d = self.get(call, uid)
        if d["state"] not in ("ENROLLED", "ACTIVE", "QUARANTINED"):
            raise IllegalTransition(f"device is {d['state']}")
        try:
            raw = ucb.decode(key_request)
            pub = raw[4].data
        except (ucb.NonCanonical, KeyError, AttributeError):
            raise InvalidRequest("malformed key request") from None
        if not ucb.verify_artifact(key_request, pub, self.clock.now()).ok:
            raise GuardFailed("the key request is not signed by the requested key (no proof of possession)")
        res = self.latest_result(call, uid)
        if not res or res["status"] != "PASS" or self.clock.now() > res["expires_at"]:
            raise GuardFailed("operational credentials need a fresh passing attestation")
        if res.get("bound_key_digest") != hashlib.sha256(pub).hexdigest() or raw.get(6) != res["uid"]:
            raise GuardFailed("the requested key was not bound into the device's attestation")
        now = self.clock.now()
        cred = self._sign(call, "devices", {"device": uid, "public_key": pub.hex(), "profile": d["profile"], "issued_at": now,
                                            "not_after": now + CREDENTIAL_LIFETIME[d["profile"]]})
        if d["state"] == "ENROLLED":
            self._move(call, uid, "provision", "device.provisioned", operational=cred)
        else:
            self._move(call, uid, "update", "device.credentials.rotated", operational=cred)
        return cred

    def authenticate(self, ctx, header: str, method: str, path: str, body: bytes) -> str:
        """Verifies a device-signed request: `Device <uid> <ts_ns> <signature>` over method, path, timestamp and body digest."""
        sc = system_call(ctx, "devices")
        try:
            _, uid, ts, sig = header.split(" ", 3)
            ts = int(ts)
            d = self.get(sc, uid)
        except (ValueError, NotFound):
            raise Unauthenticated("invalid device credentials") from None
        cred = d["operational"]
        now = self.clock.now()
        if not cred or now > cred["not_after"] or d["state"] in ("COMPROMISED", "DECOMMISSIONED", "RETIRED", "LOST"):
            raise Unauthenticated("device credentials are not valid")
        if abs(now - ts) > REQUEST_SKEW or ts <= d["last_request_ts"]:
            raise Unauthenticated("stale or replayed device request")
        msg = f"{method}\n{path}\n{ts}\n{hashlib.sha256(body).hexdigest()}".encode()
        try:
            good = ed25519.verify(bytes.fromhex(cred["public_key"]), msg, base64.b64decode(sig))
        except (ValueError, TypeError):
            good = False
        if not good:
            raise Unauthenticated("invalid device credentials")
        self._move(sc, uid, "update", "device.request.authenticated", last_request_ts=ts)
        return uid

    # ---- telemetry ---------------------------------------------------------------------------------------------------
    def telemetry(self, call: Call, uid: str, batch: bytes) -> dict:
        d = self.get(call, uid)
        v = ucb.verify_artifact(batch, bytes.fromhex(d["operational"]["public_key"]), self.clock.now())
        if not v.ok or v.fields[3] != uid:
            raise GuardFailed("telemetry is not signed by this device's operational key")
        f, now = v.fields, self.clock.now()
        boot, last = f[5], d["telemetry"]
        if boot < last["boot_counter"]:
            raise GuardFailed("boot counter went backwards (replay or reset)")
        seq = last["seq"] if boot == last["boot_counter"] else 0
        twin, accepted, rejected = dict(d["twin"]), 0, []
        for rec in f[4]:
            if rec[1] <= seq or abs(rec[2].ns - now) > TELEMETRY_SKEW:
                rejected.append(rec[1])
                continue
            seq = rec[1]
            value = str(rec[4])
            twin[rec[3]] = {"value": value, "at": rec[2].ns}
            accepted += 1
            for fn in self.telemetry_observers:
                fn(call, d, rec[3], rec[4], rec[2].ns)
        self._move(call, uid, "update", "device.telemetry.received", twin=twin, telemetry={"boot_counter": boot, "seq": seq})
        if twin.get("tamper", {}).get("value") in ("1", "1.0") and d["state"] == "ACTIVE":
            self._move(call, uid, "quarantine", "device.quarantined", posture={**d["posture"], "status": "TAMPER"})
            self._principal(call, uid, "SUSPENDED")
        return {"accepted": accepted, "rejected": rejected}

    # ---- lifecycle -------------------------------------------------------------------------------------------------------
    @staticmethod
    def _owner_or_admin(call: Call, d: dict, admin: bool) -> None:
        """admin=True only after the API authorized ucp:device.manage for the caller."""
        if not admin and call.actor not in (d["owner"], d["custodian"]) and not call.actor.startswith("urn:ucp:system:"):
            raise GuardFailed("only the device's owner or custodian can do this")

    def report_lost(self, call: Call, uid: str, admin: bool = False) -> dict:
        d = self.get(call, uid)
        self._owner_or_admin(call, d, admin)
        out = self._move(call, uid, "lost", "device.reported_lost", flags=sorted(set(d["flags"]) | {"LOST"}))
        self._principal(call, uid, "SUSPENDED")
        return out

    def mark_found(self, call: Call, uid: str, admin: bool = False) -> dict:
        d = self.get(call, uid)
        self._owner_or_admin(call, d, admin)
        if d["state"] != "LOST":
            raise IllegalTransition("the device is not reported lost")
        return self._move(call, uid, "update", "device.found_pending_attestation", found=True)

    def compromise(self, call: Call, uid: str, reason: str) -> dict:
        out = self._move(call, uid, "compromise", "device.compromised", operational=None, compromise_reason=reason)
        self._principal(call, uid, "SUSPENDED")
        return out

    def transfer(self, call: Call, uid: str, new_owner: str, admin: bool = False) -> dict:
        d = self.get(call, uid)
        self._owner_or_admin(call, d, admin)
        self.identity.get(call, new_owner)
        return self._move(call, uid, "transfer", "device.ownership.transfer_requested", transfer_to=new_owner)

    def accept_transfer(self, call: Call, uid: str) -> dict:
        d = self.get(call, uid)
        if call.actor != d.get("transfer_to"):
            raise GuardFailed("only the named new owner can accept the transfer")
        out = self._move(call, uid, "accept", "device.ownership.transferred", owner=call.actor, custodian=call.actor, transfer_to=None,
                         operational=None, twin={}, posture={"status": "UNKNOWN", "dal": "DAL0"})
        self._principal(call, uid, "SUSPENDED")       # keys and shares granted under the previous owner end here
        return out

    def decommission(self, call: Call, uid: str, admin: bool = False) -> dict:
        d = self.get(call, uid)
        self._owner_or_admin(call, d, admin)
        return self._move(call, uid, "decommission", "device.decommissioning", wipe_nonce=os.urandom(16).hex(), operational=None)

    def wiped(self, call: Call, uid: str, evidence: dict) -> dict:
        d = self.get(call, uid)
        if evidence.get("device") != uid or evidence.get("event") != "WIPED" or evidence.get("nonce") != d["wipe_nonce"] \
                or not _verify_json(d["birth"]["attestation_key"], evidence):
            raise GuardFailed("wipe evidence must be signed by the device's attestation key and answer the decommission nonce")
        self._move(call, uid, "wiped", "device.decommissioned")
        out = self._move(call, uid, "retire", "device.retired")
        self._principal(call, uid, "DEACTIVATED")
        return out

    # ---- commands ---------------------------------------------------------------------------------------------------------
    def command(self, call: Call, uid: str, command: str, parameters: dict | None = None) -> dict:
        d = self.get(call, uid)
        if d["state"] in ("DECOMMISSIONED", "RETIRED", "MANUFACTURED"):
            raise GuardFailed(f"device is {d['state']}")
        override = command in OVERRIDE
        if d["state"] != "ACTIVE" and not override:
            raise GuardFailed(f"device is {d['state']}; only override commands ({sorted(OVERRIDE)}) reach it now")
        decision = self.decisions.decide(Call(ctx=call.ctx, actor=self.system(call.ctx)["pep_principal"]), {
            "subject": call.actor, "action": "iot:device.command", "context": {"channel": "API"},
            "resource": {"type": "device", "uid": uid, "scope": self.system(call.ctx)["root_scope"], "classification": "RESTRICTED",
                         "name": command}})
        platform_safety = override and call.actor.startswith("urn:ucp:system:")      # envelope breach, recall automation
        if decision["outcome"] not in ("PERMIT", "PERMIT_WITH_OBLIGATIONS") and call.actor not in (d["owner"], d["custodian"]) \
                and not platform_safety:
            raise GuardFailed("not authorized to command this device: " + "; ".join(decision["explanation"]["reasons"]))
        now = self.clock.now()
        cid = new_uid("device_command", call.ctx.sovereign, call.ctx.tenant, now)
        state = "PENDING_APPROVAL" if command in DANGEROUS else "RELEASED"
        doc = {"uid": cid, "device": uid, "command": command, "parameters": parameters or {}, "requested_by": call.actor, "override": override,
               "approved_by": None, "state": state, "requested_at": now, "decision": decision["decision_id"]}
        if state == "RELEASED":
            doc["signed"] = self._sign(call, "devices", {"uid": cid, "device": uid, "command": command, "parameters": parameters or {}, "at": now})
        self.commands.create(call, cid, doc, "iot.command.authorized" if state == "RELEASED" else "iot.command.requested",
                             {"command_ref": cid, "device_ref": uid, "command": command, "override": override},
                             evidence={"evidence_class": "DEVICE", "subject_refs": [uid, cid]})
        return doc

    def approve_command(self, call: Call, cid: str) -> dict:
        c = self.commands.get(call, cid)[0]
        if call.actor == c["requested_by"]:
            raise GuardFailed("dangerous commands need a second person (dual control)")
        d = self.get(call, c["device"])
        decision = self.decisions.decide(Call(ctx=call.ctx, actor=self.system(call.ctx)["pep_principal"]), {
            "subject": call.actor, "action": "iot:device.command", "context": {"channel": "API"},
            "resource": {"type": "device", "uid": d["uid"], "scope": self.system(call.ctx)["root_scope"], "classification": "RESTRICTED",
                         "name": c["command"]}})
        if decision["outcome"] not in ("PERMIT", "PERMIT_WITH_OBLIGATIONS") and call.actor not in (d["owner"], d["custodian"]):
            raise GuardFailed("the second person must also be allowed to command this device")
        signed = self._sign(call, "devices", {"uid": cid, "device": c["device"], "command": c["command"], "parameters": c["parameters"],
                                              "at": self.clock.now()})
        return self.commands.transition(call, cid, COMMAND_SM, "approve", "iot.command.authorized",
                                        mutate=lambda d: d.update(approved_by=call.actor, signed=signed), payload={"command_ref": cid})

    def pending_commands(self, call: Call, uid: str) -> list[dict]:
        return [c["signed"] for c in (self.commands.get(call, x)[0] for x in self.commands.find(call, "device", uid)) if c["state"] == "RELEASED"]

    def ack_command(self, call: Call, uid: str, ack: dict) -> dict:
        d = self.get(call, uid)
        c = self.commands.get(call, ack.get("command", ""))[0]
        if c["device"] != uid or ack.get("device") != uid or not _verify_json(d["operational"]["public_key"], ack):
            raise GuardFailed("the acknowledgement is not signed by this device")
        return self.commands.transition(call, c["uid"], COMMAND_SM, "ack" if ack.get("result") == "OK" else "fail", "iot.command.executed",
                                        mutate=lambda x: x.update(result=ack.get("result")), payload={"command_ref": c["uid"], "result": ack.get("result")})

    # ---- digital-key integration (§21.10 device integrity) -------------------------------------------------------------
    def attestation_for_key(self, call: Call, holder: str, device_id: str | None, public_key_hex: str, attestation: dict | None):
        """Used by digital keys for L3+: the holder's device must be theirs, attest now (DAL3+) and bind the holder key."""
        if not attestation or not device_id:
            return False, "attestation from the holder's registered device is required"
        try:
            d = self.get(call, device_id)
        except NotFound:
            return False, "unknown device"
        if holder not in (d["owner"], d["custodian"]):
            return False, "the device does not belong to the key holder"
        try:
            evidence = base64.b64decode(attestation["evidence"])
        except (KeyError, ValueError, TypeError):
            return False, "attestation evidence missing"
        res = self.attest(call, device_id, evidence)
        if res["status"] != "PASS" or DAL_RANK[res["assurance"]] < 3:
            return False, f"device attestation {res['status']} ({', '.join(res['claims_failed']) or res['assurance']})"
        if res.get("bound_key_digest") != hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest():
            return False, "the key was not bound into the device's attestation"
        return True, "attested"
