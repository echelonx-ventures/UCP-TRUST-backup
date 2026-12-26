"""Devices and IoT end to end: manufacturer trust anchors, signed endorsements and reference values, voucher-chain
claims, zero-touch onboarding with key binding, attestation (freshness, failures, quarantine, DAL, gateways),
signed device requests and telemetry, commands with dual control and LAW 14 overrides, device-attested digital
keys, lifecycle (lost, transfer, decommission with attested wipe), OTA governance, vehicles, robots and drones."""
import base64
import hashlib
import os
import sys
import time
import unittest
from decimal import Decimal

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import DAY, HOUR, ManualClock  # noqa: E402
from ucp.devices.reference_device import Manufacturer, ReferenceDevice, Reseller  # noqa: E402
from ucp.physical.artifacts import holder_response  # noqa: E402
from ucp.physical.edge import EdgeLock  # noqa: E402
from ucp_kernel import ucb  # noqa: E402
from ucp_kernel.crypto import ed25519  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402

B = lambda b: base64.b64encode(b).decode()  # noqa: E731
FW1, FW2, CFG = b"firmware 1.0.0", b"firmware 1.1.0", b"config: debug=off"


class Devices(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock(1_791_115_200_000_000_000)
        cls.c = Container(profile=os.environ.get("UCP_PROFILE", "memory"), data_dir=os.environ.get("UCP_DATA_DIR"), clock=cls.clock,
                          rp_origin=ORIGIN, platform_key="pk", master_key=bytes(range(32)))
        cls.api = Api(cls.c)
        _, cls.t = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"},
            {"email": "cy@acme.test", "display_name": "Cy"}]}, platform="pk", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.pep, cls.hr, cls.secrets = cls.t["clients"]["pep"], cls.t["clients"]["hr"], {}
        cls.mfr = Manufacturer("acme-devices")

    # ---- device-side helpers ----
    def dcall(self, dev, method, path, body=None, expect=None, ts=None):
        raw = __import__("json").dumps(body).encode() if body is not None else b""
        ts = ts or self.clock.now()
        h = {"X-Tenant": self.t["tenant"], "Authorization": dev.sign_request(method, path, raw, ts)}
        s, out = self.api.handle(method, path, h, raw, "10.9.9.9")
        if expect is not None:
            self.assertEqual(s, expect, out)
        return s, out

    def onboard(self, token, model, serial, owner=None, gateway=None, fw=FW1, cert=None):
        dev = ReferenceDevice(self.mfr, serial, model, "1.0.0", fw, CFG)
        cl = self.cl
        cl.call("POST", "/v1/devices/import", {"endorsement": dev.endorsement}, token=token, expect=201)
        r = Reseller()
        chain = [self.mfr.voucher(serial, to_key=r.public)]
        chain.append(r.pass_on(chain[0], to_tenant=self.t["tenant"]))
        _, d = cl.call("POST", "/v1/devices/claim", {"serial": serial, "vouchers": chain, "owner": owner, "gateway": gateway}, token=token, expect=200)
        dev.uid = d["uid"]
        if gateway:
            return dev
        _, ch = cl.call("POST", "/v1/device/bootstrap/challenge", {"serial": serial}, expect=200)
        kr = dev.key_request()                                         # generates the operational key
        op_pub = ed25519.public_key(dev.op_secret)
        _, res = cl.call("POST", "/v1/device/bootstrap/attest", {"serial": serial, "evidence": B(dev.evidence(bytes.fromhex(ch["nonce"]), op_pub))},
                         expect=200)
        self.assertEqual(res["status"], "PASS", res)
        kr = ucb.sign_artifact("KEY_REQUEST", {3: dev.uid, 4: ucb.AlgBytes("ED25519", op_pub), 5: "DEVICE_OPERATIONAL", 6: res["uid"]}, dev.op_secret)
        cl.call("POST", "/v1/device/bootstrap/credential", {"serial": serial, "key_request": B(kr)}, expect=200)
        self.attest(dev)
        return dev

    def attest(self, dev, bound=None):
        _, ch = self.dcall(dev, "POST", "/v1/device/challenge", {}, expect=200)
        _, res = self.dcall(dev, "POST", "/v1/device/attest", {"evidence": B(dev.evidence(bytes.fromhex(ch["nonce"]), bound))}, expect=200)
        return res

    def state(self, dev):
        return self.c.devices.get(system_call(self.c.ctx_for(self.t["tenant"]), "t"), dev.uid)["state"]

    def test_devices(self):
        cl = self.cl
        ada, bo, cy = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        self.enroll("bo", bo["enrollment_code"], "another long passphrase")
        self.enroll("cy", cy["enrollment_code"], "copper violin harbor")
        ada_t, bo_t, cy_t = (self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test"),
                             self.admin_session("cy", "cy@acme.test"))
        _, leo = cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": "E-1", "email": "leo@acme.test", "display_name": "Leo",
                                                   "department": "Field"}, client=self.hr, expect=200)
        self.enroll("leo", leo["enrollment_code"], "granite meadow ninety")
        leo_t = self.login("leo", "leo@acme.test")
        future = self.clock.now() + 3650 * DAY

        # ---- manufacturer anchor, models, signed reference values ----
        cl.call("POST", "/v1/manufacturers", {"name": self.mfr.name, "anchor": self.mfr.anchor}, token=ada_t, expect=201)
        for code, cls_, prof, extra in (("LK-1", "LOCK", "DP_B", {}), ("GW-1", "GATEWAY", "DP_A", {}), ("SN-1", "SENSOR", "DP_C", {}),
                                        ("PH-1", "PHONE", "DP_A", {"security_certifications": [{"scheme": "CC", "level": "EAL4", "valid_until": future}]}),
                                        ("RB-1", "ROBOT", "DP_D", {}), ("DR-1", "DRONE", "DP_D", {}), ("CAR-1", "VEHICLE", "DP_A", {})):
            cl.call("POST", "/v1/device-models", {"manufacturer": self.mfr.name, "model_code": code, "device_class": cls_, "profile": prof,
                                                  "end_of_support": future, **extra}, token=ada_t, expect=201)
            cl.call("POST", f"/v1/manufacturers/{self.mfr.name}/reference-values",
                    {"reference_values": self.mfr.reference_values(code, "1.0.0", FW1, CFG)}, token=ada_t, expect=200)
        forged = Manufacturer("impostor").reference_values("LK-1", "9.9.9", b"evil", CFG)
        forged["firmware_version"] = "9.9.9"
        cl.call("POST", f"/v1/manufacturers/{self.mfr.name}/reference-values", {"reference_values": forged}, token=ada_t, expect=409)

        # ---- birth identity and voucher claims ----
        fake = ReferenceDevice(Manufacturer("impostor"), "X-1", "LK-1", "1.0.0", FW1, CFG)
        fake.endorsement["manufacturer"] = self.mfr.name
        cl.call("POST", "/v1/devices/import", {"endorsement": fake.endorsement}, token=ada_t, expect=409)          # not endorsed by the anchor
        lock = ReferenceDevice(self.mfr, "L-001", "LK-1", "1.0.0", FW1, CFG)
        cl.call("POST", "/v1/devices/import", {"endorsement": lock.endorsement}, token=ada_t, expect=201)
        r = Reseller()
        v0 = self.mfr.voucher("L-001", to_key=r.public)
        cl.call("POST", "/v1/devices/claim", {"serial": "L-001", "vouchers": [v0, r.pass_on(v0, to_tenant="someone-else")]}, token=ada_t, expect=409)
        cl.call("POST", "/v1/devices/claim", {"serial": "L-001", "vouchers": [v0, Reseller().pass_on(v0, to_tenant=self.t["tenant"])]},
                token=ada_t, expect=409)                                                                        # signed by a stranger
        _, d = cl.call("POST", "/v1/devices/claim", {"serial": "L-001", "vouchers": [v0, r.pass_on(v0, to_tenant=self.t["tenant"])]},
                       token=ada_t, expect=200)
        lock.uid = d["uid"]
        cl.call("POST", "/v1/devices/claim", {"serial": "L-001", "vouchers": [v0, r.pass_on(v0, to_tenant=self.t["tenant"])]},
                token=ada_t, expect=409)                                                                        # already claimed

        # ---- zero-touch onboarding: the operational key must be bound into a passing attestation ----
        _, ch = cl.call("POST", "/v1/device/bootstrap/challenge", {"serial": "L-001"}, expect=200)
        kr = lock.key_request()
        op_pub = ed25519.public_key(lock.op_secret)
        _, res = cl.call("POST", "/v1/device/bootstrap/attest", {"serial": "L-001", "evidence": B(lock.evidence(bytes.fromhex(ch["nonce"])))}, expect=200)
        self.assertEqual((res["status"], res["assurance"]), ("PASS", "DAL3"))
        cl.call("POST", "/v1/device/bootstrap/credential", {"serial": "L-001", "key_request": B(kr)}, expect=409)          # key not bound
        _, res = cl.call("POST", "/v1/device/bootstrap/attest", {"serial": "L-001", "evidence": B(lock.evidence(bytes.fromhex(ch["nonce"]), op_pub))},
                         expect=200)
        self.assertIn("freshness", res["claims_failed"])                                                                  # nonce reused
        _, ch = cl.call("POST", "/v1/device/bootstrap/challenge", {"serial": "L-001"}, expect=200)
        _, res = cl.call("POST", "/v1/device/bootstrap/attest", {"serial": "L-001", "evidence": B(lock.evidence(bytes.fromhex(ch["nonce"]), op_pub))},
                         expect=200)
        kr = ucb.sign_artifact("KEY_REQUEST", {3: lock.uid, 4: ucb.AlgBytes("ED25519", op_pub), 5: "DEVICE_OPERATIONAL", 6: res["uid"]}, lock.op_secret)
        cl.call("POST", "/v1/device/bootstrap/credential", {"serial": "L-001", "key_request": B(kr)}, expect=200)
        self.assertEqual(self.state(lock), "PROVISIONED")
        res = self.attest(lock)
        self.assertEqual(self.state(lock), "ACTIVE")
        self.assertTrue(self.c.devices.verify_result(system_call(self.c.ctx_for(self.t["tenant"]), "t"), res))     # signed result
        ts = self.clock.now()
        self.dcall(lock, "POST", "/v1/device/challenge", {}, expect=200, ts=ts)
        self.dcall(lock, "POST", "/v1/device/challenge", {}, expect=401, ts=ts)                                    # replayed request

        # ---- posture: failures quarantine, remediation restores; telemetry is signed and ordered ----
        lock.debug_enabled = True
        res = self.attest(lock)
        self.assertEqual((res["status"], self.state(lock)), ("FAIL", "QUARANTINED"))
        lock.debug_enabled = False
        self.attest(lock)
        self.assertEqual(self.state(lock), "ACTIVE")
        batch = lock.telemetry(self.clock.now(), {"battery_pct": Decimal("87"), "temperature_c": Decimal("21.5")})
        self.assertEqual(self.dcall(lock, "POST", "/v1/device/telemetry", {"batch": B(batch)}, expect=200)[1]["accepted"], 2)
        self.assertEqual(self.dcall(lock, "POST", "/v1/device/telemetry", {"batch": B(batch)}, expect=200)[1]["accepted"], 0)   # replay
        self.dcall(lock, "POST", "/v1/device/telemetry", {"batch": B(lock.telemetry(self.clock.now(), {"tamper": Decimal("1")}))}, expect=200)
        self.assertEqual(self.state(lock), "QUARANTINED")

        # ---- commands: authorization, dual control, LAW 14 overrides ----
        cl.call("POST", f"/v1/devices/{lock.uid}/commands", {"command": "reboot"}, token=ada_t, expect=409)               # not while quarantined
        _, es = cl.call("POST", f"/v1/devices/{lock.uid}/commands", {"command": "estop"}, token=ada_t, expect=201)       # override reaches it
        _, pending = self.dcall(lock, "GET", "/v1/device/commands", expect=200)
        self.assertEqual([x["command"] for x in pending["commands"]], ["estop"])
        self.dcall(lock, "POST", "/v1/device/commands/ack", {"ack": lock.ack(pending["commands"][0], "OK")}, expect=200)
        self.attest(lock)                                                                                                 # tamper cleared on re-attest
        cl.call("POST", f"/v1/devices/{lock.uid}/commands", {"command": "reboot"}, token=leo_t, expect=409)               # Leo has no authority
        _, wipe = cl.call("POST", f"/v1/devices/{lock.uid}/commands", {"command": "wipe"}, token=ada_t, expect=201)
        self.assertEqual(wipe["state"], "PENDING_APPROVAL")
        cl.call("POST", f"/v1/device-commands/{wipe['uid']}/approve", token=ada_t, expect=409)                           # dual control
        cl.call("POST", "/v1/roles", {"name": "device-operator", "permissions": [{"effect": "ALLOW", "actions": ["iot:device.command"],
                                      "resource_types": ["device"]}], "risk_rating": "MEDIUM", "owner": ada["principal"], "requestable": False},
                token=ada_t, expect=201)
        cl.call("POST", "/v1/role-assignments", {"principal": bo["principal"], "role": "device-operator", "scope": self.t["root_scope"],
                                                 "justification": "fleet ops"}, token=ada_t, expect=201)
        _, ok = cl.call("POST", f"/v1/device-commands/{wipe['uid']}/approve", token=bo_t, expect=200)
        self.assertEqual(ok["state"], "RELEASED")

        # ---- gateways attest constrained children; a child's DAL never exceeds its gateway's ----
        gw = self.onboard(ada_t, "GW-1", "G-001")
        sensor = self.onboard(ada_t, "SN-1", "S-001", gateway=gw.uid)
        _, ch = cl.call("POST", "/v1/device/bootstrap/challenge", {"serial": "S-001"}, expect=200)
        _, res = cl.call("POST", "/v1/device/bootstrap/attest", {"serial": "S-001", "evidence": B(gw.child_evidence(sensor, bytes.fromhex(ch["nonce"])))},
                         expect=200)
        self.assertEqual((res["status"], res["assurance"]), ("PASS", "DAL2"))

        # ---- device-attested digital keys (L3+): the holder's own phone, attesting now, binding the key ----
        phone = self.onboard(ada_t, "PH-1", "P-001", owner=leo["principal"])
        self.assertEqual(self.c.devices.fresh_dal(system_call(self.c.ctx_for(self.t["tenant"]), "t"), phone.uid), "DAL4")    # certified module
        _, site = cl.call("POST", "/v1/sites", {"name": "Plant", "timezone": "UTC", "jurisdiction": "EU-GDPR"}, token=ada_t, expect=201)
        sp = lambda parent, name, lvl: cl.call("POST", f"/v1/sites/{site['uid']}/spaces", {"parent": parent, "node_type": "ZONE", "name": name,  # noqa: E731
                                                                                           "security_level": lvl}, token=ada_t, expect=201)[1]
        hallz, lab = sp(site["uid"], "Hall", 1), sp(site["uid"], "Lab", 3)
        lock_secret = os.urandom(32)
        _, door = cl.call("POST", f"/v1/sites/{site['uid']}/portals", {"name": "Lab", "from_zone": site["outside_zone"], "to_zone": lab["uid"],
                                                                        "portal_type": "DOOR", "egress_mode": "FREE_EGRESS", "fail_mode": "FAIL_SAFE",
                                                                        "lock_class": "NETWORKED", "lock_public_key": ed25519.public_key(lock_secret).hex(),
                                                                        "on_egress_route": True}, token=ada_t, expect=201)
        cl.call("POST", "/v1/roles", {"name": "lab", "permissions": [{"effect": "ALLOW", "actions": ["pac:portal.open"], "resource_types": ["portal"]}],
                                      "risk_rating": "LOW", "owner": ada["principal"], "requestable": False}, token=ada_t, expect=201)
        cl.call("POST", "/v1/role-assignments", {"principal": leo["principal"], "role": "lab", "scope": lab["uid"], "justification": "lab"},
                token=ada_t, expect=201)
        now = self.clock.now()
        _, key = cl.call("POST", "/v1/digital-keys", {"holder": leo["principal"], "targets": [door["uid"]], "not_before": now, "not_after": now + 4 * HOUR},
                         token=ada_t, expect=201)
        holder = os.urandom(32)
        hpub = ed25519.public_key(holder)
        att = lambda dev, bound: {"evidence": B(dev.evidence(bytes.fromhex(self.c.devices.challenge(system_call(self.c.ctx_for(self.t["tenant"]), "t"),  # noqa: E731
                                                                                                                    dev.uid)), bound))}
        cl.call("POST", f"/v1/me/keys/{key['uid']}/bind", {"public_key": hpub.hex(), "device_id": phone.uid, "attestation": att(phone, os.urandom(32))},
                token=leo_t, expect=409)                                                                     # a different key was bound
        cl.call("POST", f"/v1/me/keys/{key['uid']}/bind", {"public_key": hpub.hex(), "device_id": gw.uid, "attestation": att(gw, hpub)},
                token=leo_t, expect=409)                                                                     # not Leo's device
        _, bound = cl.call("POST", f"/v1/me/keys/{key['uid']}/bind", {"public_key": hpub.hex(), "device_id": phone.uid, "attestation": att(phone, hpub)},
                           token=leo_t, expect=200)
        self.assertEqual(bound["state"], "ACTIVE")

        # ---- lifecycle: lost, found, transfer, decommission with attested wipe ----
        cl.call("POST", f"/v1/devices/{gw.uid}/report-lost", token=ada_t, expect=200)
        self.dcall(gw, "POST", "/v1/device/challenge", {}, expect=401)                                    # a lost device cannot act
        cl.call("POST", f"/v1/devices/{gw.uid}/found", token=ada_t, expect=200)
        _, ch = cl.call("POST", "/v1/device/bootstrap/challenge", {"serial": "G-001"}, expect=200)
        cl.call("POST", "/v1/device/bootstrap/attest", {"serial": "G-001", "evidence": B(gw.evidence(bytes.fromhex(ch["nonce"])))}, expect=200)
        self.assertEqual(self.state(gw), "ACTIVE")
        cl.call("POST", f"/v1/devices/{gw.uid}/transfer", {"new_owner": leo["principal"]}, token=ada_t, expect=200)
        cl.call("POST", f"/v1/devices/{gw.uid}/accept-transfer", token=bo_t, expect=409)
        cl.call("POST", f"/v1/devices/{gw.uid}/accept-transfer", token=leo_t, expect=200)
        self.assertEqual(self.state(gw), "ENROLLED")
        self.dcall(gw, "POST", "/v1/device/challenge", {}, expect=401)                                    # old credentials rotated out
        cl.call("POST", f"/v1/devices/{sensor.uid}/decommission", token=ada_t, expect=409)               # not active (no credentials)
        cl.call("POST", f"/v1/devices/{phone.uid}/decommission", token=ada_t, expect=200)
        nonce = self.c.devices.get(system_call(self.c.ctx_for(self.t["tenant"]), "t"), phone.uid)["wipe_nonce"]
        self.assertRaises(Exception, self.c.devices.wiped, system_call(self.c.ctx_for(self.t["tenant"]), "t"), phone.uid, phone.wipe_evidence("wrong"))
        self.c.devices.wiped(system_call(self.c.ctx_for(self.t["tenant"]), "t"), phone.uid, phone.wipe_evidence(nonce))
        self.assertEqual(self.state(phone), "RETIRED")

        # ---- OTA: dual-signed release, two approvers, waves, post-update attestation, anti-rollback, auto-rollback ----
        locks = [lock] + [self.onboard(ada_t, "LK-1", f"L-00{i}") for i in (2, 3, 4)]
        cl.call("POST", f"/v1/manufacturers/{self.mfr.name}/reference-values",
                {"reference_values": self.mfr.reference_values("LK-1", "1.1.0", FW2, CFG)}, token=ada_t, expect=200)
        rel = {"manufacturer": self.mfr.name, "models": [f"{self.mfr.name}:LK-1"], "version": "1.1.0", "artifact_digest": hashlib.sha256(FW2).hexdigest(),
               "size": len(FW2), "vendor_signature": self.mfr.sign_firmware(FW2), "sbom_ref": "sbom-1.1.0", "provenance_ref": "slsa-1.1.0",
               "vulnerability_scan": {"result": "PASS", "critical_count": 0}, "min_rollback_version": "1.1.0"}
        cl.call("POST", "/v1/firmware-releases", {**rel, "vendor_signature": Manufacturer("x").sign_firmware(FW2)}, token=ada_t, expect=409)
        cl.call("POST", "/v1/firmware-releases", {**rel, "vulnerability_scan": {"result": "PASS", "critical_count": 1}}, token=ada_t, expect=409)
        _, release = cl.call("POST", "/v1/firmware-releases", rel, token=ada_t, expect=201)
        cl.call("POST", f"/v1/firmware-releases/{release['uid']}/approve", token=ada_t, expect=409)       # author
        cl.call("POST", f"/v1/firmware-releases/{release['uid']}/approve", token=bo_t, expect=200)
        _, release = cl.call("POST", f"/v1/firmware-releases/{release['uid']}/approve", token=cy_t, expect=200)
        self.assertEqual(release["state"], "APPROVED")
        _, camp = cl.call("POST", "/v1/ota-campaigns", {"release": release["uid"], "model": f"{self.mfr.name}:LK-1", "waves": [50, 100]},
                          token=bo_t, expect=201)
        cl.call("POST", f"/v1/ota-campaigns/{camp['uid']}/approve", token=ada_t, expect=409)
        cl.call("POST", f"/v1/ota-campaigns/{camp['uid']}/approve", token=bo_t, expect=200)
        cl.call("POST", f"/v1/ota-campaigns/{camp['uid']}/approve", token=cy_t, expect=200)
        cl.call("POST", f"/v1/ota-campaigns/{camp['uid']}/start", token=bo_t, expect=200)
        ctx = system_call(self.c.ctx_for(self.t["tenant"]), "t")
        keys = (self.c.firmware.platform_campaign_public_key(ctx), bytes.fromhex(self.mfr.anchor), self.c.firmware.tenant_release_public_key(ctx))
        updated = []
        for dev in locks:
            _, up = self.dcall(dev, "GET", "/v1/device/updates", expect=200)
            for m in up["manifests"]:
                manifest = base64.b64decode(m)
                self.assertEqual(dev.install(manifest, FW2, *keys, version="0.9.0"), "REJECTED: rollback below the minimum version")
                tampered = ucb.decode(manifest)
                tampered[10] = ucb.AlgBytes("ED25519", b"\x00" * 64)
                self.assertIn("REJECTED", dev.install(ucb.encode(tampered), FW2, *keys, version="1.1.0"))
                self.assertEqual(dev.install(manifest, FW2, *keys, version="1.1.0"), "INSTALLED")
                self.dcall(dev, "POST", "/v1/device/updates/report", {"campaign": camp["uid"], "result": "INSTALLED"}, expect=200)
                updated.append(dev)
        self.assertEqual(len(updated), 2)                                                                   # wave 1 = 50 %
        self.assertEqual(self.c.devices.fresh_dal(ctx, updated[0].uid), "DAL0")                             # not trusted until re-attested
        cl.call("POST", f"/v1/ota-campaigns/{camp['uid']}/advance", token=bo_t, expect=409)
        for dev in updated:
            self.assertEqual(self.attest(dev)["firmware_version"], "1.1.0")
        cl.call("POST", f"/v1/ota-campaigns/{camp['uid']}/advance", token=bo_t, expect=200)
        _, c2 = cl.call("GET", f"/v1/ota-campaigns/{camp['uid']}", token=bo_t, expect=200)
        self.assertEqual(c2["current_wave"], 1)

        # ---- vehicles: driver authorizations backed by keys the car verifies itself ----
        car = self.onboard(ada_t, "CAR-1", "C-001")
        _, veh = cl.call("POST", "/v1/assets", {"kind": "VEHICLE", "name": "Van 7", "device": car.uid, "identifier": "WVWZZZ1JZ3W386752",
                                                "owner": ada["principal"], "envelope": {"max_speed_kmh": 130}}, token=bo_t, expect=201)
        lic = {"number": "D123", "categories": ["B"], "expires_at": now + 5 * DAY}
        cl.call("POST", f"/v1/vehicles/{veh['uid']}/driver-authorizations", {"driver": leo["principal"], "licence": lic, "valid_until": now + 10 * DAY},
                token=bo_t, expect=409)                                                                     # outlasts the licence
        _, da = cl.call("POST", f"/v1/vehicles/{veh['uid']}/driver-authorizations", {"driver": leo["principal"], "licence": lic,
                                                                                      "valid_until": now + 2 * DAY}, token=bo_t, expect=201)
        driver = os.urandom(32)
        _, da = cl.call("POST", f"/v1/me/driver-authorizations/{da['uid']}/bind", {"public_key": ed25519.public_key(driver).hex()}, token=leo_t, expect=200)
        unit = EdgeLock({"uid": veh["uid"], "site": veh["uid"], "lock_class": "NETWORKED", "security_level": 2, "egress_mode": "CONTROLLED",
                         "max_offline_window": DAY}, self.c.mobility.signing_public_key(ctx), os.urandom(32), self.clock, permission="veh:vehicle.drive")
        _, dl = self.dcall(car, "GET", "/v1/device/vehicle-keys?from_seq=0", expect=200)
        self.assertEqual(unit.sync_keys(base64.b64decode(dl["delta"])), "OK")
        vkey = base64.b64decode(da["key"])
        ch = unit.challenge()
        self.assertIn("user verification", unit.present(ch, holder_response(ch, vkey, driver))["reason"])
        ch = unit.challenge()
        self.assertEqual(unit.present(ch, holder_response(ch, vkey, driver, user_verified=True))["outcome"], "GRANT")
        self.dcall(car, "POST", "/v1/device/telemetry", {"batch": B(car.telemetry(self.clock.now(), {"speed_kmh": Decimal("150")}))}, expect=200)
        self.assertEqual(self.c.mobility.asset(ctx, veh["uid"])["violations"][0]["speed_kmh"], 150.0)
        cl.call("POST", f"/v1/driver-authorizations/{da['uid']}/revoke", token=bo_t, expect=200)
        _, dl = self.dcall(car, "GET", f"/v1/device/vehicle-keys?from_seq={unit.list_seq}", expect=200)
        unit.sync_keys(base64.b64decode(dl["delta"]))
        ch = unit.challenge()
        self.assertEqual(unit.present(ch, holder_response(ch, vkey, driver, user_verified=True))["reason"], "key revoked")

        # ---- robots: missions need an assigned, certified operator, a fresh attestation and zones inside the envelope ----
        rob_dev = self.onboard(ada_t, "RB-1", "R-001")
        _, robot = cl.call("POST", "/v1/assets", {"kind": "ROBOT", "name": "Arm 1", "device": rob_dev.uid, "identifier": "ARM-1", "owner": ada["principal"],
                                                  "envelope": {"max_speed": 1.5, "allowed_zones": [hallz["uid"]]},
                                                  "certifications": [{"scheme": "ISO10218", "valid_until": future}]}, token=bo_t, expect=201)
        start, end = self.clock.now(), self.clock.now() + 2 * HOUR
        mission = {"asset": robot["uid"], "objective": "palletize", "zones": [hallz["uid"]], "start": start + 1, "end": end, "abort_conditions": ["battery_pct < 15"]}
        self.c.identity.set_attributes(ctx, leo["principal"], {"robot_operator_certified_until": future, "pilot_certified_until": future}, "TRAINING_SYSTEM")
        cl.call("POST", "/v1/missions", mission, token=leo_t, expect=409)                                  # certified, but not assigned
        cl.call("POST", f"/v1/assets/{robot['uid']}/operators", {"operator": bo["principal"], "valid_until": future}, token=bo_t, expect=200)
        cl.call("POST", "/v1/missions", mission, token=bo_t, expect=409)                                   # assigned, but not certified
        cl.call("POST", f"/v1/assets/{robot['uid']}/operators", {"operator": leo["principal"], "valid_until": future}, token=bo_t, expect=200)
        cl.call("POST", "/v1/missions", {**mission, "zones": [lab["uid"]]}, token=leo_t, expect=409)      # outside the envelope
        self.clock.advance(2 * 3600)
        leo_t, bo_t, ada_t = self.login("leo", "leo@acme.test"), self.admin_session("bo", "bo@acme.test"), self.admin_session("ada", "ada@acme.test")
        cl.call("POST", "/v1/missions", {**mission, "start": self.clock.now() + 60 * 10**9, "end": self.clock.now() + HOUR}, token=leo_t, expect=409)   # stale
        self.attest(rob_dev)
        _, m = cl.call("POST", "/v1/missions", {**mission, "start": self.clock.now() + 60 * 10**9, "end": self.clock.now() + HOUR}, token=leo_t, expect=201)
        self.assertEqual(m["state"], "AUTHORIZED")
        token = base64.b64decode(m["token"])
        self.assertEqual(ucb.verify_artifact(token, self.c.mobility.signing_public_key(ctx), self.clock.now()).code, "NOT_YET_VALID")
        self.assertTrue(ucb.verify_artifact(token, self.c.mobility.signing_public_key(ctx), m["window"]["start"] + 1).ok)   # valid in its window
        self.clock.advance(61)
        cl.call("POST", f"/v1/missions/{m['uid']}/start", token=leo_t, expect=200)
        self.dcall(rob_dev, "POST", "/v1/device/telemetry", {"batch": B(rob_dev.telemetry(self.clock.now(), {"speed": Decimal("2.0")}))}, expect=200)
        self.assertEqual(cl.call("GET", f"/v1/missions/{m['uid']}", token=leo_t, expect=200)[1]["state"], "SUSPENDED")
        _, cmds = self.dcall(rob_dev, "GET", "/v1/device/commands", expect=200)
        self.assertIn("safe_state", [x["command"] for x in cmds["commands"]])                          # commanded to stop
        cl.call("POST", f"/v1/missions/{m['uid']}/resume", token=leo_t, expect=200)
        self.dcall(rob_dev, "POST", "/v1/device/telemetry", {"batch": B(rob_dev.telemetry(self.clock.now(), {"battery_pct": Decimal("10")}))}, expect=200)
        self.assertEqual(cl.call("GET", f"/v1/missions/{m['uid']}", token=leo_t, expect=200)[1]["state"], "ABORTED")

        # ---- drones: controlled airspace waits for the aviation authority; recall is a LAW 14 override ----
        dr_dev = self.onboard(ada_t, "DR-1", "D-001")
        _, drone = cl.call("POST", "/v1/assets", {"kind": "DRONE", "name": "Inspector", "device": dr_dev.uid, "identifier": "RID-0042",
                                                  "owner": ada["principal"], "safe_state": "RETURN_HOME",
                                                  "envelope": {"max_speed": 15, "max_altitude_m": 120, "allowed_zones": [hallz["uid"]]}}, token=bo_t, expect=201)
        cl.call("POST", f"/v1/assets/{drone['uid']}/operators", {"operator": leo["principal"], "valid_until": future}, token=bo_t, expect=200)
        _, auth = cl.call("POST", "/v1/machine-clients", {"legacy": True, "name": "aviation-authority", "actions": ["ucp:airspace.decide"]}, token=ada_t, expect=201)
        _, dm = cl.call("POST", "/v1/missions", {**mission, "asset": drone["uid"], "start": self.clock.now() + 60 * 10**9, "end": self.clock.now() + HOUR,
                                                 "controlled_airspace": True}, token=leo_t, expect=201)
        self.assertEqual(dm["state"], "PENDING_EXTERNAL")
        _, dm = cl.call("POST", f"/v1/missions/{dm['uid']}/airspace", {"decision": "APPROVE", "reference": "LAANC-7781"}, client=auth, expect=200)
        self.assertEqual((dm["state"], dm["airspace_ref"]), ("AUTHORIZED", "LAANC-7781"))
        _, rc = cl.call("POST", f"/v1/assets/{drone['uid']}/recall", {"reason": "weather"}, token=bo_t, expect=200)
        self.assertEqual((rc["aborted"], rc["safe_state"]), ([dm["uid"]], "RETURN_HOME"))
        _, cmds = self.dcall(dr_dev, "GET", "/v1/device/commands", expect=200)
        self.assertEqual([x["command"] for x in cmds["commands"]], ["recall"])

        _, ver = cl.call("GET", "/v1/evidence/verify", token=bo_t, expect=200)
        self.assertTrue(ver["ok"], ver)


if __name__ == "__main__":
    unittest.main(verbosity=2)
