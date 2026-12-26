"""Physical access and digital keys end to end: spatial model with life-safety checks, signed digital keys verified
by reference edge locks (networked and offline), relay/replay/stolen-key defences, threat levels with SoD all-clear
and responder keys, lock evidence upload with gap and tamper detection, L4 user verification, the L5 two-person
rule online, visits with escorts, attenuated sharing with cascade revocation, leaver revocation, presence-based
digital risk, muster."""
import base64
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import ucp  # noqa: E402,F401
from ucp.api.http import Api  # noqa: E402
from ucp.app.container import Container  # noqa: E402
from ucp.core.store import system_call  # noqa: E402
from ucp.core.util import HOUR, ManualClock  # noqa: E402
from ucp.physical.artifacts import holder_response  # noqa: E402
from ucp.physical.edge import EdgeLock  # noqa: E402
from ucp_kernel import ucb  # noqa: E402
from ucp_kernel.crypto import ed25519  # noqa: E402

from tests.harness import ORIGIN, Client, Harness  # noqa: E402

B = lambda b: base64.b64encode(b).decode()  # noqa: E731


class Wallet:
    def __init__(self):
        self.secret = os.urandom(32)
        self.pub = ed25519.public_key(self.secret).hex()
        self.keys = {}

    def respond(self, ch, key_id, uv=False):
        return holder_response(ch, self.keys[key_id], self.secret, uv)


class PhysicalAccess(Harness, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.clock = ManualClock(1_791_115_200_000_000_000)          # a weekday morning (UTC)
        cls.c = Container(profile=os.environ.get("UCP_PROFILE", "memory"), data_dir=os.environ.get("UCP_DATA_DIR"), clock=cls.clock,
                          rp_origin=ORIGIN, platform_key="pk", master_key=bytes(range(32)))
        cls.api = Api(cls.c)
        _, cls.t = Client(cls.api).call("POST", "/v1/platform/tenants", {"name": "Acme", "sovereign": "eu", "admins": [
            {"email": "ada@acme.test", "display_name": "Ada"}, {"email": "bo@acme.test", "display_name": "Bo"}]}, platform="pk", expect=201)
        cls.cl = Client(cls.api, cls.t["tenant"])
        cls.pep, cls.hr, cls.secrets = cls.t["clients"]["pep"], cls.t["clients"]["hr"], {}

    def joiner(self, emp, email, name, dept):
        _, j = self.cl.call("POST", "/v1/hr/events", {"type": "JOINER", "employee_no": emp, "email": email, "display_name": name,
                                                      "department": dept}, client=self.hr, expect=200)
        return j

    def lock(self, portal, anti_passback="NONE"):
        secret = self.lock_secrets[portal["uid"]]
        return EdgeLock(portal, self.site_pub, secret, self.clock, anti_passback)

    def sync(self, lock):
        _, d = self.cl.call("GET", f"/v1/physical/key-list/{self.site}?from_seq={lock.list_seq}", client=self.ctl, expect=200)
        return lock.sync_keys(base64.b64decode(d["delta"])) if d["delta"] else "UP_TO_DATE"

    def online(self, portal, wallet, key_id, uv=False, direction="IN"):
        ch = ucb.sign_artifact_with("ACCESS_CHALLENGE", {3: os.urandom(16), 4: portal["uid"], 5: ucb.Timestamp(self.clock.now()), 6: 1}, None)
        _, out = self.cl.call("POST", "/v1/physical/access", {"portal": portal["uid"], "challenge": B(ch),
                                                              "response": B(wallet.respond(ch, key_id, uv)), "direction": direction},
                              client=self.ctl, expect=200)
        return out

    def issue(self, token, holder, targets, hours=8, expect=201, **extra):
        now = self.clock.now()
        return self.cl.call("POST", "/v1/digital-keys", {"holder": holder, "targets": targets, "not_before": now,
                                                         "not_after": now + hours * HOUR, **extra}, token=token, expect=expect)[1]

    def bind(self, token, key_id, wallet, attestation=None):
        _, k = self.cl.call("POST", f"/v1/me/keys/{key_id}/bind", {"public_key": wallet.pub, "device_id": "phone",
                                                                    **({"attestation": attestation} if attestation else {})}, token=token, expect=200)
        wallet.keys[key_id] = base64.b64decode(k["artifact"])
        return k

    def test_physical_access(self):
        cl = self.cl
        ada, bo = self.t["admins"]
        self.enroll("ada", ada["enrollment_code"], "correct horse battery staple")
        self.enroll("bo", bo["enrollment_code"], "another long passphrase")
        ada_t, bo_t = self.admin_session("ada", "ada@acme.test"), self.admin_session("bo", "bo@acme.test")
        leo, mia, zoe = (self.joiner("E-1", "leo@acme.test", "Leo", "Engineering"), self.joiner("E-2", "mia@acme.test", "Mia", "Security"),
                         self.joiner("E-3", "zoe@acme.test", "Zoe", "Engineering"))
        for who, j, pw in (("leo", leo, "granite meadow ninety"), ("mia", mia, "orchid lantern seventeen"), ("zoe", zoe, "copper violin harbor")):
            self.enroll(who, j["enrollment_code"], pw)
        leo_t, mia_t, zoe_t = self.login("leo", "leo@acme.test"), self.login("mia", "mia@acme.test"), self.login("zoe", "zoe@acme.test")
        _, ctl = cl.call("POST", "/v1/machine-clients", {"legacy": True, "name": "hq-controller", "actions": ["ucp:physical.controller"]}, token=ada_t, expect=201)
        _, panel = cl.call("POST", "/v1/machine-clients", {"legacy": True, "name": "fire-panel", "actions": ["ucp:emergency.declare"]}, token=ada_t, expect=201)
        self.ctl = ctl

        # ---- spatial model and life safety ----
        _, site = cl.call("POST", "/v1/sites", {"name": "HQ", "timezone": "Europe/Berlin", "jurisdiction": "EU-GDPR",
                                                "networks": ["10.1.0.0/16"]}, token=ada_t, expect=201)
        self.site, self.site_pub, outside = site["uid"], bytes.fromhex(site["site_public_key"]), site["outside_zone"]
        sp = lambda parent, t, name, **kw: cl.call("POST", f"/v1/sites/{self.site}/spaces", {"parent": parent, "node_type": t, "name": name, **kw},  # noqa: E731
                                                   token=ada_t, expect=kw.pop("_expect", 201))[1]
        bld = sp(self.site, "BUILDING", "B1")
        fl = sp(bld["uid"], "FLOOR", "F1")
        lobby = sp(fl["uid"], "ZONE", "Lobby", security_level=0)
        office = sp(fl["uid"], "ZONE", "Office", security_level=1)
        lab = sp(office["uid"], "ZONE", "Lab", security_level=3, anti_passback="HARD")
        hall = sp(lab["uid"], "ZONE", "Data hall", security_level=4)
        vault = sp(hall["uid"], "ZONE", "Vault", security_level=5)
        cl.call("POST", f"/v1/sites/{self.site}/spaces", {"parent": lab["uid"], "node_type": "ZONE", "name": "Low", "security_level": 1},
                token=ada_t, expect=409)                                                           # below its parent's level
        self.lock_secrets = {}

        def portal(name, a, b, expect=201, **kw):
            secret = os.urandom(32)
            body = {"name": name, "from_zone": a, "to_zone": b, "portal_type": "DOOR", "egress_mode": "FREE_EGRESS", "fail_mode": "FAIL_SAFE",
                    "lock_class": "NETWORKED", "lock_public_key": ed25519.public_key(secret).hex(), "on_egress_route": True, **kw}
            s, p = cl.call("POST", f"/v1/sites/{self.site}/portals", body, token=ada_t)
            self.assertEqual(s, expect, p)
            if s == 201:
                self.lock_secrets[p["uid"]] = secret
            return p
        portal("bad", lobby["uid"], office["uid"], expect=409, egress_mode="CONTROLLED")             # egress route must be free (LAW 13)
        main = portal("Main entrance", outside, lobby["uid"])
        office_door = portal("Office", lobby["uid"], office["uid"], lock_class="OFFLINE")
        portal("too long", office["uid"], lab["uid"], expect=409, max_offline_window_s=9 * 3600)     # L3 offline window ≤ 8 h
        lab_door = portal("Lab", office["uid"], lab["uid"])
        portal("no uv", lab["uid"], hall["uid"], expect=409)                                         # L4 needs PIN or biometric
        hall_door = portal("Data hall", lab["uid"], hall["uid"], user_verification="PIN")
        portal("offline vault", hall["uid"], vault["uid"], expect=409, user_verification="BIOMETRIC", egress_mode="CONTROLLED",
               fail_mode="FAIL_SECURE", on_egress_route=False)                                       # L5 decides online only
        closet = sp(office["uid"], "ZONE", "Closet", security_level=1)
        cl.call("POST", f"/v1/sites/{self.site}/commission", token=ada_t, expect=409)                 # the closet has no way out
        portal("Closet", office["uid"], closet["uid"])
        vault_door = portal("Vault", hall["uid"], vault["uid"], user_verification="BIOMETRIC", egress_mode="CONTROLLED",
                            fail_mode="FAIL_SECURE", on_egress_route=False, lock_class="ONLINE")
        cl.call("POST", f"/v1/sites/{self.site}/commission", token=ada_t, expect=200)
        _, eg = cl.call("GET", f"/v1/zones/{lab['uid']}/egress-paths", token=ada_t, expect=200)
        self.assertEqual(eg["paths"][0], [lab["uid"], office["uid"], lobby["uid"], outside])

        # ---- roles at zone scopes ----
        perm = lambda acts: [{"effect": "ALLOW", "actions": acts, "resource_types": ["portal"]}]  # noqa: E731
        for name, acts in (("badge", ["pac:portal.open", "pac:escort.provide"]), ("responder", ["pac:emergency.respond"])):
            cl.call("POST", "/v1/roles", {"name": name, "permissions": perm(acts), "risk_rating": "LOW", "owner": bo["principal"],
                                          "requestable": False}, token=ada_t, expect=201)
        assign = lambda who, role, scope: cl.call("POST", "/v1/role-assignments", {"principal": who, "role": role, "scope": scope,  # noqa: E731
                                                                                  "justification": "site access"}, token=ada_t, expect=201)
        for z in (lobby, office):
            assign(leo["principal"], "badge", z["uid"])
            assign(zoe["principal"], "badge", z["uid"])
        assign(leo["principal"], "badge", lab["uid"])                    # the lab; higher-level zones inside it need their own roles
        assign(leo["principal"], "badge", hall["uid"])
        assign(leo["principal"], "badge", vault["uid"])
        assign(mia["principal"], "badge", vault["uid"])
        assign(mia["principal"], "responder", self.site)

        # ---- digital keys: issuance follows policy; offline locks bound validity ----
        self.issue(ada_t, zoe["principal"], [lab_door["uid"]], expect=409)       # Zoe's office badge does not reach the L3 lab inside it
        self.issue(ada_t, leo["principal"], [main["uid"], office_door["uid"]], hours=30, expect=409) # offline door: ≤ 24 h
        k = self.issue(ada_t, leo["principal"], [main["uid"], office_door["uid"]], sharing={"allowed": True, "max_depth": 1, "max_recipients": 1})
        self.assertIn("pac:escort.provide", k["permissions"])
        w_leo = Wallet()
        self.bind(leo_t, k["uid"], w_leo)
        cl.call("POST", f"/v1/me/keys/{k['uid']}/bind", {"public_key": w_leo.pub}, token=zoe_t, expect=409)   # not the holder
        art = ucb.verify_artifact(w_leo.keys[k["uid"]], self.site_pub, self.clock.now())
        self.assertTrue(art.ok)                                                                         # signed by the site key
        self.assertEqual(art.fields[9].data.hex(), w_leo.pub)                                           # bound to Leo's device

        # ---- edge locks ----
        main_lock, office_lock = self.lock(main), self.lock(office_door)
        self.assertEqual(self.sync(main_lock), "OK")
        ch = main_lock.challenge()
        self.assertEqual(main_lock.present(ch, w_leo.respond(ch, k["uid"]))["outcome"], "GRANT")
        self.assertEqual(main_lock.present(ch, w_leo.respond(ch, k["uid"]))["reason"], "challenge unknown, used or expired")   # replay
        thief = Wallet()
        thief.keys[k["uid"]] = w_leo.keys[k["uid"]]                                                     # copied key, different device
        ch = main_lock.challenge()
        self.assertEqual(main_lock.present(ch, thief.respond(ch, k["uid"]))["outcome"], "DENY")
        ch1, ch2 = main_lock.challenge(), main_lock.challenge()
        self.assertIn("different challenge", main_lock.present(ch2, w_leo.respond(ch1, k["uid"]))["reason"])  # relayed response
        ch = office_lock.challenge()                                                                    # offline lock: no list, key carries itself
        self.assertEqual(office_lock.present(ch, w_leo.respond(ch, k["uid"]))["outcome"], "GRANT")
        self.assertEqual(main_lock.present(b"", b"", direction="OUT")["outcome"], "GRANT")               # free egress, no credential

        # ---- lock evidence joins the ledger; gaps and tampering are detected ----
        seg = main_lock.export_segment()
        _, up = cl.call("POST", "/v1/physical/evidence", {"portal": main["uid"], "segment": B(seg)}, client=self.ctl, expect=200)
        self.assertEqual(up["accepted"], 5)                                                     # grant, replay, copied key, relay, egress
        _, up = cl.call("POST", "/v1/physical/evidence", {"portal": main["uid"], "segment": B(seg)}, client=self.ctl, expect=200)
        self.assertIn("gap", up["integrity_alert"])                                                     # replayed segment
        ch = main_lock.challenge()
        main_lock.present(ch, w_leo.respond(ch, k["uid"]))
        m = ucb.decode(main_lock.export_segment())
        m[5][0][5] = "DENY"
        _, up = cl.call("POST", "/v1/physical/evidence", {"portal": main["uid"], "segment": B(ucb.encode(m))}, client=self.ctl, expect=200)
        self.assertIn("signature", up["integrity_alert"])
        self.assertEqual(self.c.physical.occupancy(system_call(self.c.ctx_for(self.t["tenant"]), "t"), lobby["uid"]), 1)

        # ---- presence feeds digital risk: remote sign-in while badged in ----
        order = {"type": "portal", "scope": lobby["uid"], "classification": "INTERNAL"}
        d = self.decide(leo_t, "pac:portal.open", order, context={"ip": "203.0.113.50", "device_id": "laptop-1"})
        recs = {r["details"]["decision_id"]: r["details"] for r in self.c.evidence.query(self.c.ctx_for(self.t["tenant"])) if r["evidence_class"] == "DECISION"}
        self.assertIn("F-PRES-01", recs[d["decision_id"]]["risk"]["factors"])

        # ---- threat levels: lockdown, responders, egress, SoD all-clear, alarm-panel evacuation, muster ----
        rk = self.issue(ada_t, mia["principal"], [main["uid"]], key_type="RESPONDER")
        w_mia = Wallet()
        self.bind(mia_t, rk["uid"], w_mia)
        self.sync(main_lock)
        _, th = cl.call("PUT", f"/v1/threat-levels/{self.site}", {"level": "LOCKDOWN", "reason": "intruder"}, token=ada_t, expect=200)
        self.assertEqual(main_lock.set_threat(base64.b64decode(th["status_artifact"])), "OK")
        ch = main_lock.challenge()
        self.assertIn("responders only", main_lock.present(ch, w_leo.respond(ch, k["uid"]))["reason"])
        ch = main_lock.challenge()
        self.assertEqual(main_lock.present(ch, w_mia.respond(ch, rk["uid"]))["outcome"], "GRANT")
        self.assertEqual(main_lock.present(b"", b"", direction="OUT")["outcome"], "GRANT")               # LAW 13
        _, st = cl.call("GET", f"/v1/threat-levels/{self.site}", client=ctl, expect=200)
        self.assertIn(main["uid"], st["missing_acks"])
        cl.call("POST", f"/v1/threat-levels/{self.site}/ack", {"portal": main["uid"], "seq": th["seq"]}, client=ctl, expect=200)
        cl.call("PUT", f"/v1/threat-levels/{self.site}", {"level": "NORMAL"}, token=ada_t, expect=409)   # declarer cannot all-clear
        _, th = cl.call("PUT", f"/v1/threat-levels/{self.site}", {"level": "NORMAL"}, token=bo_t, expect=200)
        main_lock.set_threat(base64.b64decode(th["status_artifact"]))
        cl.call("GET", f"/v1/muster/{self.site}", token=ada_t, expect=409)                             # only during an evacuation
        _, th = cl.call("PUT", f"/v1/threat-levels/{self.site}", {"level": "EVACUATION"}, client=panel, expect=200)
        _, ms = cl.call("GET", f"/v1/muster/{self.site}", token=ada_t, expect=200)
        self.assertIn(leo["principal"], [u["principal"] for u in ms["unaccounted"]])
        cl.call("PUT", f"/v1/threat-levels/{self.site}", {"level": "NORMAL"}, token=bo_t, expect=200)

        # ---- L3/L4: device attestation to bind; user verification at the reader ----
        lk = self.issue(ada_t, leo["principal"], [lab_door["uid"], hall_door["uid"]])
        cl.call("POST", f"/v1/me/keys/{lk['uid']}/bind", {"public_key": w_leo.pub}, token=leo_t, expect=409)   # no attestation verifier yet
        self.c.digital_keys.attestation_check = lambda call, holder, dev, pk, ev: ((ev or {}).get("ok") is True, "test verifier")
        cl.call("POST", f"/v1/me/keys/{lk['uid']}/bind", {"public_key": w_leo.pub, "attestation": {"ok": False}}, token=leo_t, expect=409)
        self.bind(leo_t, lk["uid"], w_leo, attestation={"ok": True})
        hall_lock = self.lock(hall_door)
        self.sync(hall_lock)
        ch = hall_lock.challenge()
        self.assertIn("user verification", hall_lock.present(ch, w_leo.respond(ch, lk["uid"]))["reason"])
        ch = hall_lock.challenge()
        self.assertEqual(hall_lock.present(ch, w_leo.respond(ch, lk["uid"], uv=True))["outcome"], "GRANT")
        lab_lock = self.lock(lab_door, anti_passback="HARD")
        self.sync(lab_lock)
        ch = lab_lock.challenge()
        self.assertEqual(lab_lock.present(ch, w_leo.respond(ch, lk["uid"]))["outcome"], "GRANT")
        ch = lab_lock.challenge()
        self.assertIn("anti-passback", lab_lock.present(ch, w_leo.respond(ch, lk["uid"]))["reason"])

        # ---- L5: online decision with the two-person rule ----
        vk_leo = self.issue(ada_t, leo["principal"], [vault_door["uid"]])
        vk_mia = self.issue(ada_t, mia["principal"], [vault_door["uid"]])
        self.bind(leo_t, vk_leo["uid"], w_leo, attestation={"ok": True})
        self.bind(mia_t, vk_mia["uid"], w_mia, attestation={"ok": True})
        self.assertIn("user verification", self.online(vault_door, w_leo, vk_leo["uid"])["reason"])
        self.assertEqual(self.online(vault_door, w_leo, vk_leo["uid"], uv=True)["outcome"], "PENDING_SECOND_PERSON")
        self.assertEqual(self.online(vault_door, w_leo, vk_leo["uid"], uv=True)["outcome"], "PENDING_SECOND_PERSON")   # same person twice
        self.assertEqual(self.online(vault_door, w_mia, vk_mia["uid"], uv=True)["outcome"], "GRANT")
        self.assertEqual(self.online(vault_door, w_mia, vk_mia["uid"], uv=True)["outcome"], "PENDING_SECOND_PERSON")
        self.clock.advance(31)
        self.assertEqual(self.online(vault_door, w_leo, vk_leo["uid"], uv=True)["outcome"], "PENDING_SECOND_PERSON")   # window expired

        # ---- visits: host's own access, approval SoD for secure zones, escort at the door ----
        now = self.clock.now()
        visit = lambda tok, zones, expect=201: cl.call("POST", "/v1/visits", {"visitor_name": "Vic", "visitor_email": "vic@guest.test",  # noqa: E731
                                                                                "site": self.site, "start": now, "end": now + 4 * HOUR,
                                                                                "zones": zones}, token=tok, expect=expect)[1]
        visit(zoe_t, [lab["uid"]], expect=409)                                                       # Zoe cannot enter the lab herself
        v = visit(leo_t, [lab["uid"]])
        self.assertEqual((v["state"], v["escort_required"]), ("PRE_REGISTERED", True))
        cl.call("POST", f"/v1/visits/{v['uid']}/approve", token=leo_t, expect=403)                    # host is not reception
        cl.call("POST", f"/v1/visits/{v['uid']}/approve", token=bo_t, expect=200)
        w_vic = Wallet()
        cl.call("POST", f"/v1/visits/{v['uid']}/check-in", {"visitor_public_key": w_vic.pub}, token=bo_t, expect=409)   # ID check needed
        _, ci = cl.call("POST", f"/v1/visits/{v['uid']}/check-in", {"visitor_public_key": w_vic.pub, "id_verified": True,
                                                                         "attestation": {"ok": True}}, token=bo_t, expect=200)
        w_vic.keys[ci["key"]["uid"]] = base64.b64decode(ci["key"]["artifact"])
        visitor_lock = self.lock(lab_door)
        self.sync(visitor_lock)
        ch = visitor_lock.challenge()
        self.assertIn("escort", visitor_lock.present(ch, w_vic.respond(ch, ci["key"]["uid"]))["reason"])
        ch = visitor_lock.challenge()
        visitor_lock.present(ch, w_leo.respond(ch, lk["uid"]))                                        # Leo (escort) badges first
        ch = visitor_lock.challenge()
        self.assertEqual(visitor_lock.present(ch, w_vic.respond(ch, ci["key"]["uid"]))["outcome"], "GRANT")
        cl.call("POST", f"/v1/visits/{v['uid']}/check-out", token=bo_t, expect=200)
        assign(bo["principal"], "badge", lab["uid"])                                                 # an administrator who hosts ...
        v2 = cl.call("POST", "/v1/visits", {"visitor_name": "Val", "visitor_email": "val@guest.test", "site": self.site, "start": now,
                                            "end": now + HOUR, "zones": [lab["uid"]]}, token=bo_t, expect=201)[1]
        cl.call("POST", f"/v1/visits/{v2['uid']}/approve", token=bo_t, expect=409)                    # ... still cannot approve their own visitor
        cl.call("POST", f"/v1/visits/{v2['uid']}/approve", token=ada_t, expect=200)
        self.sync(visitor_lock)
        ch = visitor_lock.challenge()
        self.assertEqual(visitor_lock.present(ch, w_vic.respond(ch, ci["key"]["uid"]))["reason"], "key revoked")

        # ---- sharing attenuates; revoking the parent revokes the share ----
        cl.call("POST", f"/v1/me/keys/{k['uid']}/share", {"recipient_email": "zoe@acme.test", "targets": [lab_door["uid"]]}, token=leo_t, expect=409)
        _, sk = cl.call("POST", f"/v1/me/keys/{k['uid']}/share", {"recipient_email": "zoe@acme.test", "targets": [main["uid"]]}, token=leo_t, expect=201)
        self.assertNotIn("pac:escort.provide", sk["permissions"])
        cl.call("POST", f"/v1/me/keys/{k['uid']}/share", {"recipient_email": "mia@acme.test"}, token=leo_t, expect=409)   # one recipient only
        w_zoe = Wallet()
        self.bind(zoe_t, sk["uid"], w_zoe)
        self.sync(main_lock)
        ch = main_lock.challenge()
        self.assertEqual(main_lock.present(ch, w_zoe.respond(ch, sk["uid"]))["outcome"], "GRANT")
        _, rv = cl.call("POST", f"/v1/digital-keys/{k['uid']}/revoke", {"reason": "lost phone"}, token=ada_t, expect=200)
        self.assertEqual(rv["cascade_count"], 2)
        self.sync(main_lock)
        ch = main_lock.challenge()
        self.assertEqual(main_lock.present(ch, w_zoe.respond(ch, sk["uid"]))["reason"], "key revoked")

        # ---- leaver: every key revoked with the HR event ----
        cl.call("POST", "/v1/hr/events", {"type": "LEAVER", "employee_no": "E-1"}, client=self.hr, expect=200)
        self.sync(hall_lock)
        ch = hall_lock.challenge()
        self.assertEqual(hall_lock.present(ch, w_leo.respond(ch, lk["uid"], uv=True))["reason"], "key revoked")
        self.assertEqual(self.online(vault_door, w_leo, vk_leo["uid"], uv=True)["reason"], "key is revoked")    # revoked at deactivation
        _, ver = cl.call("GET", "/v1/evidence/verify", token=bo_t, expect=200)
        self.assertTrue(ver["ok"], ver)


if __name__ == "__main__":
    unittest.main(verbosity=2)
