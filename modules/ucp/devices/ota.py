"""Firmware releases and OTA campaigns (architecture §22.7, §06.7.2, §07.18).

Firmware change is among the riskiest actions: it changes what a trusted device is.
- A release is verified when the vendor signature (manufacturer trust anchor) checks out, an SBOM and provenance
  are present and the vulnerability scan passed with no critical findings. It is approved only by two people who
  did not author it; approval adds the tenant countersignature (dual-signature model).
- A campaign needs two approvers who are not the release author. Waves select devices deterministically (canary,
  then larger waves). Safety-critical devices install only inside their safety window (for example parked).
- Devices refuse manifests without both signatures or below the rollback floor (see reference_device.install), and
  return to full trust only after a post-update attestation proves the new firmware.
- A wave advances only through its health gates (failure rate, post-update attestation rate); a breach rolls the
  campaign back automatically when the plan says so.
"""
from __future__ import annotations

import base64
import hashlib
import math

from ucp_kernel import ucb
from ucp_kernel.crypto import ed25519

from ..core.errors import GuardFailed, IllegalTransition, InvalidRequest
from ..core.store import Call, Repository, StateMachine
from ..core.util import new_uid

RELEASE_SM = StateMachine("FirmwareRelease", {("VERIFIED", "approve_one"): "VERIFIED", ("VERIFIED", "approve"): "APPROVED"})
CAMPAIGN_SM = StateMachine("OTACampaign", {
    ("DRAFT", "approve_one"): "DRAFT", ("DRAFT", "approve"): "APPROVED", ("APPROVED", "start"): "ROLLING_OUT",
    ("ROLLING_OUT", "progress"): "ROLLING_OUT", ("ROLLING_OUT", "advance"): "ROLLING_OUT", ("ROLLING_OUT", "pause"): "PAUSED",
    ("PAUSED", "resume"): "ROLLING_OUT", ("ROLLING_OUT", "complete"): "COMPLETED", ("ROLLING_OUT", "rollback"): "ROLLED_BACK",
    ("PAUSED", "rollback"): "ROLLED_BACK", ("ROLLING_OUT", "abort"): "ABORTED", ("PAUSED", "abort"): "ABORTED"})


def vt(v: str) -> tuple:
    try:
        return tuple(int(x) for x in v.split("."))
    except ValueError:
        raise InvalidRequest(f"versions are dotted numbers, got {v!r}") from None


class FirmwareService:
    def __init__(self, store, devices, kms, clock, tenant_keys):
        self.devices, self.kms, self.clock, self.tenant_keys = devices, kms, clock, tenant_keys
        self.releases = Repository(store, "firmware_release", clock)
        self.campaigns = Repository(store, "ota_campaign", clock)

    def _key(self, call: Call, name: str) -> str:
        keys = self.tenant_keys(call.ctx)
        return keys.get(name) or keys["authority"]

    def tenant_release_public_key(self, call: Call) -> bytes:
        return self.kms.get_public(call.ctx, self._key(call, "release"))

    def platform_campaign_public_key(self, call: Call) -> bytes:
        return self.kms.get_public(call.ctx, self._key(call, "ota"))

    # ---- releases ----------------------------------------------------------------------------------------------
    def register_release(self, call: Call, manufacturer: str, models: list[str], version: str, artifact_digest: str, size: int,
                         vendor_signature: str, sbom_ref: str | None, provenance_ref: str | None, vulnerability_scan: dict,
                         min_rollback_version: str) -> dict:
        m = self.devices.manufacturers.get(call, manufacturer)[0]
        for mk in models:
            if self.devices.models.get(call, mk)[0]["manufacturer"] != manufacturer:
                raise InvalidRequest("a release covers models of its own manufacturer only")
        vt(version), vt(min_rollback_version)
        if vt(min_rollback_version) > vt(version):
            raise InvalidRequest("min_rollback_version cannot exceed the release version")
        digest = bytes.fromhex(artifact_digest)
        try:
            vendor_ok = ed25519.verify(bytes.fromhex(m["anchor"]), digest, base64.b64decode(vendor_signature))
        except (ValueError, TypeError):
            vendor_ok = False
        if not vendor_ok:
            raise GuardFailed("the firmware is not signed by the manufacturer")
        problems = []
        if not sbom_ref:
            problems.append("no SBOM")
        if not provenance_ref:
            problems.append("no provenance attestation")
        if vulnerability_scan.get("result") != "PASS" or vulnerability_scan.get("critical_count", 1) > 0:
            problems.append("vulnerability gate failed")
        if problems:
            raise GuardFailed("release cannot be verified: " + "; ".join(problems))
        uid = new_uid("firmware_release", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "manufacturer": manufacturer, "models": sorted(models), "version": version, "artifact_digest": artifact_digest,
               "size": int(size), "vendor_signature": vendor_signature, "tenant_countersignature": None, "sbom_ref": sbom_ref,
               "provenance_ref": provenance_ref, "vulnerability_scan": vulnerability_scan, "min_rollback_version": min_rollback_version,
               "author": call.actor, "approvals": [], "state": "VERIFIED"}
        self.releases.create(call, uid, doc, "iot.firmware.release_verified", {"release_ref": uid, "version": version},
                             evidence={"evidence_class": "DEVICE", "subject_refs": [uid]})
        return doc

    def approve_release(self, call: Call, uid: str) -> dict:
        r = self.releases.get(call, uid)[0]
        if call.actor == r["author"]:
            raise GuardFailed("the release author cannot approve it (SoD)")
        if call.actor in r["approvals"]:
            raise GuardFailed("each approver counts once")
        approvals = r["approvals"] + [call.actor]
        if len(approvals) < 2:
            return self.releases.transition(call, uid, RELEASE_SM, "approve_one", "iot.firmware.release_approval",
                                            mutate=lambda d: d.update(approvals=approvals), payload={"release_ref": uid, "by": call.actor})
        sig = self.kms.sign(call.ctx, self._key(call, "release"), bytes.fromhex(r["artifact_digest"]))
        return self.releases.transition(call, uid, RELEASE_SM, "approve", "iot.firmware.release_approved",
                                        mutate=lambda d: d.update(approvals=approvals, tenant_countersignature=base64.b64encode(sig).decode()),
                                        payload={"release_ref": uid}, evidence={"evidence_class": "DEVICE", "subject_refs": [uid]})

    # ---- campaigns -----------------------------------------------------------------------------------------------
    def create_campaign(self, call: Call, release: str, model: str, waves: list[float], health: dict | None = None,
                        safety_window: dict | None = None, automatic_rollback: bool = True) -> dict:
        r = self.releases.get(call, release)[0]
        if r["state"] != "APPROVED":
            raise GuardFailed("only an approved release can be rolled out")
        if model not in r["models"]:
            raise InvalidRequest("the release does not cover this model")
        if not waves or waves != sorted(waves) or waves[-1] != 100 or waves[0] <= 0:
            raise InvalidRequest("wave percentages must ascend and end at 100")
        if self.devices.models.get(call, model)[0]["safety_critical"] and not safety_window:
            raise GuardFailed("safety-critical devices need a safety window (for example {'metric': 'parked', 'equals': '1'})")
        uid = new_uid("ota_campaign", call.ctx.sovereign, call.ctx.tenant, self.clock.now())
        doc = {"uid": uid, "release": release, "model": model, "waves": waves, "current_wave": 0, "safety_window": safety_window,
               "health": {"max_failure_rate": 0.0, "min_attestation_rate": 1.0, **(health or {})}, "automatic_rollback": automatic_rollback,
               "approvals": [], "created_by": call.actor, "results": {}, "state": "DRAFT"}
        self.campaigns.create(call, uid, doc, "iot.ota.campaign_created", {"campaign_ref": uid, "release_ref": release})
        return doc

    def approve_campaign(self, call: Call, uid: str) -> dict:
        c = self.campaigns.get(call, uid)[0]
        if call.actor == self.releases.get(call, c["release"])[0]["author"]:
            raise GuardFailed("the release author cannot approve its rollout (SoD)")
        if call.actor in c["approvals"]:
            raise GuardFailed("each approver counts once")
        approvals = c["approvals"] + [call.actor]
        return self.campaigns.transition(call, uid, CAMPAIGN_SM, "approve" if len(approvals) >= 2 else "approve_one",
                                         "iot.ota.campaign_approved" if len(approvals) >= 2 else "iot.ota.campaign_approval",
                                         mutate=lambda d: d.update(approvals=approvals), payload={"campaign_ref": uid, "by": call.actor})

    def _targets(self, call: Call, c: dict) -> list[str]:
        uids = [u for u in self.devices.devices.find(call, "model", c["model"])
                if self.devices.get(call, u)["state"] in ("ACTIVE", "QUARANTINED")]
        return sorted(uids, key=lambda u: hashlib.sha256(f"{c['uid']}|{u}".encode()).hexdigest())

    def _wave_members(self, call: Call, c: dict, wave: int) -> list[str]:
        targets = list(c.get("population") or self._targets(call, c))
        return targets[:max(1, math.ceil(len(targets) * c["waves"][wave] / 100))]

    def start(self, call: Call, uid: str) -> dict:
        c = self.campaigns.get(call, uid)[0]
        return self.campaigns.transition(call, uid, CAMPAIGN_SM, "start", "iot.ota.campaign_started",
                                         mutate=lambda d: d.update(population=self._targets(call, c), current_wave=0), payload={"campaign_ref": uid})

    def manifest_for(self, call: Call, device: str) -> list[bytes]:
        """Manifests a device should install now: its campaign is rolling out, it is in an open wave, and (for
        safety-critical devices) its reported state is inside the safety window."""
        d = self.devices.get(call, device)
        out = []
        for cu in self.campaigns.find(call, "model", d["model"]):
            c = self.campaigns.get(call, cu)[0]
            if c["state"] != "ROLLING_OUT" or device not in self._wave_members(call, c, c["current_wave"]) or device in c["results"]:
                continue
            w = c["safety_window"]
            if w and d["twin"].get(w["metric"], {}).get("value") != str(w["equals"]):
                continue
            r = self.releases.get(call, c["release"])[0]
            out.append(ucb.sign_artifact_with("OTA_MANIFEST", {
                3: c["uid"], 4: r["uid"], 5: ucb.AlgBytes("SHA-256", bytes.fromhex(r["artifact_digest"])), 6: r["size"],
                7: r["min_rollback_version"], 8: {1: w["metric"] if w else "", 2: str(w["equals"]) if w else ""},
                9: ucb.AlgBytes("ED25519", base64.b64decode(r["vendor_signature"])),
                10: ucb.AlgBytes("ED25519", base64.b64decode(r["tenant_countersignature"]))},
                lambda data: self.kms.sign(call.ctx, self._key(call, "ota"), data)))
        return out

    def report(self, call: Call, device: str, campaign: str, result: str) -> dict:
        if result not in ("INSTALLED", "FAILED"):
            raise InvalidRequest("result must be INSTALLED or FAILED")
        c = self.campaigns.get(call, campaign)[0]
        if device not in (c.get("population") or []):
            raise GuardFailed("this device is not part of the campaign")
        d = self.devices.get(call, device)
        if result == "INSTALLED":                           # back to full trust only after attesting the new firmware
            self.devices._move(call, device, "update", "device.firmware.installed",
                               posture={**d["posture"], "status": "PENDING_ATTESTATION", "expires_at": 0})

        def apply(x):
            x["results"][device] = {"result": result, "at": self.clock.now(), "attested": False}
        doc = self.campaigns.transition(call, campaign, CAMPAIGN_SM, "progress", "iot.ota.device_reported", mutate=apply,
                                        payload={"campaign_ref": campaign, "device_ref": device, "result": result})
        return self._check_health(call, doc)

    def note_attestation(self, call: Call, device: str, result: dict) -> None:
        """Called after each attestation: a pass on the release's version confirms the update."""
        d = self.devices.get(call, device)
        for cu in self.campaigns.find(call, "model", d["model"]):
            c = self.campaigns.get(call, cu)[0]
            r = self.releases.get(call, c["release"])[0]
            rec = c["results"].get(device)
            if c["state"] == "ROLLING_OUT" and rec and rec["result"] == "INSTALLED" and not rec["attested"] \
                    and result["status"] == "PASS" and result.get("firmware_version") == r["version"]:
                self.campaigns.transition(call, cu, CAMPAIGN_SM, "progress", "iot.ota.device_attested",
                                          mutate=lambda x: x["results"][device].update(attested=True), payload={"campaign_ref": cu, "device_ref": device})

    def _wave_health(self, call: Call, c: dict) -> dict:
        members = self._wave_members(call, c, c["current_wave"])
        res = [c["results"].get(m) for m in members]
        reported = [r for r in res if r]
        failed = sum(1 for r in reported if r["result"] == "FAILED")
        attested = sum(1 for r in reported if r["result"] == "INSTALLED" and r["attested"])
        return {"members": len(members), "reported": len(reported), "failure_rate": failed / len(members) if members else 0.0,
                "attestation_rate": attested / len(members) if members else 0.0}

    def _check_health(self, call: Call, c: dict) -> dict:
        h = self._wave_health(call, c)
        if h["failure_rate"] > c["health"]["max_failure_rate"] and c["automatic_rollback"]:
            return self.campaigns.transition(call, c["uid"], CAMPAIGN_SM, "rollback", "iot.ota.rolled_back",
                                             mutate=lambda x: x.update(rollback_reason=f"failure rate {h['failure_rate']:.0%} in wave {c['current_wave'] + 1}"),
                                             payload={"campaign_ref": c["uid"], "health": h}, evidence={"evidence_class": "DEVICE", "subject_refs": [c["uid"]]})
        return {**c, "wave_health": h}

    def advance(self, call: Call, uid: str) -> dict:
        c = self.campaigns.get(call, uid)[0]
        if c["state"] != "ROLLING_OUT":
            raise IllegalTransition(f"campaign is {c['state']}")
        h = self._wave_health(call, c)
        if h["reported"] < h["members"]:
            raise GuardFailed(f"wave {c['current_wave'] + 1} is still running ({h['reported']}/{h['members']} reported)")
        if h["failure_rate"] > c["health"]["max_failure_rate"] or h["attestation_rate"] < c["health"]["min_attestation_rate"]:
            raise GuardFailed(f"health gate not met: failure {h['failure_rate']:.0%}, attested {h['attestation_rate']:.0%}")
        if c["current_wave"] + 1 >= len(c["waves"]):
            return self.campaigns.transition(call, uid, CAMPAIGN_SM, "complete", "iot.ota.campaign_completed", payload={"campaign_ref": uid})
        return self.campaigns.transition(call, uid, CAMPAIGN_SM, "advance", "iot.ota.wave_started",
                                         mutate=lambda x: x.update(current_wave=x["current_wave"] + 1), payload={"campaign_ref": uid})

    def pause(self, call: Call, uid: str) -> dict:
        return self.campaigns.transition(call, uid, CAMPAIGN_SM, "pause", "iot.ota.campaign_paused", payload={"campaign_ref": uid})

    def get(self, call: Call, uid: str) -> dict:
        return self.campaigns.get(call, uid)[0]
