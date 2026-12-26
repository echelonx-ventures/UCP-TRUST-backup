"""Reference device (architecture §22): the device-side behaviour the platform expects, written against the kernel
only so it can be ported to firmware. Manufacturers and tests use it to produce exactly what the platform verifies.

A device holds a birth attestation key (endorsed by its manufacturer, never rotated), an operational key (issued
after enrollment, rotatable), its firmware state, and monotonic counters. It produces attestation evidence, key
requests (CSR envelopes), signed telemetry, signed API requests, command acknowledgements and wipe evidence, and it
refuses firmware that is not signed by both vendor and tenant or that would roll it back.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os

from ucp_kernel import ucb
from ucp_kernel.crypto import ed25519


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sign_json(secret: bytes, obj: dict) -> dict:
    return {**obj, "signature": base64.b64encode(ed25519.sign(secret, canonical(obj))).decode()}


def version_tuple(v: str) -> tuple:
    return tuple(int(x) for x in v.split("."))


class Manufacturer:
    """The endorser and reference-value provider for its models (holds the trust-anchor private key)."""

    def __init__(self, name: str):
        self.name, self.secret = name, os.urandom(32)
        self.anchor = ed25519.public_key(self.secret).hex()

    def endorse(self, serial: str, model_code: str, attestation_public_key: str) -> dict:
        return sign_json(self.secret, {"serial": serial, "model_code": model_code, "manufacturer": self.name,
                                       "attestation_key": attestation_public_key})

    def reference_values(self, model_code: str, firmware_version: str, firmware: bytes, config: bytes) -> dict:
        return sign_json(self.secret, {"model_code": model_code, "firmware_version": firmware_version,
                                       "firmware_digest": hashlib.sha256(firmware).hexdigest(), "config_digest": hashlib.sha256(config).hexdigest()})

    def voucher(self, serial: str, to_key: str | None = None, to_tenant: str | None = None) -> dict:
        return sign_json(self.secret, {"serial": serial, "from": f"manufacturer:{self.name}", "to_key": to_key, "to_tenant": to_tenant, "prev": None})

    def sign_firmware(self, artifact: bytes) -> str:
        return base64.b64encode(ed25519.sign(self.secret, hashlib.sha256(artifact).digest())).decode()


class Reseller:
    """A distributor or reseller in the voucher chain."""

    def __init__(self):
        self.secret = os.urandom(32)
        self.public = ed25519.public_key(self.secret).hex()

    def pass_on(self, prev: dict, to_key: str | None = None, to_tenant: str | None = None) -> dict:
        prev_digest = hashlib.sha256(canonical(prev)).hexdigest()
        return sign_json(self.secret, {"serial": prev["serial"], "from": f"key:{self.public}", "to_key": to_key, "to_tenant": to_tenant,
                                       "prev": prev_digest})


class ReferenceDevice:
    def __init__(self, manufacturer: Manufacturer, serial: str, model_code: str, firmware_version: str, firmware: bytes, config: bytes):
        self.serial, self.model_code = serial, model_code
        self.ak_secret = os.urandom(32)                      # birth attestation key (in the secure element)
        self.ak_public = ed25519.public_key(self.ak_secret).hex()
        self.endorsement = manufacturer.endorse(serial, model_code, self.ak_public)
        self.firmware_version, self.firmware, self.config = firmware_version, firmware, config
        self.secure_boot, self.debug_enabled = True, False
        self.op_secret = None
        self.uid = None
        self.boot_counter, self.seq, self.last_ts = 1, 0, 0
        self.min_version = firmware_version
        self.wiped = False

    # ---- attestation ---------------------------------------------------------------------------------------
    def evidence(self, nonce: bytes, bound_key: bytes | None = None) -> bytes:
        fields = {3: self.uid or self.serial, 4: nonce, 5: "UCP-REFERENCE-1", 6: b"measured-boot-log",
                  7: {1: ucb.AlgBytes("SHA-256", hashlib.sha256(self.firmware).digest()), 2: self.secure_boot, 3: self.debug_enabled,
                      4: ucb.AlgBytes("SHA-256", hashlib.sha256(self.config).digest())}}
        if bound_key is not None:                            # binds another key (e.g. a holder key) to this attested device
            fields[64] = ucb.AlgBytes("SHA-256", hashlib.sha256(bound_key).digest())
        return ucb.sign_artifact("ATTESTATION_EVIDENCE", fields, self.ak_secret)

    def child_evidence(self, child: "ReferenceDevice", nonce: bytes) -> bytes:
        """A gateway attests a constrained child: the child's measurements, signed by the gateway's attestation key."""
        return ucb.sign_artifact("ATTESTATION_EVIDENCE", {
            3: child.uid or child.serial, 4: nonce, 5: "GATEWAY-DELEGATED", 6: self.serial.encode(),
            7: {1: ucb.AlgBytes("SHA-256", hashlib.sha256(child.firmware).digest()), 2: child.secure_boot, 3: child.debug_enabled,
                4: ucb.AlgBytes("SHA-256", hashlib.sha256(child.config).digest())}}, self.ak_secret)

    # ---- enrollment ----------------------------------------------------------------------------------------------
    def key_request(self, attestation_ref: str | None = None) -> bytes:
        self.op_secret = os.urandom(32)
        return ucb.sign_artifact("KEY_REQUEST", {3: self.uid or self.serial, 4: ucb.AlgBytes("ED25519", ed25519.public_key(self.op_secret)),
                                                 5: "DEVICE_OPERATIONAL", 6: attestation_ref}, self.op_secret)

    def sign_request(self, method: str, path: str, body: bytes, ts: int) -> str:
        msg = f"{method}\n{path}\n{ts}\n{hashlib.sha256(body).hexdigest()}".encode()
        return f"Device {self.uid} {ts} {base64.b64encode(ed25519.sign(self.op_secret, msg)).decode()}"

    # ---- telemetry and commands ---------------------------------------------------------------------------------
    def telemetry(self, now_ns: int, metrics: dict) -> bytes:
        records = []
        for name, value in metrics.items():
            self.seq += 1
            records.append({1: self.seq, 2: ucb.Timestamp(now_ns), 3: name, 4: value})
        return ucb.sign_artifact("TELEMETRY_BATCH", {3: self.uid, 4: records, 5: self.boot_counter}, self.op_secret)

    def ack(self, command: dict, result: str) -> dict:
        return sign_json(self.op_secret, {"command": command["uid"], "result": result, "device": self.uid})

    def wipe_evidence(self, nonce: str) -> dict:
        self.wiped = True
        return sign_json(self.ak_secret, {"device": self.uid, "event": "WIPED", "nonce": nonce})

    # ---- firmware ----------------------------------------------------------------------------------------------------
    def install(self, manifest: bytes, artifact: bytes, platform_key: bytes, vendor_key: bytes, tenant_key: bytes, version: str) -> str:
        """Device-side OTA enforcement (§22.7.3): both signatures, digest, and no rollback below the floor."""
        v = ucb.verify_artifact(manifest, platform_key, 0)
        if not v.ok:
            return f"REJECTED: manifest {v.detail or v.code}"
        f = v.fields
        digest = hashlib.sha256(artifact).digest()
        if f[5].data != digest:
            return "REJECTED: artifact digest mismatch"
        if not ed25519.verify(vendor_key, digest, f[9].data):
            return "REJECTED: vendor signature"
        if not ed25519.verify(tenant_key, digest, f[10].data):
            return "REJECTED: tenant countersignature"
        if version_tuple(version) < version_tuple(f[7]) or version_tuple(version) < version_tuple(self.min_version):
            return "REJECTED: rollback below the minimum version"
        self.firmware, self.firmware_version = artifact, version
        self.min_version = max(self.min_version, f[7], key=version_tuple)
        self.boot_counter += 1
        return "INSTALLED"
