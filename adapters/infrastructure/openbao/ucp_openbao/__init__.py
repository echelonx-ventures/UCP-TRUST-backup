"""OpenBao (or HashiCorp Vault) Transit KeyManager (architecture §25.7.1): a second, independently developed key manager
behind the contract that the PKCS#11 provider implements, qualified by the same CT-KMS suite.

Keys are generated and used inside the Transit secrets engine: signing, encryption and decryption are API calls, and key
material leaves only for keys created exportable (Transit refuses the rest itself, and this provider refuses first). What
Transit has no field for — tenant, sovereign domain, purpose, lifecycle state, and the audit trail the contract reads back —
is kept in a KV version 2 mount next to it, so every process sharing the server sees one catalog.

Mapping of the contract's states: ACTIVE allows everything; SUSPENDED and COMPROMISED allow nothing; DEACTIVATED (after a
rotation) allows only verification and decryption of existing data; DESTROYED deletes the Transit key, so its data can no
longer be decrypted by anyone. A rotation creates a new key reference, as the contract requires, rather than a new Transit
key version.

Talks plain HTTP(S) with the standard library. Production: TLS to the server, a short-lived token from an auth method
(AppRole, Kubernetes) with a policy limited to the two mounts, auto-unseal with an HSM or cloud KMS, audit devices enabled.
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct
import threading
import time
import urllib.error
import urllib.request
import uuid

from ucp_contracts import Conflict, Invalid, KeyManager, NotFound, Permission, Unavailable
from ucp_kernel import der
from ucp_kernel.crypto import ed25519, rsa

ALGORITHMS = {  # contract name -> (Transit key type, status, purposes)
    "ED25519": ("ed25519", "APPROVED", {"SIGN", "VERIFY"}),
    "CHACHA20-POLY1305": ("chacha20-poly1305", "APPROVED", {"ENCRYPT", "DECRYPT"}),
    "AES-256-GCM": ("aes256-gcm96", "APPROVED", {"ENCRYPT", "DECRYPT"}),
    "RSA-2048": ("rsa-2048", "APPROVED", {"SIGN", "VERIFY"}),
    "RSA-1024": (None, "PROHIBITED", {"SIGN", "VERIFY"}),
}
KEY_DOMAINS = {"kd-eu": "eu", "kd-us": "us", "kd-in": "in"}
STATES = ("ACTIVE", "SUSPENDED", "DEACTIVATED", "COMPROMISED", "DESTROYED")


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


class _HttpError(Exception):
    def __init__(self, status, body):
        super().__init__(f"{status}: {body[:200]}")
        self.status, self.body = status, body


class OpenBaoKeyManager(KeyManager):
    def __init__(self, addr: str, token: str, prefix: str = "ucp", transit_mount: str = "transit", kv_mount: str = "ucp-kv",
                 timeout: float = 10.0):
        if not prefix.replace("_", "").replace("-", "").isalnum():
            raise Invalid("prefix must be letters, digits, '-' or '_'")
        self.addr, self.token, self.prefix, self.timeout = addr.rstrip("/"), token, prefix, timeout
        self.transit, self.kv = transit_mount, kv_mount
        self._seq = 0
        self._lock = threading.Lock()

    # ---- HTTP ------------------------------------------------------------------------------------------------
    def _call(self, method, path, body=None):
        req = urllib.request.Request(f"{self.addr}/v1/{path}", method=method, headers={"X-Vault-Token": self.token},
                                     data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw = r.read()
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as ex:
            raise _HttpError(ex.code, ex.read().decode(errors="replace")) from None
        except (urllib.error.URLError, OSError) as ex:
            raise Unavailable(f"key manager unreachable: {ex}") from None

    # ---- catalog (KV v2) ------------------------------------------------------------------------------------------
    def _kpath(self, ref):
        return f"{self.kv}/data/{self.prefix}/keys/{ref}"

    def _meta(self, ref) -> dict | None:
        try:
            return self._call("GET", self._kpath(ref))["data"]["data"]
        except _HttpError as ex:
            if ex.status == 404:
                return None
            raise

    def _put_meta(self, ref, meta):
        self._call("POST", self._kpath(ref), {"data": meta})

    def _log(self, ctx, op, ref, ok=True):
        with self._lock:
            self._seq += 1
            name = f"{time.time_ns():020d}-{self._seq:06d}-{uuid.uuid4().hex[:8]}"
        tenant = hashlib.sha256(ctx.tenant.encode()).hexdigest()[:32]
        self._call("POST", f"{self.kv}/data/{self.prefix}/audit/{tenant}/{name}",
                   {"data": {"tenant": ctx.tenant, "op": op, "key_ref": ref, "ok": ok}})

    def _get(self, ctx, ref) -> dict:
        if not isinstance(ref, str) or not ref.startswith("key-") or not ref[4:].replace("-", "").isalnum():
            raise NotFound(repr(ref))
        m = self._meta(ref)
        if m is None or m["tenant"] != ctx.tenant:
            raise NotFound(ref)
        if m["sovereign"] != ctx.sovereign:
            raise Permission("key belongs to another sovereign domain")
        return m

    @staticmethod
    def _usable(m, op):
        return m["state"] == "ACTIVE" or (m["state"] == "DEACTIVATED" and op in ("verify", "decrypt"))

    # ---- contract -----------------------------------------------------------------------------------------------
    def algorithms(self):
        return {a: sorted(p) for a, (_, st, p) in ALGORITHMS.items() if st == "APPROVED"}

    def generate(self, ctx, algorithm, purpose, protection, key_domain, exportable=False):
        a = ALGORITHMS.get(algorithm)
        if a is None:
            raise Invalid(f"unsupported algorithm {algorithm}")
        ktype, status, purposes = a
        if status != "APPROVED":
            raise Invalid(f"algorithm {algorithm} is {status}")
        if not set(purpose) <= purposes:
            raise Invalid("purpose not allowed for algorithm")
        if protection != "SOFTWARE":
            raise Invalid(f"protection class {protection} not supported by this provider")
        if KEY_DOMAINS.get(key_domain) != ctx.sovereign:
            raise Permission("key domain is not in the caller's sovereign domain")
        ref = f"key-{uuid.uuid4()}"
        name = f"{self.prefix}-{ref}"
        self._call("POST", f"{self.transit}/keys/{name}", {"type": ktype, "exportable": bool(exportable)})
        public = None
        if algorithm in ("ED25519", "RSA-2048"):
            pub = self._call("GET", f"{self.transit}/keys/{name}")["data"]["keys"]["1"]["public_key"]
            if algorithm == "ED25519":
                public = pub
            else:   # PEM SubjectPublicKeyInfo -> DER
                public = "".join(line for line in pub.strip().splitlines() if not line.startswith("-----"))
        self._put_meta(ref, {"tenant": ctx.tenant, "sovereign": ctx.sovereign, "alg": algorithm, "purpose": sorted(purpose),
                             "state": "ACTIVE", "exportable": bool(exportable), "domain": key_domain, "protection": protection,
                             "transit": name, "public": public})
        self._log(ctx, "generate", ref)
        return ref

    def get_public(self, ctx, key_ref):
        m = self._get(ctx, key_ref)
        if m["public"] is None:
            raise Invalid("symmetric key has no public part")
        return base64.b64decode(m["public"])

    def export(self, ctx, key_ref):
        m = self._get(ctx, key_ref)
        if not m["exportable"] or m["alg"] not in ("ED25519",):
            self._log(ctx, "export", key_ref, ok=False)
            raise Permission("key is non-exportable")
        keys = self._call("GET", f"{self.transit}/export/signing-key/{m['transit']}")["data"]["keys"]
        self._log(ctx, "export", key_ref)
        return base64.b64decode(keys[max(keys, key=int)])[:32]          # Ed25519 private key = 32-byte seed (+ public key)

    def sign(self, ctx, key_ref, data):
        m = self._get(ctx, key_ref)
        if m["alg"] not in ("ED25519", "RSA-2048") or "SIGN" not in m["purpose"]:
            raise Invalid("key cannot sign")
        if not self._usable(m, "sign"):
            self._log(ctx, "sign", key_ref, ok=False)
            raise Conflict(f"key state {m['state']} does not allow signing")
        if m["alg"] == "RSA-2048":
            out = self._call("POST", f"{self.transit}/sign/{m['transit']}/sha2-256", {"input": _b64(data), "signature_algorithm": "pkcs1v15"})
        else:
            out = self._call("POST", f"{self.transit}/sign/{m['transit']}", {"input": _b64(data)})
        self._log(ctx, "sign", key_ref)
        return base64.b64decode(out["data"]["signature"].split(":", 2)[2])

    def verify(self, ctx, algorithm, public_key, data, signature):
        if algorithm == "RSA-2048":
            n, e = der.rsa_public_from_spki(public_key)
            return rsa.verify(n, e, data, signature)
        if algorithm != "ED25519":
            raise Invalid(f"unsupported algorithm {algorithm}")
        return ed25519.verify(public_key, data, signature)

    def encrypt(self, ctx, key_ref, plaintext, aad=b""):
        m = self._get(ctx, key_ref)
        if m["alg"] not in ("CHACHA20-POLY1305", "AES-256-GCM"):
            raise Invalid("key cannot encrypt")
        if not self._usable(m, "encrypt"):
            raise Conflict(f"key state {m['state']} does not allow encryption")
        body = {"plaintext": _b64(plaintext)}
        if aad:
            body["associated_data"] = _b64(aad)
        ct = self._call("POST", f"{self.transit}/encrypt/{m['transit']}", body)["data"]["ciphertext"]
        _, ver, raw = ct.split(":", 2)                      # vault:v<N>:<base64>
        self._log(ctx, "encrypt", key_ref)
        return struct.pack(">I", int(ver[1:])) + base64.b64decode(raw)

    def decrypt(self, ctx, key_ref, ciphertext, aad=b""):
        m = self._get(ctx, key_ref)
        if not self._usable(m, "decrypt"):
            raise Conflict(f"key state {m['state']} does not allow decryption")
        if len(ciphertext) < 5:
            raise Invalid("ciphertext too short")
        body = {"ciphertext": f"vault:v{struct.unpack('>I', ciphertext[:4])[0]}:{_b64(ciphertext[4:])}"}
        if aad:
            body["associated_data"] = _b64(aad)
        try:
            out = self._call("POST", f"{self.transit}/decrypt/{m['transit']}", body)
        except _HttpError as ex:
            if ex.status == 400:
                raise Invalid("authentication failed") from None
            raise
        self._log(ctx, "decrypt", key_ref)
        return base64.b64decode(out["data"]["plaintext"])

    def rotate(self, ctx, key_ref):
        m = self._get(ctx, key_ref)
        new = self.generate(ctx, m["alg"], set(m["purpose"]), m["protection"], m["domain"], m["exportable"])
        self._put_meta(key_ref, {**m, "state": "DEACTIVATED"})
        self._log(ctx, "rotate", key_ref)
        return new

    def set_state(self, ctx, key_ref, state):
        m = self._get(ctx, key_ref)
        if state not in STATES:
            raise Invalid(state)
        if m["state"] == "DESTROYED":
            raise Conflict("destroyed keys cannot change state")
        if state == "ACTIVE" and m["state"] != "SUSPENDED":
            raise Conflict(f"cannot reactivate from {m['state']}")
        if state == "DESTROYED":
            self._call("POST", f"{self.transit}/keys/{m['transit']}/config", {"deletion_allowed": True})
            self._call("DELETE", f"{self.transit}/keys/{m['transit']}")
        self._put_meta(key_ref, {**m, "state": state})
        self._log(ctx, f"set_state:{state}", key_ref)

    def threshold_sign(self, ctx, key_refs, k, data):
        usable = []
        for r in dict.fromkeys(key_refs):
            try:
                m = self._get(ctx, r)
            except (NotFound, Permission):
                continue
            if self._usable(m, "sign") and m["alg"] == "ED25519":
                usable.append((r, m))
        if len(usable) < k:
            raise Conflict("fewer than k usable keys")
        self._log(ctx, "threshold_sign", ",".join(key_refs))
        return [(base64.b64decode(m["public"]), self.sign(ctx, r, data)) for r, m in usable[:k]]

    def audit_log(self, ctx):
        tenant = hashlib.sha256(ctx.tenant.encode()).hexdigest()[:32]
        base = f"{self.kv}/metadata/{self.prefix}/audit/{tenant}"
        try:
            names = self._call("LIST", base)["data"]["keys"]
        except _HttpError as ex:
            if ex.status == 404:
                return []
            raise
        out = []
        for n in sorted(names):
            e = self._call("GET", f"{self.kv}/data/{self.prefix}/audit/{tenant}/{n}")["data"]["data"]
            if e["tenant"] == ctx.tenant:
                out.append(e)
        return out
