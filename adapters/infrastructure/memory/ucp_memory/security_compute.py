"""In-memory reference providers: KeyManager (§25.7.1) and ComputeRuntime (§25.2).

Uses the kernel's pure-Python Ed25519 and ChaCha20-Poly1305. Reference only: no protected module,
not constant-time, keys live in process memory.
"""
from __future__ import annotations

import hashlib
import secrets
import threading
import uuid

from ucp_contracts import ComputeRuntime, Conflict, Ctx, Invalid, KeyManager, NotFound, Permission
from ucp_kernel import ucb
from ucp_kernel.crypto import chacha20poly1305 as aead
from ucp_kernel import der
from ucp_kernel.crypto import ed25519, rsa

ALGORITHMS = {  # Algorithm Registry snapshot (§09.1.6)
    "ED25519": {"status": "APPROVED", "purposes": {"SIGN", "VERIFY"}},
    "CHACHA20-POLY1305": {"status": "APPROVED", "purposes": {"ENCRYPT", "DECRYPT"}},
    "RSA-2048": {"status": "APPROVED", "purposes": {"SIGN", "VERIFY"}},          # RSASSA-PKCS1-v1_5 SHA-256 (SAML, X.509)
    "RSA-1024": {"status": "PROHIBITED", "purposes": {"SIGN", "VERIFY"}},
}
PROTECTION = {"SOFTWARE"}                          # what this provider can honestly offer
KEY_DOMAINS = {"kd-eu": "eu", "kd-us": "us", "kd-in": "in"}


class MemoryKeyManager(KeyManager):
    def __init__(self):
        self._lock = threading.Lock()
        self._keys: dict = {}
        self._audit: list = []

    def _log(self, ctx, op, ref, ok=True):
        self._audit.append({"tenant": ctx.tenant, "op": op, "key_ref": ref, "ok": ok})

    def _get(self, ctx, ref):
        k = self._keys.get(ref)
        if k is None or k["tenant"] != ctx.tenant:
            raise NotFound(ref)
        if k["sovereign"] != ctx.sovereign:
            raise Permission("key belongs to another sovereign domain")
        return k

    def algorithms(self):
        return {a: sorted(v["purposes"]) for a, v in ALGORITHMS.items() if v["status"] == "APPROVED"}

    def generate(self, ctx, algorithm, purpose, protection, key_domain, exportable=False):
        a = ALGORITHMS.get(algorithm)
        if a is None:
            raise Invalid(f"unsupported algorithm {algorithm}")
        if a["status"] not in ("APPROVED", "LEGACY_ALLOWED"):
            raise Invalid(f"algorithm {algorithm} is {a['status']}")
        if not set(purpose) <= a["purposes"]:
            raise Invalid("purpose not allowed for algorithm")
        if protection not in PROTECTION:
            raise Invalid(f"protection class {protection} not supported by this provider")
        if KEY_DOMAINS.get(key_domain) != ctx.sovereign:
            raise Permission("key domain is not in the caller's sovereign domain")
        secret = secrets.token_bytes(32)
        rsa_key = rsa.generate(2048) if algorithm == "RSA-2048" else None
        ref = f"key-{uuid.uuid4()}"
        with self._lock:
            self._keys[ref] = {"tenant": ctx.tenant, "sovereign": ctx.sovereign, "alg": algorithm, "purpose": set(purpose),
                               "secret": secret, "rsa": rsa_key,
                               "public": ed25519.public_key(secret) if algorithm == "ED25519" else
                               der.rsa_spki(rsa_key["n"], rsa_key["e"]) if rsa_key else None,
                               "state": "ACTIVE", "exportable": exportable, "domain": key_domain, "protection": protection}
            self._log(ctx, "generate", ref)
        return ref

    def get_public(self, ctx, key_ref):
        k = self._get(ctx, key_ref)
        if k["public"] is None:
            raise Invalid("symmetric key has no public part")
        return k["public"]

    def export(self, ctx, key_ref):
        k = self._get(ctx, key_ref)
        if not k["exportable"]:
            self._log(ctx, "export", key_ref, ok=False)
            raise Permission("key is non-exportable")
        self._log(ctx, "export", key_ref)
        return k["secret"]

    def _usable(self, k, op):
        st = k["state"]
        if st == "ACTIVE":
            return True
        if st == "DEACTIVATED" and op in ("verify", "decrypt"):
            return True
        return False

    def sign(self, ctx, key_ref, data):
        k = self._get(ctx, key_ref)
        if k["alg"] not in ("ED25519", "RSA-2048") or "SIGN" not in k["purpose"]:
            raise Invalid("key cannot sign")
        if not self._usable(k, "sign"):
            self._log(ctx, "sign", key_ref, ok=False)
            raise Conflict(f"key state {k['state']} does not allow signing")
        self._log(ctx, "sign", key_ref)
        return rsa.sign(k["rsa"], data) if k["alg"] == "RSA-2048" else ed25519.sign(k["secret"], data)

    def verify(self, ctx, algorithm, public_key, data, signature):
        if algorithm == "RSA-2048":
            n, e = der.rsa_public_from_spki(public_key)
            return rsa.verify(n, e, data, signature)
        if algorithm != "ED25519":
            raise Invalid(f"unsupported algorithm {algorithm}")
        return ed25519.verify(public_key, data, signature)

    def encrypt(self, ctx, key_ref, plaintext, aad=b""):
        k = self._get(ctx, key_ref)
        if k["alg"] != "CHACHA20-POLY1305":
            raise Invalid("key cannot encrypt")
        if not self._usable(k, "encrypt"):
            raise Conflict(f"key state {k['state']} does not allow encryption")
        nonce = secrets.token_bytes(12)
        self._log(ctx, "encrypt", key_ref)
        return nonce + aead.seal(k["secret"], nonce, plaintext, aad)

    def decrypt(self, ctx, key_ref, ciphertext, aad=b""):
        k = self._get(ctx, key_ref)
        if not self._usable(k, "decrypt"):
            raise Conflict(f"key state {k['state']} does not allow decryption")
        self._log(ctx, "decrypt", key_ref)
        try:
            return aead.open_(k["secret"], ciphertext[:12], ciphertext[12:], aad)
        except ValueError as ex:
            raise Invalid("authentication failed") from ex

    def rotate(self, ctx, key_ref):
        k = self._get(ctx, key_ref)
        new = self.generate(ctx, k["alg"], k["purpose"], k["protection"], k["domain"], k["exportable"])
        k["state"] = "DEACTIVATED"
        self._log(ctx, "rotate", key_ref)
        return new

    def set_state(self, ctx, key_ref, state):
        k = self._get(ctx, key_ref)
        if state not in ("ACTIVE", "SUSPENDED", "DEACTIVATED", "COMPROMISED", "DESTROYED"):
            raise Invalid(state)
        if k["state"] == "DESTROYED":
            raise Conflict("destroyed keys cannot change state")
        if state == "ACTIVE" and k["state"] not in ("SUSPENDED",):
            raise Conflict(f"cannot reactivate from {k['state']}")
        k["state"] = state
        if state == "DESTROYED":
            k["secret"] = None
        self._log(ctx, f"set_state:{state}", key_ref)

    def threshold_sign(self, ctx, key_refs, k, data):
        usable = []
        for r in key_refs:
            try:
                key = self._get(ctx, r)
            except Exception:
                continue
            if self._usable(key, "sign") and key["alg"] == "ED25519":
                usable.append(key)
        if len(set(id(x) for x in usable)) < k:
            raise Conflict("fewer than k usable keys")
        self._log(ctx, "threshold_sign", ",".join(key_refs))
        return [(key["public"], ed25519.sign(key["secret"], data)) for key in usable[:k]]

    def audit_log(self, ctx):
        return [e for e in self._audit if e["tenant"] == ctx.tenant]


class MemoryComputeRuntime(ComputeRuntime):
    def __init__(self, trusted_signers: dict, locations: dict | None = None):
        self._trusted = trusted_signers               # signer name -> Ed25519 public key
        self._locations = locations or {"eu": {"eu-west-a", "eu-central-b"}, "us": {"us-east-a"}, "in": {"in-south-a"}}
        self._att_secret = secrets.token_bytes(32)
        self._deps: dict = {}

    def deploy(self, ctx, spec):
        artifact, sig, signer, place = spec.get("artifact"), spec.get("signature"), spec.get("signer"), spec.get("placement")
        if not sig or not signer:
            raise Permission("unsigned artifacts are rejected")
        pk = self._trusted.get(signer)
        if pk is None:
            raise Permission(f"signer {signer} is not trusted")
        if not ed25519.verify(pk, hashlib.sha256(artifact).digest(), sig):
            raise Invalid("artifact signature does not verify")
        if place not in self._locations.get(ctx.sovereign, set()):
            raise Permission(f"placement {place} is outside sovereign domain {ctx.sovereign}")
        ref = f"dep-{uuid.uuid4()}"
        self._deps[ref] = {"digest": hashlib.sha256(artifact).digest(), "placement": place, "tenant": ctx.tenant}
        return ref

    def placement(self, deployment_ref):
        d = self._deps.get(deployment_ref)
        if d is None:
            raise NotFound(deployment_ref)
        return d["placement"]

    def attest(self, deployment_ref, nonce):
        d = self._deps.get(deployment_ref)
        if d is None:
            raise NotFound(deployment_ref)
        ev = ucb.encode({1: ucb.AlgBytes("SHA-256", d["digest"]), 2: bytes(nonce), 3: d["placement"], 4: deployment_ref})
        return {"evidence": ev, "signature": ed25519.sign(self._att_secret, ev)}

    def attestation_public_key(self):
        return ed25519.public_key(self._att_secret)

    def identity(self, deployment_ref, now_ns):
        if deployment_ref not in self._deps:
            raise NotFound(deployment_ref)
        return {"subject": f"workload:{deployment_ref}", "not_after_ns": now_ns + 3_600_000_000_000}
