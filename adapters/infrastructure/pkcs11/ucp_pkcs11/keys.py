"""PKCS#11 KeyManager (architecture §25.7.1): keys are generated and used inside a hardware security module
(or any PKCS#11 token: network HSMs, cloud HSMs, smart cards; SoftHSM for development).

Private and secret keys are created SENSITIVE and non-extractable unless the caller asks for an
exportable key, so signing and decryption happen inside the module. A small catalog (SQLite file or
PostgreSQL) holds what PKCS#11 has no attribute for: tenant, sovereign domain, purpose, lifecycle state
and the audit trail. Key domains map to sovereign domains; production deployments give each sovereign
domain its own HSM partition (token) by running one provider per domain.

Algorithms: ED25519 (CKM_EDDSA) and AES-256-GCM. ChaCha20-Poly1305 is not offered because common HSMs do
not implement it; callers ask `algorithms()` rather than assuming one.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import uuid

import pkcs11
from pkcs11 import Attribute, GCMParams, KeyType, Mechanism, ObjectClass
from pkcs11.exceptions import PKCS11Error, UserAlreadyLoggedIn

from ucp_contracts import Conflict, Invalid, KeyManager, NotFound, Permission
from ucp_kernel import der
from ucp_kernel.crypto import rsa

ED25519_PARAMS = bytes.fromhex("06032b6570")          # DER OID 1.3.101.112
ALGORITHMS = {
    "ED25519": {"status": "APPROVED", "purposes": {"SIGN", "VERIFY"}},
    "AES-256-GCM": {"status": "APPROVED", "purposes": {"ENCRYPT", "DECRYPT"}},
    "RSA-2048": {"status": "APPROVED", "purposes": {"SIGN", "VERIFY"}},
    "RSA-1024": {"status": "PROHIBITED", "purposes": {"SIGN", "VERIFY"}},
}
KEY_DOMAINS = {"kd-eu": "eu", "kd-us": "us", "kd-in": "in"}
STATES = ("ACTIVE", "SUSPENDED", "DEACTIVATED", "COMPROMISED", "DESTROYED")


class _Catalog:
    """Key metadata and audit records in SQLite (path) or PostgreSQL (postgresql:// URL)."""

    DDL = ["CREATE TABLE IF NOT EXISTS kms_keys(ref TEXT PRIMARY KEY, tenant TEXT, sov TEXT, alg TEXT, purpose TEXT, state TEXT, "
           "exportable INTEGER, domain TEXT, protection TEXT, public BYTEA)",
           "CREATE TABLE IF NOT EXISTS kms_audit(seq {serial} PRIMARY KEY, tenant TEXT, op TEXT, key_ref TEXT, ok INTEGER)"]

    def __init__(self, url: str, schema: str = "ucp_kms"):
        self.pg = url.startswith(("postgresql://", "postgres://"))
        if self.pg and not schema.replace("_", "").isalnum():
            raise Invalid("catalog schema must be an SQL identifier")
        self._local = threading.local()
        self.url, self.schema = url, schema
        if self.pg:
            import psycopg
            with psycopg.connect(url, autocommit=True) as c:
                c.execute("SELECT pg_advisory_lock(hashtext('ucp-ddl'))")  # several workers starting at once
                try:
                    c.execute(f"CREATE SCHEMA IF NOT EXISTS {schema}")
                    for stmt in self.DDL:
                        c.execute(f"SET search_path TO {schema}")
                        c.execute(stmt.format(serial="BIGSERIAL"))
                finally:
                    c.execute("SELECT pg_advisory_unlock(hashtext('ucp-ddl'))")
        for stmt in self.DDL:
            ddl = stmt.format(serial="BIGSERIAL" if self.pg else "INTEGER")
            self.q(ddl if self.pg else ddl.replace("BYTEA", "BLOB"))

    @property
    def conn(self):
        c = getattr(self._local, "c", None)
        if c is not None and self.pg:                 # validate on borrow after idle (see ucp_postgres._Pg.conn)
            import psycopg
            now = time.monotonic()
            if c.closed or c.broken:
                c = None
            elif now - getattr(self._local, "used", now) > 5.0:
                try:
                    c.execute("SELECT 1")
                except psycopg.Error:
                    c = None
            self._local.used = now
        if c is None:
            if self.pg:
                import psycopg
                c = psycopg.connect(self.url, autocommit=True, options=f"-c search_path={self.schema}")
            else:
                c = sqlite3.connect(self.url, check_same_thread=False, isolation_level=None)
                c.execute("PRAGMA journal_mode=WAL")
            self._local.c = c
        return c

    def q(self, sql: str, args=()):
        return self.conn.execute(sql if self.pg else sql.replace("%s", "?"), args)


class Pkcs11KeyManager(KeyManager):
    def __init__(self, module: str, token_label: str, pin: str, catalog: str, catalog_schema: str = "ucp_kms"):
        self._lib = pkcs11.lib(module)
        self._token = self._lib.get_token(token_label=token_label)
        try:
            self._session = self._token.open(rw=True, user_pin=pin)
        except UserAlreadyLoggedIn:                    # PKCS#11 login is per process; later sessions share it
            self._session = self._token.open(rw=True)
        self._hsm = threading.Lock()                  # PKCS#11 sessions are not shared across threads
        self._cat = _Catalog(catalog, catalog_schema)

    def algorithms(self):
        return {a: sorted(v["purposes"]) for a, v in ALGORITHMS.items() if v["status"] == "APPROVED"}

    # ---- catalog -------------------------------------------------------------------------------------
    def _log(self, ctx, op, ref, ok=True):
        self._cat.q("INSERT INTO kms_audit(tenant, op, key_ref, ok) VALUES(%s,%s,%s,%s)", (ctx.tenant, op, ref, int(ok)))

    def _get(self, ctx, ref):
        r = self._cat.q("SELECT tenant, sov, alg, purpose, state, exportable, domain, protection, public FROM kms_keys WHERE ref=%s",
                        (ref,)).fetchone()
        if r is None or r[0] != ctx.tenant:
            raise NotFound(ref)
        if r[1] != ctx.sovereign:
            raise Permission("key belongs to another sovereign domain")
        return {"ref": ref, "alg": r[2], "purpose": set(json.loads(r[3])), "state": r[4], "exportable": bool(r[5]),
                "domain": r[6], "protection": r[7], "public": bytes(r[8]) if r[8] is not None else None}

    def _object(self, ref, cls):
        objs = list(self._session.get_objects({Attribute.LABEL: ref, Attribute.CLASS: cls}))
        if not objs:
            raise Conflict("key material is not present in the module")
        return objs[0]

    @staticmethod
    def _usable(k, op):
        return k["state"] == "ACTIVE" or (k["state"] == "DEACTIVATED" and op in ("verify", "decrypt"))

    # ---- operations -------------------------------------------------------------------------------------
    def generate(self, ctx, algorithm, purpose, protection, key_domain, exportable=False):
        a = ALGORITHMS.get(algorithm)
        if a is None:
            raise Invalid(f"unsupported algorithm {algorithm}")
        if a["status"] != "APPROVED":
            raise Invalid(f"algorithm {algorithm} is {a['status']}")
        if not set(purpose) <= a["purposes"]:
            raise Invalid("purpose not allowed for algorithm")
        if protection not in ("SOFTWARE", "HSM"):           # keys live in the module, which meets either requirement
            raise Invalid(f"protection class {protection} not supported by this provider")
        if KEY_DOMAINS.get(key_domain) != ctx.sovereign:
            raise Permission("key domain is not in the caller's sovereign domain")
        ref = f"key-{uuid.uuid4()}"
        secret = {Attribute.SENSITIVE: not exportable, Attribute.EXTRACTABLE: exportable, Attribute.TOKEN: True, Attribute.PRIVATE: True}
        public = None
        with self._hsm:
            if algorithm == "ED25519":
                pub, _ = self._session.generate_keypair(
                    KeyType.EC_EDWARDS, mechanism=Mechanism.EC_EDWARDS_KEY_PAIR_GEN, store=True, label=ref, id=ref.encode(),
                    public_template={Attribute.EC_PARAMS: ED25519_PARAMS, Attribute.VERIFY: True, Attribute.TOKEN: True},
                    private_template={**secret, Attribute.SIGN: True})
                point = pub[Attribute.EC_POINT]
                public = point[2:] if len(point) == 34 else point     # DER OCTET STRING wrapping the 32-byte key
            elif algorithm == "RSA-2048":
                pub, _ = self._session.generate_keypair(KeyType.RSA, 2048, store=True, label=ref, id=ref.encode(),
                                                        public_template={Attribute.VERIFY: True, Attribute.TOKEN: True,
                                                                         Attribute.PUBLIC_EXPONENT: b"\x01\x00\x01"},
                                                        private_template={**secret, Attribute.SIGN: True})
                public = der.rsa_spki(int.from_bytes(pub[Attribute.MODULUS], "big"), int.from_bytes(pub[Attribute.PUBLIC_EXPONENT], "big"))
            else:
                self._session.generate_key(KeyType.AES, 256, store=True, label=ref, id=ref.encode(),
                                           template={**secret, Attribute.ENCRYPT: True, Attribute.DECRYPT: True})
        self._cat.q("INSERT INTO kms_keys VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (ref, ctx.tenant, ctx.sovereign, algorithm, json.dumps(sorted(purpose)), "ACTIVE", int(exportable), key_domain, "HSM", public))
        self._log(ctx, "generate", ref)
        return ref

    def get_public(self, ctx, key_ref):
        k = self._get(ctx, key_ref)
        if k["public"] is None:
            raise Invalid("symmetric key has no public part")
        return k["public"]

    def export(self, ctx, key_ref):
        k = self._get(ctx, key_ref)
        self._log(ctx, "export", key_ref, ok=k["exportable"])
        if not k["exportable"]:
            raise Permission("key is non-exportable")
        with self._hsm:
            cls = ObjectClass.PRIVATE_KEY if k["alg"] == "ED25519" else ObjectClass.SECRET_KEY
            return bytes(self._object(key_ref, cls)[Attribute.VALUE])

    def sign(self, ctx, key_ref, data):
        k = self._get(ctx, key_ref)
        if k["alg"] not in ("ED25519", "RSA-2048") or "SIGN" not in k["purpose"]:
            raise Invalid("key cannot sign")
        if not self._usable(k, "sign"):
            self._log(ctx, "sign", key_ref, ok=False)
            raise Conflict(f"key state {k['state']} does not allow signing")
        with self._hsm:
            mech = Mechanism.SHA256_RSA_PKCS if k["alg"] == "RSA-2048" else Mechanism.EDDSA
            sig = self._object(key_ref, ObjectClass.PRIVATE_KEY).sign(data, mechanism=mech)
        self._log(ctx, "sign", key_ref)
        return bytes(sig)

    def verify(self, ctx, algorithm, public_key, data, signature):
        if algorithm == "RSA-2048":
            n, e = der.rsa_public_from_spki(bytes(public_key))
            return rsa.verify(n, e, bytes(data), bytes(signature))
        if algorithm != "ED25519":
            raise Invalid(f"unsupported algorithm {algorithm}")
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        try:
            Ed25519PublicKey.from_public_bytes(bytes(public_key)).verify(bytes(signature), bytes(data))
            return True
        except (InvalidSignature, ValueError):
            return False

    def encrypt(self, ctx, key_ref, plaintext, aad=b""):
        k = self._get(ctx, key_ref)
        if k["alg"] != "AES-256-GCM":
            raise Invalid("key cannot encrypt")
        if not self._usable(k, "encrypt"):
            raise Conflict(f"key state {k['state']} does not allow encryption")
        nonce = os.urandom(12)
        with self._hsm:
            ct = self._object(key_ref, ObjectClass.SECRET_KEY).encrypt(bytes(plaintext), mechanism=Mechanism.AES_GCM,
                                                                       mechanism_param=GCMParams(nonce, bytes(aad) or None, 128))
        self._log(ctx, "encrypt", key_ref)
        return nonce + bytes(ct)

    def decrypt(self, ctx, key_ref, ciphertext, aad=b""):
        k = self._get(ctx, key_ref)
        if not self._usable(k, "decrypt"):
            raise Conflict(f"key state {k['state']} does not allow decryption")
        self._log(ctx, "decrypt", key_ref)
        try:
            with self._hsm:
                return bytes(self._object(key_ref, ObjectClass.SECRET_KEY).decrypt(
                    bytes(ciphertext[12:]), mechanism=Mechanism.AES_GCM, mechanism_param=GCMParams(bytes(ciphertext[:12]), bytes(aad) or None, 128)))
        except PKCS11Error as ex:
            raise Invalid("authentication failed") from ex

    def rotate(self, ctx, key_ref):
        k = self._get(ctx, key_ref)
        new = self.generate(ctx, k["alg"], k["purpose"], k["protection"], k["domain"], k["exportable"])
        self._cat.q("UPDATE kms_keys SET state='DEACTIVATED' WHERE ref=%s", (key_ref,))
        self._log(ctx, "rotate", key_ref)
        return new

    def set_state(self, ctx, key_ref, state):
        if state not in STATES:
            raise Invalid(state)
        k = self._get(ctx, key_ref)
        if k["state"] == "DESTROYED":
            raise Conflict("destroyed keys cannot change state")
        if state == "ACTIVE" and k["state"] != "SUSPENDED":
            raise Conflict(f"cannot reactivate from {k['state']}")
        if state == "DESTROYED":
            with self._hsm:                            # erase the material inside the module
                for obj in list(self._session.get_objects({Attribute.LABEL: key_ref})):
                    obj.destroy()
        self._cat.q("UPDATE kms_keys SET state=%s WHERE ref=%s", (state, key_ref))
        self._log(ctx, f"set_state:{state}", key_ref)

    def threshold_sign(self, ctx, key_refs, k, data):
        usable = []
        for r in dict.fromkeys(key_refs):
            try:
                key = self._get(ctx, r)
            except (NotFound, Permission):
                continue
            if self._usable(key, "sign") and key["alg"] == "ED25519":
                usable.append(key)
        if len(usable) < k:
            raise Conflict("fewer than k usable keys")
        self._log(ctx, "threshold_sign", ",".join(key_refs))
        return [(key["public"], self.sign(ctx, key["ref"], data)) for key in usable[:k]]

    def audit_log(self, ctx):
        rows = self._cat.q("SELECT tenant, op, key_ref, ok FROM kms_audit WHERE tenant=%s ORDER BY seq", (ctx.tenant,)).fetchall()
        return [{"tenant": t, "op": o, "key_ref": r, "ok": bool(ok)} for t, o, r, ok in rows]
