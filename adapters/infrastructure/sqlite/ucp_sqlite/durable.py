"""SQLite reference providers for GraphStore (§25.5), WorkflowEngine (§25.6) and KeyManager (§25.7.1).

With these, every contract the workforce slice uses has a provider that keeps its state on disk, so a
process can stop and restart without losing graph edges, in-flight workflows or keys.

The key manager is a software keystore: key material is sealed at rest with ChaCha20-Poly1305 under a
master key supplied by the operator. It is not a protected module; production deployments put an HSM
or cloud key service behind the same contract.
"""
from __future__ import annotations

import json
import secrets
import sqlite3
import threading
import time
import uuid
from collections import deque

from ucp_contracts import (ActivityFatal, ActivityRetryable, Conflict, Edge, GraphStore, Invalid, KeyManager, NotFound,
                           Permission, SimulatedCrash, WorkflowEngine)
from ucp_kernel.crypto import chacha20poly1305 as aead
from ucp_kernel import der
from ucp_kernel.crypto import ed25519, rsa


def _connect(path):
    from .providers import _connect as shared
    return shared(path)


# ---- Graph Store ----------------------------------------------------------------------------------
NEGATIVE = {"BLOCKED", "EXCLUDED_FROM", "CONFLICTS_WITH"}


class SqliteGraphStore(GraphStore):
    """Each edge version is a row valid from the write token that added it until the token that replaced or
    removed it, so a view "as of token t" is one indexed query. Reads without a token may be served `lag`
    writes behind (as a replica would); reads with a token always include every write up to it."""

    def __init__(self, path=":memory:", lag: int = 0, max_fanout: int = 10_000, max_depth: int = 6):
        self.db = _connect(path)
        self._lock = threading.Lock()
        self._lag, self._max_fanout, self._max_depth = lag, max_fanout, max_depth
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS writes(tok INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT, sov TEXT, op TEXT, edge_id TEXT);
            CREATE TABLE IF NOT EXISTS edges(tenant TEXT, sov TEXT, edge_id TEXT, added INTEGER, removed INTEGER,
                type TEXT, src TEXT, dst TEXT, valid_from INTEGER, valid_until INTEGER, verified INTEGER);
            CREATE INDEX IF NOT EXISTS edges_src ON edges(tenant, sov, src, type);
            CREATE INDEX IF NOT EXISTS edges_id ON edges(tenant, sov, edge_id, removed);
        """)

    def _write(self, ctx, op, edge_id):
        cur = self.db.execute("INSERT INTO writes(tenant, sov, op, edge_id) VALUES(?,?,?,?)", (ctx.tenant, ctx.sovereign, op, edge_id))
        tok = cur.lastrowid
        self.db.execute("UPDATE edges SET removed=? WHERE tenant=? AND sov=? AND edge_id=? AND removed IS NULL",
                        (tok, ctx.tenant, ctx.sovereign, edge_id))
        return tok

    def upsert_edge(self, ctx, edge):
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                tok = self._write(ctx, "upsert", edge.edge_id)
                self.db.execute("INSERT INTO edges VALUES(?,?,?,?,NULL,?,?,?,?,?,?)",
                                (ctx.tenant, ctx.sovereign, edge.edge_id, tok, edge.edge_type, edge.src, edge.dst,
                                 edge.valid_from, edge.valid_until, int(edge.verified)))
                self.db.execute("COMMIT")
                return tok
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def remove_edge(self, ctx, edge_id):
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                tok = self._write(ctx, "remove", edge_id)
                self.db.execute("COMMIT")
                return tok
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def _edges(self, ctx, upto, where, args, as_of):
        rows = self.db.execute(
            f"SELECT edge_id, type, src, dst, valid_from, valid_until, verified FROM edges WHERE tenant=? AND sov=? "
            f"AND added<=? AND (removed IS NULL OR removed>?) AND {where}", (ctx.tenant, ctx.sovereign, upto, upto, *args)).fetchall()
        out = [Edge(i, t, s, d, vf, vu, bool(v)) for i, t, s, d, vf, vu, v in rows]
        return [e for e in out if as_of is None or ((e.valid_from is None or as_of >= e.valid_from) and
                                                     (e.valid_until is None or as_of < e.valid_until))]

    def check(self, ctx, src, edge_types, dst, max_depth, as_of=None, token=None):
        if not 1 <= max_depth <= self._max_depth:
            raise Invalid(f"max_depth must be 1..{self._max_depth}")
        with self._lock:
            latest = self.db.execute("SELECT COALESCE(MAX(tok),0) FROM writes").fetchone()[0]
            upto = max(0, latest - self._lag)
            if token is not None:
                if token > latest:
                    raise Invalid("token from the future")
                upto = max(upto, token)
            neg = ",".join("?" * len(NEGATIVE))
            if self._edges(ctx, upto, f"type IN ({neg}) AND ((src=? AND dst=?) OR (src=? AND dst=?))",
                           (*sorted(NEGATIVE), src, dst, dst, src), as_of):
                return False, upto
            types = sorted(set(edge_types) - NEGATIVE)
            if not types:
                return False, upto
            ph = ",".join("?" * len(types))
            seen, frontier, visited = {src}, deque([(src, 0)]), 0
            while frontier:
                n, d = frontier.popleft()
                if d >= max_depth:
                    continue
                for e in self._edges(ctx, upto, f"src=? AND verified=1 AND type IN ({ph})", (n, *types), as_of):
                    visited += 1
                    if visited > self._max_fanout:
                        return None, upto
                    if e.dst == dst:
                        return True, upto
                    if e.dst not in seen:
                        seen.add(e.dst)
                        frontier.append((e.dst, d + 1))
            return False, upto


# ---- Workflow Engine ------------------------------------------------------------------------------
class SqliteWorkflowEngine(WorkflowEngine):
    """Durable execution: every step transition is committed before the next step starts, so an engine
    opened on the same database after a crash resumes each instance from its last committed step.
    Activities therefore run at least once and must honour the idempotency key they are given."""
    MAX_ATTEMPTS = 3

    def __init__(self, path, activities: dict):
        self.db = _connect(path)
        self.activities = activities
        self._lock = threading.RLock()
        self.crash_after_activity = None             # test hook: (instance_id, step_name)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS definitions(id TEXT, version INTEGER, body TEXT, PRIMARY KEY(id, version));
            CREATE TABLE IF NOT EXISTS instances(id TEXT PRIMARY KEY, state TEXT, body TEXT);
            CREATE INDEX IF NOT EXISTS instances_state ON instances(state);
        """)

    def register(self, definition):
        for s in definition["steps"]:
            if s.get("type", "activity") == "activity" and s["activity"] not in self.activities:
                raise Invalid(f"unknown activity {s['activity']}")
        with self._lock:
            try:
                self.db.execute("INSERT INTO definitions VALUES(?,?,?)",
                                (definition["id"], int(definition["version"]), json.dumps(definition, sort_keys=True)))
            except sqlite3.IntegrityError as ex:
                raise Conflict("definition version already registered") from ex

    def _definition(self, did, version):
        r = self.db.execute("SELECT body FROM definitions WHERE id=? AND version=?", (did, version)).fetchone()
        return json.loads(r[0])

    def _load(self, iid):
        r = self.db.execute("SELECT body FROM instances WHERE id=?", (iid,)).fetchone()
        if r is None:
            raise NotFound(iid)
        return json.loads(r[0])

    def _save(self, iid, inst):
        self.db.execute("UPDATE instances SET state=?, body=? WHERE id=?", (inst["state"], json.dumps(inst, sort_keys=True), iid))

    def start(self, ctx, definition_id, instance_id, input):
        with self._lock:
            if self.db.execute("SELECT 1 FROM instances WHERE id=?", (instance_id,)).fetchone():
                return instance_id                    # idempotent by instance_id
            r = self.db.execute("SELECT MAX(version) FROM definitions WHERE id=?", (definition_id,)).fetchone()
            if r[0] is None:
                raise NotFound(definition_id)
            inst = {"tenant": ctx.tenant, "definition_id": definition_id, "definition_version": r[0], "step": 0,
                    "state": "RUNNING", "input": input, "outputs": {}, "history": [], "completed": [], "compensated": [],
                    "attempts": 0, "wait_until": None, "signals": {}, "cancel": None}
            self.db.execute("INSERT INTO instances VALUES(?,?,?)", (instance_id, "RUNNING", json.dumps(inst, sort_keys=True)))
            return instance_id

    def tick(self, now_ns):
        with self._lock:
            ids = [r[0] for r in self.db.execute("SELECT id FROM instances WHERE state IN ('RUNNING','WAITING') ORDER BY id")]
            for iid in ids:
                self._advance(iid, now_ns)

    def _advance(self, iid, now_ns):
        inst = self._load(iid)
        steps = self._definition(inst["definition_id"], inst["definition_version"])["steps"]
        while inst["state"] in ("RUNNING", "WAITING"):
            if inst["cancel"]:
                return self._compensate(iid, inst, steps, "CANCELLED")
            if inst["step"] >= len(steps):
                inst["state"] = "COMPLETED"
                inst["history"].append({"event": "completed"})
                return self._save(iid, inst)
            s = steps[inst["step"]]
            kind = s.get("type", "activity")
            if kind == "timer":
                if inst["wait_until"] is None:
                    inst["wait_until"] = now_ns + int(s["duration_ns"])
                if now_ns < inst["wait_until"]:
                    inst["state"] = "WAITING"
                    return self._save(iid, inst)
                inst["wait_until"] = None
                self._done(iid, inst, s, None)
                continue
            if kind == "signal":
                if s["signal"] not in inst["signals"]:
                    inst["state"] = "WAITING"
                    return self._save(iid, inst)
                self._done(iid, inst, s, inst["signals"][s["signal"]])
                continue
            try:
                out = self.activities[s["activity"]]({"idempotency_key": f"{iid}:{s['name']}", "input": inst["input"],
                                                      "outputs": inst["outputs"]})
            except ActivityRetryable as ex:
                inst["attempts"] += 1
                inst["history"].append({"event": "retry", "step": s["name"], "error": str(ex)})
                if inst["attempts"] >= self.MAX_ATTEMPTS:
                    return self._compensate(iid, inst, steps, "FAILED")
                return self._save(iid, inst)
            except ActivityFatal as ex:
                inst["history"].append({"event": "fatal", "step": s["name"], "error": str(ex)})
                return self._compensate(iid, inst, steps, "FAILED")
            if self.crash_after_activity == (iid, s["name"]):
                self.crash_after_activity = None
                raise SimulatedCrash("crash after activity, before recording completion")
            self._done(iid, inst, s, out)

    def _done(self, iid, inst, s, out):
        inst["outputs"][s["name"]] = out
        inst["completed"].append(s["name"])
        inst["history"].append({"event": "step_completed", "step": s["name"]})
        inst["step"] += 1
        inst["attempts"] = 0
        inst["state"] = "RUNNING"
        self._save(iid, inst)

    def _compensate(self, iid, inst, steps, final_state):
        by_name = {s["name"]: s for s in steps}
        for name in reversed(inst["completed"]):
            comp = by_name[name].get("compensation")
            if comp and name not in inst["compensated"]:
                self.activities[comp]({"idempotency_key": f"{iid}:{name}:compensate", "input": inst["input"], "outputs": inst["outputs"]})
                inst["compensated"].append(name)
                inst["history"].append({"event": "compensated", "step": name})
                self._save(iid, inst)
        inst["state"] = "CANCELLED" if final_state == "CANCELLED" else ("COMPENSATED" if inst["compensated"] else final_state)
        self._save(iid, inst)

    def _update(self, iid, fn):
        with self._lock:
            inst = self._load(iid)
            fn(inst)
            self._save(iid, inst)

    def signal(self, instance_id, name, payload):
        self._update(instance_id, lambda i: i["signals"].__setitem__(name, payload))

    def cancel(self, instance_id, reason):
        self._update(instance_id, lambda i: i.__setitem__("cancel", reason))

    def query(self, instance_id):
        with self._lock:
            return self._load(instance_id)


# ---- Key Manager ----------------------------------------------------------------------------------
ALGORITHMS = {
    "ED25519": {"status": "APPROVED", "purposes": {"SIGN", "VERIFY"}},
    "CHACHA20-POLY1305": {"status": "APPROVED", "purposes": {"ENCRYPT", "DECRYPT"}},
    "RSA-2048": {"status": "APPROVED", "purposes": {"SIGN", "VERIFY"}},
    "RSA-1024": {"status": "PROHIBITED", "purposes": {"SIGN", "VERIFY"}},
}
KEY_DOMAINS = {"kd-eu": "eu", "kd-us": "us", "kd-in": "in"}
STATES = ("ACTIVE", "SUSPENDED", "DEACTIVATED", "COMPROMISED", "DESTROYED")


class SqliteKeyManager(KeyManager):
    """Software keystore. Each secret is sealed under the master key with the key reference as associated
    data, so rows cannot be swapped between references. A wrong master key fails loudly on first use."""

    def __init__(self, path=":memory:", master_key: bytes | None = None):
        if master_key is None or len(master_key) != 32:
            raise Invalid("a 32-byte master key is required")
        self._mk = master_key
        self.db = _connect(path)
        self._lock = threading.Lock()
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS keys(ref TEXT PRIMARY KEY, tenant TEXT, sov TEXT, alg TEXT, purpose TEXT, sealed BLOB,
                public BLOB, state TEXT, exportable INTEGER, domain TEXT, protection TEXT);
            CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, tenant TEXT, op TEXT, key_ref TEXT, ok INTEGER);
        """)
        if "at_ns" not in [r[1] for r in self.db.execute("PRAGMA table_info(audit)")]:
            try:
                self.db.execute("ALTER TABLE audit ADD COLUMN at_ns INTEGER")
            except sqlite3.OperationalError:              # another worker starting at the same moment was first
                pass

    def _log(self, ctx, op, ref, ok=True):
        self.db.execute("INSERT INTO audit(tenant, op, key_ref, ok, at_ns) VALUES(?,?,?,?,?)", (ctx.tenant, op, ref, int(ok), time.time_ns()))

    def prune_audit(self, before_ns):
        with self._lock:
            return self.db.execute("DELETE FROM audit WHERE at_ns < ?", (before_ns,)).rowcount

    def _get(self, ctx, ref):
        r = self.db.execute("SELECT tenant, sov, alg, purpose, sealed, public, state, exportable, domain, protection FROM keys WHERE ref=?",
                            (ref,)).fetchone()
        if r is None or r[0] != ctx.tenant:
            raise NotFound(ref)
        if r[1] != ctx.sovereign:
            raise Permission("key belongs to another sovereign domain")
        return {"ref": ref, "alg": r[2], "purpose": set(json.loads(r[3])), "sealed": r[4], "public": r[5] and bytes(r[5]),
                "state": r[6], "exportable": bool(r[7]), "domain": r[8], "protection": r[9]}

    def _secret(self, k):
        if k["sealed"] is None:
            raise Conflict("key material destroyed")
        blob = bytes(k["sealed"])
        try:
            return aead.open_(self._mk, blob[:12], blob[12:], k["ref"].encode())
        except ValueError as ex:
            raise Permission("key material cannot be unsealed (wrong master key or tampered row)") from ex

    @staticmethod
    def _usable(k, op):
        return k["state"] == "ACTIVE" or (k["state"] == "DEACTIVATED" and op in ("verify", "decrypt"))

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
        if protection != "SOFTWARE":
            raise Invalid(f"protection class {protection} not supported by this provider")
        if KEY_DOMAINS.get(key_domain) != ctx.sovereign:
            raise Permission("key domain is not in the caller's sovereign domain")
        secret, ref, nonce = secrets.token_bytes(32), f"key-{uuid.uuid4()}", secrets.token_bytes(12)
        public = ed25519.public_key(secret) if algorithm == "ED25519" else None
        if algorithm == "RSA-2048":
            k = rsa.generate(2048)
            secret, public = json.dumps({x: str(v) for x, v in k.items()}).encode(), der.rsa_spki(k["n"], k["e"])
        with self._lock:
            self.db.execute("INSERT INTO keys VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                            (ref, ctx.tenant, ctx.sovereign, algorithm, json.dumps(sorted(purpose)),
                             nonce + aead.seal(self._mk, nonce, secret, ref.encode()), public, "ACTIVE", int(exportable), key_domain, protection))
            self._log(ctx, "generate", ref)
        return ref

    def get_public(self, ctx, key_ref):
        with self._lock:
            k = self._get(ctx, key_ref)
        if k["public"] is None:
            raise Invalid("symmetric key has no public part")
        return k["public"]

    def export(self, ctx, key_ref):
        with self._lock:
            k = self._get(ctx, key_ref)
            self._log(ctx, "export", key_ref, ok=k["exportable"])
            if not k["exportable"]:
                raise Permission("key is non-exportable")
            return self._secret(k)

    def sign(self, ctx, key_ref, data):
        with self._lock:
            k = self._get(ctx, key_ref)
            if k["alg"] not in ("ED25519", "RSA-2048") or "SIGN" not in k["purpose"]:
                raise Invalid("key cannot sign")
            if not self._usable(k, "sign"):
                self._log(ctx, "sign", key_ref, ok=False)
                raise Conflict(f"key state {k['state']} does not allow signing")
            self._log(ctx, "sign", key_ref)
            secret = self._secret(k)
        if k["alg"] == "RSA-2048":
            return rsa.sign({x: int(v) for x, v in json.loads(secret).items()}, data)
        return ed25519.sign(secret, data)

    def verify(self, ctx, algorithm, public_key, data, signature):
        if algorithm == "RSA-2048":
            n, e = der.rsa_public_from_spki(public_key)
            return rsa.verify(n, e, data, signature)
        if algorithm != "ED25519":
            raise Invalid(f"unsupported algorithm {algorithm}")
        return ed25519.verify(public_key, data, signature)

    def encrypt(self, ctx, key_ref, plaintext, aad=b""):
        with self._lock:
            k = self._get(ctx, key_ref)
            if k["alg"] != "CHACHA20-POLY1305":
                raise Invalid("key cannot encrypt")
            if not self._usable(k, "encrypt"):
                raise Conflict(f"key state {k['state']} does not allow encryption")
            self._log(ctx, "encrypt", key_ref)
            secret = self._secret(k)
        nonce = secrets.token_bytes(12)
        return nonce + aead.seal(secret, nonce, plaintext, aad)

    def decrypt(self, ctx, key_ref, ciphertext, aad=b""):
        with self._lock:
            k = self._get(ctx, key_ref)
            if not self._usable(k, "decrypt"):
                raise Conflict(f"key state {k['state']} does not allow decryption")
            self._log(ctx, "decrypt", key_ref)
            secret = self._secret(k)
        try:
            return aead.open_(secret, ciphertext[:12], ciphertext[12:], aad)
        except ValueError as ex:
            raise Invalid("authentication failed") from ex

    def rotate(self, ctx, key_ref):
        with self._lock:
            k = self._get(ctx, key_ref)
        new = self.generate(ctx, k["alg"], k["purpose"], k["protection"], k["domain"], k["exportable"])
        with self._lock:
            self.db.execute("UPDATE keys SET state='DEACTIVATED' WHERE ref=?", (key_ref,))
            self._log(ctx, "rotate", key_ref)
        return new

    def set_state(self, ctx, key_ref, state):
        if state not in STATES:
            raise Invalid(state)
        with self._lock:
            k = self._get(ctx, key_ref)
            if k["state"] == "DESTROYED":
                raise Conflict("destroyed keys cannot change state")
            if state == "ACTIVE" and k["state"] != "SUSPENDED":
                raise Conflict(f"cannot reactivate from {k['state']}")
            if state == "DESTROYED":
                self.db.execute("UPDATE keys SET state=?, sealed=NULL WHERE ref=?", (state, key_ref))
            else:
                self.db.execute("UPDATE keys SET state=? WHERE ref=?", (state, key_ref))
            self._log(ctx, f"set_state:{state}", key_ref)

    def threshold_sign(self, ctx, key_refs, k, data):
        with self._lock:
            usable = {}
            for r in key_refs:
                try:
                    key = self._get(ctx, r)
                except (NotFound, Permission):
                    continue
                if self._usable(key, "sign") and key["alg"] == "ED25519":
                    usable[r] = key
            if len(usable) < k:
                raise Conflict("fewer than k usable keys")
            self._log(ctx, "threshold_sign", ",".join(key_refs))
            chosen = [(key["public"], self._secret(key)) for key in list(usable.values())[:k]]
        return [(pub, ed25519.sign(sec, data)) for pub, sec in chosen]

    def audit_log(self, ctx):
        with self._lock:
            rows = self.db.execute("SELECT tenant, op, key_ref, ok FROM audit WHERE tenant=? ORDER BY seq", (ctx.tenant,)).fetchall()
        return [{"tenant": t, "op": o, "key_ref": r, "ok": bool(ok)} for t, o, r, ok in rows]
