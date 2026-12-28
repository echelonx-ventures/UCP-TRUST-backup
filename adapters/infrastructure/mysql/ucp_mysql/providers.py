"""MySQL providers (8.0.29 or later) for AggregateStore (§25.1.1), LedgerStore (§25.1.2), SearchIndex (§25.4),
GraphStore (§25.5), WorkflowEngine (§25.6) and RateLimiter (§19.6).

A second, independently developed database engine behind the same contracts as the PostgreSQL providers, so that
neutrality is demonstrated rather than claimed (§25.9). The same conformance suites run unchanged against both.

Production notes:
- One server (or InnoDB Cluster) per sovereign domain gives physical residency; `placements` reports it.
- Each instance works inside one database (MySQL's schema), created with a binary collation so identifiers compare
  exactly, as they do in every other provider.
- Sessions run at READ COMMITTED; optimistic concurrency uses primary keys, compare-and-append uses row locks on a
  head row, ledger immutability uses triggers, and workflow claims use named locks that the server releases if the
  worker's connection dies.
- Documents are kept as text, byte for byte. Equality queries go through a field index table (`agg_fields`) that
  holds a digest of every scalar top-level field, so lookups are index probes (CT-AGG-06).
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
import uuid
from collections import deque
from contextlib import contextmanager
from urllib.parse import unquote, urlparse

import pymysql
from pymysql.constants import ER

from ucp_contracts import (GENESIS, ActivityFatal, ActivityRetryable, AggregateStore, Conflict, Edge, GraphStore, Invalid,
                           LedgerRecord, LedgerStore, NotFound, Permission, RateLimiter, SearchIndex, SimulatedCrash,
                           Unavailable,
                           WorkflowEngine, has_nul)
from ucp_kernel.migrations import Step, pending
from ucp_kernel.text import normalize_tokens

log = logging.getLogger("ucp.migrations")

_SCHEMA_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")
_CONFLICT_CODES = (ER.DUP_ENTRY, ER.LOCK_DEADLOCK, ER.LOCK_WAIT_TIMEOUT)


def _parse_dsn(dsn: str) -> dict:
    u = urlparse(dsn)
    if u.scheme not in ("mysql", "mysql+pymysql"):
        raise Invalid("MySQL DSN must look like mysql://user:password@host:port/")
    return {"host": u.hostname or "127.0.0.1", "port": u.port or 3306, "user": unquote(u.username or "root"),
            "password": unquote(u.password or "")}


class _My:
    """Autocommit connections bound to one database, one per thread, shared by the stores of a server (`share`)."""
    IDLE_CHECK_S = 5.0

    def __init__(self, dsn: str, schema: str, component: str, steps: list[Step], share: "_My | None" = None):
        if not _SCHEMA_RE.match(schema):
            raise Invalid("schema must be a lower-case SQL identifier")
        self.args, self.schema = _parse_dsn(dsn), schema
        self._local = share._local if share else threading.local()
        c = pymysql.connect(**self.args, autocommit=True, charset="utf8mb4")
        try:
            with c.cursor() as cur:
                cur.execute("SELECT GET_LOCK('ucp-ddl', 60)")          # several workers starting at once
                try:
                    self._upgrade(cur, component, steps)
                finally:
                    cur.execute("SELECT RELEASE_LOCK('ucp-ddl')")
        finally:
            c.close()

    def _upgrade(self, cur, component, steps) -> None:
        """MySQL commits each schema change on its own, so the statements of a step must be repeatable: one that stopped
        halfway is run again from its start."""
        cur.execute("SELECT 1 FROM information_schema.tables WHERE table_schema=%s AND table_name='schema_migrations'", (self.schema,))
        applied = {}
        if cur.fetchone():
            cur.execute(f"SELECT version, digest, breaking FROM `{self.schema}`.schema_migrations WHERE component=%s", (component,))
            applied = {v: (d, bool(b)) for v, d, b in cur.fetchall()}
        todo = pending(component, applied, steps)
        if not todo:
            return
        cur.execute(f"CREATE DATABASE IF NOT EXISTS `{self.schema}` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin")
        cur.execute(f"USE `{self.schema}`")
        cur.execute("CREATE TABLE IF NOT EXISTS schema_migrations(component VARCHAR(64), version INT, digest CHAR(32), breaking TINYINT, "
                    "applied_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(component, version))")
        for version, step in todo:
            for stmt in step.sql:
                cur.execute(stmt)
            cur.execute("INSERT INTO schema_migrations(component, version, digest, breaking) VALUES(%s,%s,%s,%s)",
                        (component, version, step.digest, int(step.breaking)))
            log.info("database upgraded: %s to version %d", component, version)

    def _connect(self):
        try:
            c = pymysql.connect(**self.args, database=self.schema, autocommit=True, charset="utf8mb4")
        except pymysql.OperationalError as e:
            raise Unavailable(f"the database accepts no connection: {e.args[-1]}") from None
        with c.cursor() as cur:
            cur.execute("SET SESSION TRANSACTION ISOLATION LEVEL READ COMMITTED")
        return c

    @property
    def conn(self):
        """This thread's connection; one idle for longer than IDLE_CHECK_S is pinged first (validate on borrow), so a
        connection the server dropped is replaced before a statement is sent on it."""
        c = getattr(self._local, "conn", None)
        now = time.monotonic()
        if c is not None and now - getattr(self._local, "used", now) > self.IDLE_CHECK_S:
            try:
                c.ping(reconnect=False)
            except pymysql.Error:
                c = None
        if c is None or not c.open:
            c = self._connect()
            self._local.conn = c
        self._local.used = now
        return c

    def q(self, sql: str, args=()) -> list[tuple]:
        with self.conn.cursor() as cur:
            cur.execute(sql, args)
            return list(cur.fetchall())

    def x(self, sql: str, args=()) -> int:
        with self.conn.cursor() as cur:
            return cur.execute(sql, args)

    @contextmanager
    def tx(self):
        """One transaction on this thread's connection; yields a cursor. Rolls back on any exception."""
        c = self.conn
        c.begin()
        try:
            with c.cursor() as cur:
                yield cur
            c.commit()
        except BaseException:
            try:
                c.rollback()
            except pymysql.Error:
                pass
            raise


def _is_conflict(ex: pymysql.Error) -> bool:
    return bool(ex.args) and ex.args[0] in _CONFLICT_CODES


def _in(n: int) -> str:
    return ",".join(["%s"] * n)


# ---- Aggregate Store --------------------------------------------------------------------------------
def _vkey(v) -> bytes | None:
    """Digest of a scalar under the contract's JSON equality (true is not 1; 1 equals 1.0). None for non-scalars."""
    if isinstance(v, bool):
        s = f"b:{v}"
    elif isinstance(v, (int, float)):
        s = f"n:{int(v)}" if isinstance(v, int) or v.is_integer() else f"n:{v!r}"
    elif isinstance(v, str):
        s = "s:" + v
    elif v is None:
        s = "z"
    else:
        return None
    return hashlib.sha256(s.encode()).digest()


def _jeq(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_jeq(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_jeq(x, y) for x, y in zip(a, b))
    return a == b


class MySqlAggregateStore(AggregateStore):
    DDL = [
        "CREATE TABLE IF NOT EXISTS agg_versions(tenant VARCHAR(128), sov VARCHAR(16), kind VARCHAR(96), uid VARCHAR(300), version INT, "
        "doc LONGTEXT NULL, tx_ns BIGINT, deleted TINYINT NOT NULL DEFAULT 0, PRIMARY KEY(tenant, sov, kind, uid, version))",
        "CREATE TABLE IF NOT EXISTS agg_latest(tenant VARCHAR(128), sov VARCHAR(16), kind VARCHAR(96), uid VARCHAR(300), version INT, "
        "doc LONGTEXT NULL, deleted TINYINT NOT NULL, PRIMARY KEY(tenant, sov, kind, uid))",
        "CREATE TABLE IF NOT EXISTS agg_fields(tenant VARCHAR(128), sov VARCHAR(16), kind VARCHAR(96), field VARCHAR(96), vkey BINARY(32), "
        "uid VARCHAR(300), PRIMARY KEY(tenant, sov, kind, field, vkey, uid), INDEX agg_fields_uid(tenant, sov, kind, uid))",
        "CREATE TABLE IF NOT EXISTS agg_outbox(seq BIGINT AUTO_INCREMENT PRIMARY KEY, id CHAR(36) UNIQUE, tenant VARCHAR(128), "
        "sov VARCHAR(16), entry LONGTEXT, INDEX agg_outbox_ctx(tenant, sov, seq))",
    ]

    def __init__(self, dsn: str, schema: str = "ucp", placements: dict | None = None, clock=None, share: _My | None = None):
        self.db = _My(dsn, schema, "aggregates", [Step(tuple(self.DDL))], share)
        self._fault = None
        self._placements = placements or {"eu": "eu-west-a", "us": "us-east-a", "in": "in-south-a"}
        c = iter(range(1_700_000_000_000_000_000, 2**62, 1_000))
        self._clock = clock or (lambda: next(c))

    def inject_fault(self, point):
        self._fault = point

    def load(self, ctx, kind, uid):
        if not isinstance(uid, str) or has_nul(kind, uid):
            raise NotFound(repr(uid))
        r = self.db.q("SELECT doc, version FROM agg_latest WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s AND deleted=0",
                      (ctx.tenant, ctx.sovereign, kind, uid))
        if not r:
            raise NotFound(uid)
        return json.loads(r[0][0]), r[0][1]

    def load_as_of(self, ctx, kind, uid, tx_time_ns):
        if not isinstance(uid, str) or has_nul(kind, uid):
            raise NotFound(repr(uid))
        r = self.db.q("SELECT doc, deleted FROM agg_versions WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s AND tx_ns<=%s "
                      "ORDER BY version DESC LIMIT 1", (ctx.tenant, ctx.sovereign, kind, uid, tx_time_ns))
        if not r or r[0][1]:
            raise NotFound(uid)
        return json.loads(r[0][0])

    def save(self, ctx, kind, uid, expected_version, document, outbox):
        if has_nul(kind, uid, document):
            raise Invalid("NUL characters are not allowed")
        if not ctx.tenant:
            raise Invalid("tenant required")
        key = (ctx.tenant, ctx.sovereign, kind, uid)
        doc = json.dumps(document)
        try:
            with self.db.tx() as cur:
                cur.execute("SELECT version, deleted FROM agg_latest WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s FOR UPDATE", key)
                r = cur.fetchone()
                current, live = (r[0], not r[1]) if r else (0, False)
                if expected_version == 0 and live:
                    raise Conflict("already exists")
                if expected_version != 0 and (not live or current != expected_version):
                    raise Conflict(f"version {current} != expected {expected_version}")
                cur.execute("INSERT INTO agg_versions VALUES(%s,%s,%s,%s,%s,%s,%s,0)", (*key, current + 1, doc, self._clock()))
                cur.execute("INSERT INTO agg_latest VALUES(%s,%s,%s,%s,%s,%s,0) AS n ON DUPLICATE KEY UPDATE version=n.version, "
                            "doc=n.doc, deleted=0", (*key, current + 1, doc))
                cur.execute("DELETE FROM agg_fields WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s", key)
                rows = [(ctx.tenant, ctx.sovereign, kind, f, vk, uid) for f, v in document.items()
                        if len(f) <= 96 and (vk := _vkey(v)) is not None]
                if rows:
                    cur.executemany("INSERT INTO agg_fields VALUES(%s,%s,%s,%s,%s,%s)", rows)
                if self._fault == "after_document_write":
                    self._fault = None
                    raise SimulatedCrash("crash between document and outbox write")
                for o in outbox:
                    cur.execute("INSERT INTO agg_outbox(id, tenant, sov, entry) VALUES(%s,%s,%s,%s)",
                                (str(uuid.uuid4()), ctx.tenant, ctx.sovereign, json.dumps(o)))
                return current + 1
        except pymysql.Error as ex:
            if _is_conflict(ex):
                raise Conflict("concurrent write") from None
            raise

    def delete(self, ctx, kind, uid, expected_version, mode="TOMBSTONE"):
        key = (ctx.tenant, ctx.sovereign, kind, uid)
        with self.db.tx() as cur:
            cur.execute("SELECT version, deleted FROM agg_latest WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s FOR UPDATE", key)
            r = cur.fetchone()
            if r is None or r[1]:
                raise NotFound(uid)
            if r[0] != expected_version:
                raise Conflict("version mismatch")
            if mode == "HARD":
                cur.execute("DELETE FROM agg_versions WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s", key)
            cur.execute("INSERT INTO agg_versions VALUES(%s,%s,%s,%s,%s,NULL,%s,1)", (*key, expected_version + 1, self._clock()))
            cur.execute("UPDATE agg_latest SET version=%s, doc=NULL, deleted=1 WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s",
                        (expected_version + 1, *key))
            cur.execute("DELETE FROM agg_fields WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s", key)

    def query(self, ctx, kind, field_name, value):
        if has_nul(kind, field_name, value):
            return []
        vk = _vkey(value)
        if vk is not None and len(field_name) <= 96:
            rows = self.db.q("SELECT uid FROM agg_fields WHERE tenant=%s AND sov=%s AND kind=%s AND field=%s AND vkey=%s ORDER BY uid",
                             (ctx.tenant, ctx.sovereign, kind, field_name, vk))
            return [r[0] for r in rows]
        # lists and objects are not indexed: compare documents directly
        rows = self.db.q("SELECT uid, doc FROM agg_latest WHERE tenant=%s AND sov=%s AND kind=%s AND deleted=0",
                         (ctx.tenant, ctx.sovereign, kind))
        return sorted(u for u, d in rows if field_name in (doc := json.loads(d)) and _jeq(doc[field_name], value))

    def read_outbox(self, ctx):
        rows = self.db.q("SELECT id, entry FROM agg_outbox WHERE tenant=%s AND sov=%s ORDER BY seq", (ctx.tenant, ctx.sovereign))
        return [{"id": i, "entry": json.loads(e)} for i, e in rows]

    def ack_outbox(self, ctx, entry_ids):
        ids = list(entry_ids)
        for i in range(0, len(ids), 500):
            part = ids[i:i + 500]
            self.db.x(f"DELETE FROM agg_outbox WHERE tenant=%s AND sov=%s AND id IN ({_in(len(part))})", (ctx.tenant, ctx.sovereign, *part))

    def prune_versions(self, ctx, before_ns, limit=5000):
        with self.db.tx() as cur:
            cur.execute("SELECT o.tenant, o.sov, o.kind, o.uid, o.version FROM agg_versions o JOIN agg_versions n ON n.tenant=o.tenant AND n.sov=o.sov AND "
                        "n.kind=o.kind AND n.uid=o.uid AND n.version=o.version+1 WHERE o.tenant=%s AND o.sov=%s AND o.tx_ns<%s AND n.tx_ns<=%s LIMIT %s",
                        (ctx.tenant, ctx.sovereign, before_ns, before_ns, limit))
            rows = cur.fetchall()
            if rows:
                cur.executemany("DELETE FROM agg_versions WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s AND version=%s", rows)
        return len(rows)

    def purge(self, ctx, kind, before_ns, limit=5000):
        which, args = ("l.deleted=1", ()) if kind is None else ("l.kind=%s", (kind,))
        with self.db.tx() as cur:
            cur.execute("SELECT l.tenant, l.sov, l.kind, l.uid FROM agg_latest l JOIN agg_versions v ON v.tenant=l.tenant AND v.sov=l.sov AND v.kind=l.kind "
                        f"AND v.uid=l.uid AND v.version=l.version WHERE l.tenant=%s AND l.sov=%s AND {which} AND v.tx_ns<%s LIMIT %s FOR UPDATE OF l SKIP LOCKED",
                        (ctx.tenant, ctx.sovereign, *args, before_ns, limit))
            rows = cur.fetchall()
            for t in ("agg_latest", "agg_versions", "agg_fields") if rows else ():
                cur.executemany(f"DELETE FROM {t} WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s", rows)
        return len(rows)

    def placement(self, ctx):
        return self._placements[ctx.sovereign]


# ---- Ledger Store --------------------------------------------------------------------------------------
_GUARD_UPDATE = ("CREATE TRIGGER IF NOT EXISTS led_no_update BEFORE UPDATE ON led_records FOR EACH ROW "
                 "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'ledger records are immutable'")
_GUARD_DELETE = ("CREATE TRIGGER IF NOT EXISTS led_no_delete BEFORE DELETE ON led_records FOR EACH ROW "
                 "BEGIN IF COALESCE(@ucp_ledger_delete, '') <> 'on' THEN "
                 "SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'ledger records can only be removed by retention-checked segment deletion'; "
                 "END IF; END")


class MySqlLedgerStore(LedgerStore):
    DDL = [
        "CREATE TABLE IF NOT EXISTS led_records(tenant VARCHAR(128), sov VARCHAR(16), seg VARCHAR(255), pos BIGINT, data LONGBLOB, "
        "prev VARBINARY(64), hash VARBINARY(64), PRIMARY KEY(tenant, sov, seg, pos))",
        "CREATE TABLE IF NOT EXISTS led_heads(tenant VARCHAR(128), sov VARCHAR(16), seg VARCHAR(255), pos BIGINT, hash VARBINARY(64), "
        "PRIMARY KEY(tenant, sov, seg))",
        "CREATE TABLE IF NOT EXISTS led_locks(tenant VARCHAR(128), sov VARCHAR(16), seg VARCHAR(255), until_ns BIGINT, PRIMARY KEY(tenant, sov, seg))",
        "CREATE TABLE IF NOT EXISTS led_seals(ref VARCHAR(64) PRIMARY KEY, tenant VARCHAR(128), sov VARCHAR(16), seg VARCHAR(255), "
        "upto BIGINT, body LONGBLOB)",
        "CREATE TABLE IF NOT EXISTS led_payloads(tenant VARCHAR(128), ref VARCHAR(64), data LONGBLOB, PRIMARY KEY(tenant, ref))",
        _GUARD_UPDATE, _GUARD_DELETE,
    ]
    INDEX = [
        "CREATE TABLE IF NOT EXISTS led_terms(tenant VARCHAR(128), sov VARCHAR(16), seg VARCHAR(255), term VARCHAR(64), pos BIGINT, "
        "PRIMARY KEY(tenant, sov, seg, term, pos))",
        "CREATE TABLE IF NOT EXISTS led_indexed(tenant VARCHAR(128), sov VARCHAR(16), seg VARCHAR(255), upto BIGINT, PRIMARY KEY(tenant, sov, seg))",
    ]

    def __init__(self, dsn: str, schema: str = "ucp", share: _My | None = None):
        self.db = _My(dsn, schema, "ledger", [Step(tuple(self.DDL)), Step(tuple(self.INDEX))], share)
        self._fault = None

    def inject_fault(self, point):
        self._fault = point

    def head(self, ctx, segment):
        r = self.db.q("SELECT pos, hash FROM led_heads WHERE tenant=%s AND sov=%s AND seg=%s", (ctx.tenant, ctx.sovereign, segment))
        return (r[0][0], bytes(r[0][1])) if r else (-1, GENESIS)

    def append(self, ctx, segment, data, expected_prev_hash):
        k = (ctx.tenant, ctx.sovereign, segment)
        # the head row exists before the transaction, so concurrent appenders queue on its row lock (no gap locks)
        self.db.x("INSERT IGNORE INTO led_heads VALUES(%s,%s,%s,-1,%s)", (*k, GENESIS))
        try:
            with self.db.tx() as cur:
                cur.execute("SELECT pos, hash FROM led_heads WHERE tenant=%s AND sov=%s AND seg=%s FOR UPDATE", k)
                pos, head = cur.fetchone()
                head = bytes(head)
                if expected_prev_hash is not None and expected_prev_hash != head:
                    raise Conflict("expected_prev_hash does not match head")
                h = hashlib.sha256(head + data).digest()
                cur.execute("INSERT INTO led_records VALUES(%s,%s,%s,%s,%s,%s,%s)", (*k, pos + 1, bytes(data), head, h))
                cur.execute("UPDATE led_heads SET pos=%s, hash=%s WHERE tenant=%s AND sov=%s AND seg=%s", (pos + 1, h, *k))
                if self._fault == "before_commit":
                    self._fault = None
                    raise SimulatedCrash("crash before ledger commit")
                return pos + 1, h
        except pymysql.Error as ex:
            if _is_conflict(ex):
                raise Conflict("concurrent append") from None
            raise

    def read(self, ctx, segment, from_position=0, limit=1000):
        rows = self.db.q("SELECT pos, data, prev, hash FROM led_records WHERE tenant=%s AND sov=%s AND seg=%s AND pos>=%s "
                         "ORDER BY pos LIMIT %s", (ctx.tenant, ctx.sovereign, segment, from_position, limit))
        return [LedgerRecord(p, bytes(d), bytes(pr), bytes(h)) for p, d, pr, h in rows]

    def seal(self, ctx, segment, up_to_position, seal_bytes):
        if up_to_position > self.head(ctx, segment)[0]:
            raise Invalid("seal beyond head")
        ref = f"seal-{uuid.uuid4()}"
        self.db.x("INSERT INTO led_seals VALUES(%s,%s,%s,%s,%s,%s)", (ref, ctx.tenant, ctx.sovereign, segment, up_to_position, bytes(seal_bytes)))
        return ref

    def retention_lock(self, ctx, segment, until_ns):
        self.db.x("INSERT INTO led_locks VALUES(%s,%s,%s,%s) AS n ON DUPLICATE KEY UPDATE until_ns=GREATEST(led_locks.until_ns, n.until_ns)",
                  (ctx.tenant, ctx.sovereign, segment, until_ns))

    def delete_segment(self, ctx, segment, now_ns):
        k = (ctx.tenant, ctx.sovereign, segment)
        with self.db.tx() as cur:
            cur.execute("SELECT until_ns FROM led_locks WHERE tenant=%s AND sov=%s AND seg=%s FOR UPDATE", k)
            r = cur.fetchone()
            if r and r[0] > now_ns:
                raise Permission("segment is under retention lock")
            cur.execute("SET @ucp_ledger_delete = 'on'")
            try:
                cur.execute("DELETE FROM led_records WHERE tenant=%s AND sov=%s AND seg=%s", k)
                for t in ("led_heads", "led_terms", "led_indexed"):
                    cur.execute(f"DELETE FROM {t} WHERE tenant=%s AND sov=%s AND seg=%s", k)
            finally:
                cur.execute("SET @ucp_ledger_delete = NULL")

    def indexed_to(self, ctx, segment):
        r = self.db.q("SELECT upto FROM led_indexed WHERE tenant=%s AND sov=%s AND seg=%s", (ctx.tenant, ctx.sovereign, segment))
        return r[0][0] if r else 0

    def index(self, ctx, segment, from_position, to_position, entries):
        k = (ctx.tenant, ctx.sovereign, segment)
        self.db.x("INSERT IGNORE INTO led_indexed VALUES(%s,%s,%s,0)", k)
        with self.db.tx() as cur:
            cur.execute("SELECT upto FROM led_indexed WHERE tenant=%s AND sov=%s AND seg=%s FOR UPDATE", k)
            if cur.fetchone()[0] != from_position:
                return False
            cur.execute("UPDATE led_indexed SET upto=%s WHERE tenant=%s AND sov=%s AND seg=%s", (to_position, *k))
            if entries:
                cur.executemany("INSERT IGNORE INTO led_terms VALUES(%s,%s,%s,%s,%s)", [(*k, t, p) for t, p in entries])
            return True

    def find(self, ctx, segment, term, before=None, limit=1000):
        return [r[0] for r in self.db.q("SELECT pos FROM led_terms WHERE tenant=%s AND sov=%s AND seg=%s AND term=%s AND pos<%s ORDER BY pos DESC LIMIT %s",
                                        (ctx.tenant, ctx.sovereign, segment, term, 2**62 if before is None else before, limit))]

    def read_at(self, ctx, segment, positions):
        if not positions:
            return []
        rows = self.db.q("SELECT pos, data, prev, hash FROM led_records WHERE tenant=%s AND sov=%s AND seg=%s AND pos IN %s ORDER BY pos",
                         (ctx.tenant, ctx.sovereign, segment, tuple(positions)))
        return [LedgerRecord(p, bytes(d), bytes(pr), bytes(h)) for p, d, pr, h in rows]

    def put_payload(self, ctx, data):
        ref = f"payload-{uuid.uuid4()}"
        self.db.x("INSERT INTO led_payloads VALUES(%s,%s,%s)", (ctx.tenant, ref, bytes(data)))
        return ref

    def get_payload(self, ctx, ref):
        r = self.db.q("SELECT data FROM led_payloads WHERE tenant=%s AND ref=%s", (ctx.tenant, ref))
        return bytes(r[0][0]) if r else None

    def shred_payload(self, ctx, ref):
        self.db.x("DELETE FROM led_payloads WHERE tenant=%s AND ref=%s", (ctx.tenant, ref))

    def _tamper(self, ctx, segment, position, data):
        # An attacker with administrative access drops the guard and rewrites a record.
        self.db.x("DROP TRIGGER IF EXISTS led_no_update")
        try:
            self.db.x("UPDATE led_records SET data=%s WHERE tenant=%s AND sov=%s AND seg=%s AND pos=%s",
                      (bytes(data), ctx.tenant, ctx.sovereign, segment, position))
        finally:
            self.db.x(_GUARD_UPDATE)


# ---- Graph Store ----------------------------------------------------------------------------------------
NEGATIVE = ("BLOCKED", "CONFLICTS_WITH", "EXCLUDED_FROM")


class MySqlGraphStore(GraphStore):
    """Edge versions are valid between the write token that added them and the one that replaced or removed them.
    Tokens come from a single counter row, so they commit in order and a view at any token is consistent."""
    DDL = [
        "CREATE TABLE IF NOT EXISTS grf_counter(id TINYINT PRIMARY KEY, tok BIGINT NOT NULL)",
        "INSERT IGNORE INTO grf_counter VALUES(1, 0)",
        "CREATE TABLE IF NOT EXISTS grf_writes(tok BIGINT PRIMARY KEY, tenant VARCHAR(128), sov VARCHAR(16), op VARCHAR(8), edge_id VARCHAR(255))",
        "CREATE TABLE IF NOT EXISTS grf_edges(tenant VARCHAR(128), sov VARCHAR(16), edge_id VARCHAR(255), added BIGINT, removed BIGINT NULL, "
        "type VARCHAR(64), src VARCHAR(300), dst VARCHAR(300), valid_from BIGINT NULL, valid_until BIGINT NULL, verified TINYINT, "
        "INDEX grf_src(tenant, sov, src, type), INDEX grf_id(tenant, sov, edge_id, removed))",
    ]

    def __init__(self, dsn: str, schema: str = "ucp", lag: int = 0, max_fanout: int = 10_000, max_depth: int = 6, share: _My | None = None):
        self.db = _My(dsn, schema, "graph", [Step(tuple(self.DDL))], share)
        self._lag, self._max_fanout, self._max_depth = lag, max_fanout, max_depth

    def _write(self, cur, ctx, op, edge_id):
        cur.execute("SELECT tok FROM grf_counter WHERE id=1 FOR UPDATE")
        tok = cur.fetchone()[0] + 1
        cur.execute("UPDATE grf_counter SET tok=%s WHERE id=1", (tok,))
        cur.execute("INSERT INTO grf_writes VALUES(%s,%s,%s,%s,%s)", (tok, ctx.tenant, ctx.sovereign, op, edge_id))
        cur.execute("UPDATE grf_edges SET removed=%s WHERE tenant=%s AND sov=%s AND edge_id=%s AND removed IS NULL",
                    (tok, ctx.tenant, ctx.sovereign, edge_id))
        return tok

    def upsert_edge(self, ctx, edge):
        with self.db.tx() as cur:
            tok = self._write(cur, ctx, "upsert", edge.edge_id)
            cur.execute("INSERT INTO grf_edges VALUES(%s,%s,%s,%s,NULL,%s,%s,%s,%s,%s,%s)",
                        (ctx.tenant, ctx.sovereign, edge.edge_id, tok, edge.edge_type, edge.src, edge.dst, edge.valid_from,
                         edge.valid_until, int(bool(edge.verified))))
            return tok

    def remove_edge(self, ctx, edge_id):
        with self.db.tx() as cur:
            return self._write(cur, ctx, "remove", edge_id)

    def _edges(self, ctx, upto, where, args, as_of):
        rows = self.db.q("SELECT edge_id, type, src, dst, valid_from, valid_until, verified FROM grf_edges WHERE tenant=%s AND sov=%s "
                         "AND added<=%s AND (removed IS NULL OR removed>%s) AND " + where, (ctx.tenant, ctx.sovereign, upto, upto, *args))
        out = []
        for eid, t, s, d, vf, vu, ver in rows:
            if as_of is None or ((vf is None or as_of >= vf) and (vu is None or as_of < vu)):
                out.append(Edge(eid, t, s, d, vf, vu, bool(ver)))
        return out

    def check(self, ctx, src, edge_types, dst, max_depth, as_of=None, token=None):
        if not 1 <= max_depth <= self._max_depth:
            raise Invalid(f"max_depth must be 1..{self._max_depth}")
        latest = self.db.q("SELECT tok FROM grf_counter WHERE id=1")[0][0]
        upto = max(0, latest - self._lag)
        if token is not None:
            if token > latest:
                raise Invalid("token from the future")
            upto = max(upto, token)
        neg = list(NEGATIVE)
        if self._edges(ctx, upto, f"type IN ({_in(len(neg))}) AND ((src=%s AND dst=%s) OR (src=%s AND dst=%s))",
                       (*neg, src, dst, dst, src), as_of):
            return False, upto
        types = sorted(set(edge_types) - set(NEGATIVE))
        seen, frontier, visited = {src}, deque([(src, 0)]), 0
        while frontier and types:
            n, d = frontier.popleft()
            if d >= max_depth:
                continue
            for e in self._edges(ctx, upto, f"src=%s AND verified=1 AND type IN ({_in(len(types))})", (n, *types), as_of):
                visited += 1
                if visited > self._max_fanout:
                    return None, upto
                if e.dst == dst:
                    return True, upto
                if e.dst not in seen:
                    seen.add(e.dst)
                    frontier.append((e.dst, d + 1))
        return False, upto


# ---- Workflow Engine -----------------------------------------------------------------------------------
class MySqlWorkflowEngine(WorkflowEngine):
    """Durable execution with competing workers: a worker claims an instance with a named lock (GET_LOCK, released by the
    server if the worker's connection dies), commits after every step, and skips instances another worker holds.
    Signals and cancellation live in their own columns, so a worker's step commit never overwrites them."""
    MAX_ATTEMPTS = 3
    DDL = [
        "CREATE TABLE IF NOT EXISTS wf_definitions(id VARCHAR(200), version INT, body LONGTEXT, PRIMARY KEY(id, version))",
        "CREATE TABLE IF NOT EXISTS wf_instances(id VARCHAR(300) PRIMARY KEY, state VARCHAR(16), body LONGTEXT, "
        "signals LONGTEXT NOT NULL, cancel_reason TEXT NULL, INDEX wf_runnable(state))",
    ]

    def __init__(self, dsn: str, activities: dict, schema: str = "ucp", share: _My | None = None):
        self.db = _My(dsn, schema, "workflow", [Step(tuple(self.DDL))], share)
        self.activities = activities
        self.crash_after_activity = None

    def register(self, definition):
        for s in definition["steps"]:
            if s.get("type", "activity") == "activity" and s["activity"] not in self.activities:
                raise Invalid(f"unknown activity {s['activity']}")
        try:
            self.db.x("INSERT INTO wf_definitions VALUES(%s,%s,%s)", (definition["id"], int(definition["version"]), json.dumps(definition)))
        except pymysql.IntegrityError:
            raise Conflict("definition version already registered") from None

    def start(self, ctx, definition_id, instance_id, input):
        r = self.db.q("SELECT MAX(version) FROM wf_definitions WHERE id=%s", (definition_id,))
        if r[0][0] is None:
            raise NotFound(definition_id)
        inst = {"tenant": ctx.tenant, "definition_id": definition_id, "definition_version": r[0][0], "step": 0, "state": "RUNNING",
                "input": input, "outputs": {}, "history": [], "completed": [], "compensated": [], "attempts": 0, "wait_until": None}
        self.db.x("INSERT IGNORE INTO wf_instances VALUES(%s,'RUNNING',%s,'{}',NULL)", (instance_id, json.dumps(inst)))
        return instance_id

    def _lock_name(self, iid):
        return "ucp-wf-" + hashlib.sha256(f"{self.db.schema}/{iid}".encode()).hexdigest()[:40]

    def tick(self, now_ns):
        for (iid,) in self.db.q("SELECT id FROM wf_instances WHERE state IN ('RUNNING','WAITING') ORDER BY id"):
            if self.db.q("SELECT GET_LOCK(%s, 0)", (self._lock_name(iid),))[0][0] != 1:
                continue                                  # another worker is advancing it
            try:
                self._advance(iid, now_ns)
            finally:
                self.db.q("SELECT RELEASE_LOCK(%s)", (self._lock_name(iid),))

    def _load(self, iid):
        r = self.db.q("SELECT body, signals, cancel_reason FROM wf_instances WHERE id=%s", (iid,))
        if not r:
            raise NotFound(iid)
        inst = json.loads(r[0][0])
        inst["signals"], inst["cancel"] = json.loads(r[0][1]), r[0][2]
        return inst

    def _save(self, iid, inst):
        body = {k: v for k, v in inst.items() if k not in ("signals", "cancel")}
        self.db.x("UPDATE wf_instances SET state=%s, body=%s WHERE id=%s", (inst["state"], json.dumps(body), iid))

    def _advance(self, iid, now_ns):
        inst = self._load(iid)
        steps = json.loads(self.db.q("SELECT body FROM wf_definitions WHERE id=%s AND version=%s",
                                     (inst["definition_id"], inst["definition_version"]))[0][0])["steps"]
        while inst["state"] in ("RUNNING", "WAITING"):
            fresh = self._load(iid)                       # signals and cancellation arrive from other connections
            inst["signals"], inst["cancel"] = fresh["signals"], fresh["cancel"]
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
                out = self.activities[s["activity"]]({"idempotency_key": f"{iid}:{s['name']}", "input": inst["input"], "outputs": inst["outputs"]})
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

    def signal(self, instance_id, name, payload):
        with self.db.tx() as cur:
            cur.execute("SELECT signals FROM wf_instances WHERE id=%s FOR UPDATE", (instance_id,))
            r = cur.fetchone()
            if r is None:
                raise NotFound(instance_id)
            cur.execute("UPDATE wf_instances SET signals=%s WHERE id=%s", (json.dumps({**json.loads(r[0]), name: payload}), instance_id))

    def cancel(self, instance_id, reason):
        with self.db.tx() as cur:
            cur.execute("SELECT id FROM wf_instances WHERE id=%s FOR UPDATE", (instance_id,))
            if cur.fetchone() is None:
                raise NotFound(instance_id)
            cur.execute("UPDATE wf_instances SET cancel_reason=%s WHERE id=%s", (reason, instance_id))

    def query(self, instance_id):
        return self._load(instance_id)


# ---- Search Index -----------------------------------------------------------------------------------------------------
def _like_prefix(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class MySqlSearchIndex(SearchIndex):
    """Inverted index in InnoDB. Tokens use a binary collation, so a prefix term is a range scan of the primary key."""
    DDL = [
        "CREATE TABLE IF NOT EXISTS search_docs(tenant VARCHAR(128), sov VARCHAR(16), coll VARCHAR(96), doc VARCHAR(300), purposes JSON, "
        "PRIMARY KEY(tenant, sov, coll, doc))",
        "CREATE TABLE IF NOT EXISTS search_tokens(tenant VARCHAR(128), sov VARCHAR(16), coll VARCHAR(96), token VARCHAR(191), doc VARCHAR(300), "
        "PRIMARY KEY(tenant, sov, coll, token, doc))",
    ]

    def __init__(self, dsn: str, schema: str = "ucp", share: _My | None = None):
        self.db = _My(dsn, schema, "search", [Step(tuple(self.DDL))], share)

    def index(self, ctx, collection, doc_id, fields, classification, purposes):
        if classification == "SECRET":
            raise Invalid("secrets must not be indexed")
        toks = sorted({t[:191] for v in fields.values() for t in normalize_tokens(str(v))})
        k = (ctx.tenant, ctx.sovereign, collection)
        with self.db.tx() as cur:
            cur.execute("DELETE FROM search_tokens WHERE tenant=%s AND sov=%s AND coll=%s AND doc=%s", (*k, doc_id))
            cur.execute("INSERT INTO search_docs VALUES(%s,%s,%s,%s,%s) AS n ON DUPLICATE KEY UPDATE purposes=n.purposes",
                        (*k, doc_id, json.dumps(sorted(purposes))))
            if toks:
                cur.executemany("INSERT IGNORE INTO search_tokens VALUES(%s,%s,%s,%s,%s)", [(*k, t, doc_id) for t in toks])

    def delete(self, ctx, collection, doc_id):
        k = (ctx.tenant, ctx.sovereign, collection, doc_id)
        with self.db.tx() as cur:
            cur.execute("DELETE FROM search_tokens WHERE tenant=%s AND sov=%s AND coll=%s AND doc=%s", k)
            cur.execute("DELETE FROM search_docs WHERE tenant=%s AND sov=%s AND coll=%s AND doc=%s", k)

    def search(self, ctx, collection, text, purpose, limit=None):
        if not purpose:
            raise Invalid("purpose required")
        terms = sorted(set(normalize_tokens(text)), key=len, reverse=True)
        if not terms:
            return []
        sql = ("SELECT d.doc FROM search_docs d WHERE d.tenant=%s AND d.sov=%s AND d.coll=%s AND JSON_CONTAINS(d.purposes, JSON_QUOTE(%s)) AND " +
               " AND ".join(["EXISTS (SELECT 1 FROM search_tokens t WHERE t.tenant=d.tenant AND t.sov=d.sov AND t.coll=d.coll AND t.doc=d.doc "
                             "AND t.token LIKE %s ESCAPE '\\\\')"] * len(terms)) + " ORDER BY d.doc" + (" LIMIT %s" if limit else ""))
        args = [ctx.tenant, ctx.sovereign, collection, purpose, *(_like_prefix(w[:191]) for w in terms)] + ([limit] if limit else [])
        return [r[0] for r in self.db.q(sql, args)]


# ---- Rate Limiter ------------------------------------------------------------------------------------------------------
class MySqlRateLimiter(RateLimiter):
    """Token buckets in one InnoDB table; a take locks the bucket's row, so every process sharing the database agrees.
    Keys are namespaced by `prefix`, like the Redis provider's, so deployments can share a table."""
    DDL = ["CREATE TABLE IF NOT EXISTS rl_buckets(k VARCHAR(255) PRIMARY KEY, tokens DOUBLE NOT NULL, last_ns BIGINT NOT NULL)"]

    def __init__(self, dsn: str, schema: str = "ucp", prefix: str = "ucp", share: _My | None = None):
        self.db = _My(dsn, schema, "limits", [Step(tuple(self.DDL))], share)
        self.prefix = prefix

    def _k(self, key: str) -> str:
        k = f"{self.prefix}:{key}"
        return k if len(k) <= 255 else f"{self.prefix}:#" + hashlib.sha256(key.encode()).hexdigest()

    @staticmethod
    def _check(rate, burst, cost):
        if rate <= 0 or burst <= 0 or cost <= 0 or cost > burst:
            raise Invalid("rate, burst and cost must be positive, cost ≤ burst")

    def take(self, key, rate, burst, now_ns, cost=1.0):
        self._check(rate, burst, cost)
        key = self._k(key)
        self.db.x("INSERT IGNORE INTO rl_buckets VALUES(%s,%s,%s)", (key, float(burst), now_ns))
        for _ in range(5):
            try:
                with self.db.tx() as cur:
                    cur.execute("SELECT tokens, last_ns FROM rl_buckets WHERE k=%s FOR UPDATE", (key,))
                    tokens, last = cur.fetchone()
                    tokens = min(burst, tokens + max(0, now_ns - last) / 1e9 * rate)
                    ok = tokens >= cost
                    retry = 0.0 if ok else (cost - tokens) / rate
                    cur.execute("UPDATE rl_buckets SET tokens=%s, last_ns=%s WHERE k=%s",
                                (tokens - cost if ok else tokens, max(last, now_ns), key))   # a lagging clock never earns a refill
                    return ok, retry
            except pymysql.OperationalError as ex:
                if not _is_conflict(ex):
                    raise
        raise Conflict("rate limiter bucket under too much contention")

    def available(self, key, rate, burst, now_ns):
        r = self.db.q("SELECT tokens, last_ns FROM rl_buckets WHERE k=%s", (self._k(key),))
        if not r:
            return float(burst)
        tokens, last = r[0]
        return min(burst, tokens + max(0, now_ns - last) / 1e9 * rate)
