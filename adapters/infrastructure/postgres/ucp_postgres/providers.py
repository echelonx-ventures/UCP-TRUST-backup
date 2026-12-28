"""PostgreSQL providers for AggregateStore (§25.1.1), LedgerStore (§25.1.2), GraphStore (§25.5) and
WorkflowEngine (§25.6).

Production notes:
- One database (or cluster) per sovereign domain gives physical residency; `placements` reports where each
  sovereign's data lives and must match the deployment.
- Each instance works inside one schema, so several deployments (or test runs) can share a server.
- Tables are created and changed by versioned steps (ucp_kernel.migrations): append a Step, never edit one.
- Connections are per thread; transactions use the server's own guarantees (unique keys for optimistic
  concurrency, row and advisory locks for compare-and-append and workflow claims, a trigger for ledger
  immutability).
"""
from __future__ import annotations

import hashlib
import itertools
import json
import logging
import re
import threading
import time
import uuid
from collections import deque

import psycopg
from psycopg import errors as pgerr

from ucp_contracts import (GENESIS, ActivityFatal, ActivityRetryable, AggregateStore, Conflict, Edge, GraphStore, Invalid,
                           LedgerRecord, LedgerStore, NotFound, Permission, SimulatedCrash, Unavailable, WorkflowEngine)
from ucp_contracts import SearchIndex, has_nul
from ucp_kernel.migrations import Step, pending
from ucp_kernel.text import normalize_tokens

log = logging.getLogger("ucp.migrations")

_SCHEMA_RE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


class _Pg:
    """Autocommit connections bound to one schema, one per thread. The stores of a server share them (`share`), so a server
    uses at most one connection per working thread, however many stores it has; the number of threads is the pool size.
    No store calls another one inside a transaction, so sharing is safe."""

    def __init__(self, dsn: str, schema: str, component: str, steps: list[Step], share: "_Pg | None" = None):
        if not _SCHEMA_RE.match(schema):
            raise Invalid("schema must be a lower-case SQL identifier")
        self.dsn, self.schema = dsn, schema
        self.search_path = share.search_path if share else schema
        self._local = share._local if share else threading.local()
        with psycopg.connect(dsn, autocommit=True) as c:
            self._upgrade(c, component, steps)

    def _applied(self, c, component) -> dict:
        return {v: (d, b) for v, d, b in c.execute(f"SELECT version, digest, breaking FROM {self.schema}.schema_migrations WHERE component=%s",
                                                   (component,)).fetchall()}

    def _upgrade(self, c, component: str, steps: list[Step]) -> None:
        exists = c.execute("SELECT to_regclass(%s)", (f"{self.schema}.schema_migrations",)).fetchone()[0]
        applied = self._applied(c, component) if exists else {}
        if not pending(component, applied, steps):                      # the usual start: nothing to do, no lock taken
            return
        # One process upgrades, the others wait. They ask again and again instead of queueing in the database: a queued statement
        # keeps a snapshot open, which CREATE INDEX CONCURRENTLY waits for, so the two would wait for each other.
        while not c.execute("SELECT pg_try_advisory_lock(hashtext('ucp-ddl'))").fetchone()[0]:
            time.sleep(0.1)
        try:
            c.execute(f"CREATE SCHEMA IF NOT EXISTS {self.schema}")     # not race-free on its own, hence the lock
            c.execute(f"SET search_path TO {self.schema}")
            c.execute("CREATE TABLE IF NOT EXISTS schema_migrations(component TEXT, version INT, digest TEXT, breaking BOOLEAN, "
                      "applied_at TIMESTAMPTZ DEFAULT now(), PRIMARY KEY(component, version))")
            for version, step in pending(component, self._applied(c, component), steps):
                record = ("INSERT INTO schema_migrations(component, version, digest, breaking) VALUES(%s,%s,%s,%s)",
                          (component, version, step.digest, step.breaking))
                if step.online:
                    for stmt in step.sql:
                        c.execute(stmt)
                    c.execute(*record)
                else:
                    with c.transaction():                               # the step and its record: both or neither
                        for stmt in step.sql:
                            c.execute(stmt)
                        c.execute(*record)
                log.info("database upgraded: %s to version %d", component, version)
        finally:
            c.execute("SELECT pg_advisory_unlock(hashtext('ucp-ddl'))")

    IDLE_CHECK_S = 5.0

    @property
    def conn(self) -> psycopg.Connection:
        """This thread's connection. One idle for more than IDLE_CHECK_S is checked with a round trip first (validate on
        borrow), so a backend killed while idle (failover, restart, idle timeout) is replaced before a statement is sent on
        it, and no statement is ever retried with an unknown outcome."""
        c = getattr(self._local, "conn", None)
        now = time.monotonic()
        if c is not None and not c.closed and now - getattr(self._local, "used", now) > self.IDLE_CHECK_S:
            try:
                c.execute("SELECT 1")
            except psycopg.Error:
                try:
                    c.close()
                except psycopg.Error:
                    pass
        if c is None or c.closed or c.broken:
            try:
                c = psycopg.connect(self.dsn, autocommit=True, options=f"-c search_path={self.search_path}")
            except psycopg.OperationalError as e:                    # down, failing over or out of connections; nothing was sent
                raise Unavailable(f"the database accepts no connection: {str(e).strip()[-200:]}") from None
            self._local.conn = c
        self._local.used = now
        return c


# ---- Aggregate Store --------------------------------------------------------------------------------
class PostgresAggregateStore(AggregateStore):
    DDL = """
        CREATE TABLE IF NOT EXISTS agg_versions(tenant TEXT, sov TEXT, kind TEXT, uid TEXT, version INT, doc JSONB, tx_ns BIGINT,
            deleted BOOLEAN NOT NULL DEFAULT FALSE, PRIMARY KEY(tenant, sov, kind, uid, version));
        CREATE TABLE IF NOT EXISTS agg_latest(tenant TEXT, sov TEXT, kind TEXT, uid TEXT, version INT, doc JSONB, deleted BOOLEAN,
            PRIMARY KEY(tenant, sov, kind, uid));
        CREATE INDEX IF NOT EXISTS agg_latest_doc ON agg_latest USING GIN (doc jsonb_path_ops);
        CREATE TABLE IF NOT EXISTS agg_outbox(seq BIGSERIAL PRIMARY KEY, id TEXT UNIQUE, tenant TEXT, sov TEXT, entry JSONB);
        CREATE INDEX IF NOT EXISTS agg_outbox_ctx ON agg_outbox(tenant, sov, seq);
    """
    STEPS = [Step((DDL,)), Step(("CREATE INDEX CONCURRENTLY IF NOT EXISTS agg_versions_age ON agg_versions(tenant, sov, tx_ns)",), online=True)]

    def __init__(self, dsn: str, schema: str = "ucp", placements: dict | None = None, clock=None, share: _Pg | None = None):
        self.pg = _Pg(dsn, schema, "aggregates", self.STEPS, share)
        self._fault = None
        self._placements = placements or {"eu": "eu-west-a", "us": "us-east-a", "in": "in-south-a"}
        c = itertools.count(1_700_000_000_000_000_000, 1_000)
        self._clock = clock or (lambda: next(c))

    def inject_fault(self, point):
        self._fault = point

    def load(self, ctx, kind, uid):
        if not isinstance(uid, str) or has_nul(kind, uid):
            raise NotFound(repr(uid))
        r = self.pg.conn.execute("SELECT doc, version FROM agg_latest WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s AND NOT deleted",
                                 (ctx.tenant, ctx.sovereign, kind, uid)).fetchone()
        if r is None:
            raise NotFound(uid)
        return r[0], r[1]

    def load_as_of(self, ctx, kind, uid, tx_time_ns):
        if not isinstance(uid, str) or has_nul(kind, uid):
            raise NotFound(repr(uid))
        r = self.pg.conn.execute("SELECT doc, deleted FROM agg_versions WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s AND tx_ns<=%s "
                                 "ORDER BY version DESC LIMIT 1", (ctx.tenant, ctx.sovereign, kind, uid, tx_time_ns)).fetchone()
        if r is None or r[1]:
            raise NotFound(uid)
        return r[0]

    def save(self, ctx, kind, uid, expected_version, document, outbox):
        if has_nul(kind, uid, document):
            raise Invalid("NUL characters are not allowed")
        if not ctx.tenant:
            raise Invalid("tenant required")
        conn = self.pg.conn
        key = (ctx.tenant, ctx.sovereign, kind, uid)
        try:
            with conn.transaction():
                r = conn.execute("SELECT version, deleted FROM agg_latest WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s FOR UPDATE",
                                 key).fetchone()
                current, live = (r[0], not r[1]) if r else (0, False)
                if expected_version == 0 and live:
                    raise Conflict("already exists")
                if expected_version != 0 and (not live or current != expected_version):
                    raise Conflict(f"version {current} != expected {expected_version}")
                doc = json.dumps(document)
                conn.execute("INSERT INTO agg_versions VALUES(%s,%s,%s,%s,%s,%s,%s,FALSE)", (*key, current + 1, doc, self._clock()))
                conn.execute("INSERT INTO agg_latest VALUES(%s,%s,%s,%s,%s,%s,FALSE) ON CONFLICT (tenant, sov, kind, uid) "
                             "DO UPDATE SET version=EXCLUDED.version, doc=EXCLUDED.doc, deleted=FALSE", (*key, current + 1, doc))
                if self._fault == "after_document_write":
                    self._fault = None
                    raise SimulatedCrash("crash between document and outbox write")
                for o in outbox:
                    conn.execute("INSERT INTO agg_outbox(id, tenant, sov, entry) VALUES(%s,%s,%s,%s)",
                                 (str(uuid.uuid4()), ctx.tenant, ctx.sovereign, json.dumps(o)))
                return current + 1
        except pgerr.UniqueViolation:
            raise Conflict("concurrent write") from None

    def delete(self, ctx, kind, uid, expected_version, mode="TOMBSTONE"):
        conn = self.pg.conn
        key = (ctx.tenant, ctx.sovereign, kind, uid)
        with conn.transaction():
            r = conn.execute("SELECT version, deleted FROM agg_latest WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s FOR UPDATE", key).fetchone()
            if r is None or r[1]:
                raise NotFound(uid)
            if r[0] != expected_version:
                raise Conflict("version mismatch")
            if mode == "HARD":
                conn.execute("DELETE FROM agg_versions WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s", key)
            conn.execute("INSERT INTO agg_versions VALUES(%s,%s,%s,%s,%s,NULL,%s,TRUE)", (*key, expected_version + 1, self._clock()))
            conn.execute("UPDATE agg_latest SET version=%s, doc=NULL, deleted=TRUE WHERE tenant=%s AND sov=%s AND kind=%s AND uid=%s",
                         (expected_version + 1, *key))

    def query(self, ctx, kind, field_name, value):
        if has_nul(kind, field_name, value):
            return []
        rows = self.pg.conn.execute("SELECT uid, doc FROM agg_latest WHERE tenant=%s AND sov=%s AND kind=%s AND NOT deleted AND doc @> %s",
                                    (ctx.tenant, ctx.sovereign, kind, json.dumps({field_name: value}))).fetchall()
        # the GIN index narrows by containment; exact equality keeps the contract's semantics (a list holding the value is no match)
        return sorted(uid for uid, doc in rows if doc.get(field_name) == value)

    def read_outbox(self, ctx):
        rows = self.pg.conn.execute("SELECT id, entry FROM agg_outbox WHERE tenant=%s AND sov=%s ORDER BY seq",
                                    (ctx.tenant, ctx.sovereign)).fetchall()
        return [{"id": i, "entry": e} for i, e in rows]

    def ack_outbox(self, ctx, entry_ids):
        if entry_ids:
            self.pg.conn.execute("DELETE FROM agg_outbox WHERE tenant=%s AND sov=%s AND id = ANY(%s)", (ctx.tenant, ctx.sovereign, list(entry_ids)))

    def prune_versions(self, ctx, before_ns, limit=5000):
        return self.pg.conn.execute(
            "DELETE FROM agg_versions v USING (SELECT o.kind, o.uid, o.version FROM agg_versions o JOIN agg_versions n ON n.tenant=o.tenant AND "
            "n.sov=o.sov AND n.kind=o.kind AND n.uid=o.uid AND n.version=o.version+1 WHERE o.tenant=%s AND o.sov=%s AND o.tx_ns<%s AND n.tx_ns<=%s "
            "LIMIT %s) d WHERE v.tenant=%s AND v.sov=%s AND v.kind=d.kind AND v.uid=d.uid AND v.version=d.version",
            (ctx.tenant, ctx.sovereign, before_ns, before_ns, limit, ctx.tenant, ctx.sovereign)).rowcount

    def purge(self, ctx, kind, before_ns, limit=5000):
        conn = self.pg.conn
        which, args = ("l.deleted", ()) if kind is None else ("l.kind=%s", (kind,))
        with conn.transaction():                     # rows someone is writing right now are not old; skip them
            rows = conn.execute("SELECT l.kind, l.uid FROM agg_latest l JOIN agg_versions v ON v.tenant=l.tenant AND v.sov=l.sov AND v.kind=l.kind "
                                f"AND v.uid=l.uid AND v.version=l.version WHERE l.tenant=%s AND l.sov=%s AND {which} AND v.tx_ns<%s LIMIT %s "
                                "FOR UPDATE OF l SKIP LOCKED", (ctx.tenant, ctx.sovereign, *args, before_ns, limit)).fetchall()
            if rows:
                kinds, uids = [k for k, _ in rows], [u for _, u in rows]
                for t in ("agg_latest", "agg_versions"):
                    conn.execute(f"DELETE FROM {t} t USING unnest(%s::text[], %s::text[]) d(kind, uid) WHERE t.tenant=%s AND t.sov=%s AND "
                                 "t.kind=d.kind AND t.uid=d.uid", (kinds, uids, ctx.tenant, ctx.sovereign))
        return len(rows)

    def placement(self, ctx):
        return self._placements[ctx.sovereign]


# ---- Ledger Store --------------------------------------------------------------------------------------
class PostgresLedgerStore(LedgerStore):
    DDL = """
        CREATE TABLE IF NOT EXISTS led_records(tenant TEXT, sov TEXT, seg TEXT, pos BIGINT, data BYTEA, prev BYTEA, hash BYTEA,
            PRIMARY KEY(tenant, sov, seg, pos));
        CREATE TABLE IF NOT EXISTS led_locks(tenant TEXT, sov TEXT, seg TEXT, until_ns BIGINT, PRIMARY KEY(tenant, sov, seg));
        CREATE TABLE IF NOT EXISTS led_seals(ref TEXT PRIMARY KEY, tenant TEXT, sov TEXT, seg TEXT, upto BIGINT, body BYTEA);
        CREATE TABLE IF NOT EXISTS led_payloads(tenant TEXT, ref TEXT, data BYTEA, PRIMARY KEY(tenant, ref));
        CREATE OR REPLACE FUNCTION led_guard() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'UPDATE' THEN RAISE EXCEPTION 'ledger records are immutable'; END IF;
            IF current_setting('ucp.ledger_delete', true) IS DISTINCT FROM 'on' THEN
                RAISE EXCEPTION 'ledger records can only be removed by retention-checked segment deletion';
            END IF;
            RETURN OLD;
        END $$;
        DROP TRIGGER IF EXISTS led_immutable ON led_records;
        CREATE TRIGGER led_immutable BEFORE UPDATE OR DELETE ON led_records FOR EACH ROW EXECUTE FUNCTION led_guard();
    """
    INDEX = """
        CREATE TABLE IF NOT EXISTS led_terms(tenant TEXT, sov TEXT, seg TEXT, term TEXT, pos BIGINT, PRIMARY KEY(tenant, sov, seg, term, pos));
        CREATE TABLE IF NOT EXISTS led_indexed(tenant TEXT, sov TEXT, seg TEXT, upto BIGINT, PRIMARY KEY(tenant, sov, seg));
    """
    STEPS = [Step((DDL,)), Step((INDEX,))]

    def __init__(self, dsn: str, schema: str = "ucp", share: _Pg | None = None):
        self.pg = _Pg(dsn, schema, "ledger", self.STEPS, share)
        self._fault = None

    def inject_fault(self, point):
        self._fault = point

    def _head(self, conn, ctx, segment):
        r = conn.execute("SELECT pos, hash FROM led_records WHERE tenant=%s AND sov=%s AND seg=%s ORDER BY pos DESC LIMIT 1",
                         (ctx.tenant, ctx.sovereign, segment)).fetchone()
        return (r[0], bytes(r[1])) if r else (-1, GENESIS)

    def head(self, ctx, segment):
        return self._head(self.pg.conn, ctx, segment)

    def append(self, ctx, segment, data, expected_prev_hash):
        conn = self.pg.conn
        try:
            with conn.transaction():
                conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (f"{ctx.tenant}/{ctx.sovereign}/{segment}",))
                pos, head = self._head(conn, ctx, segment)
                if expected_prev_hash is not None and expected_prev_hash != head:
                    raise Conflict("expected_prev_hash does not match head")
                h = hashlib.sha256(head + data).digest()
                conn.execute("INSERT INTO led_records VALUES(%s,%s,%s,%s,%s,%s,%s)", (ctx.tenant, ctx.sovereign, segment, pos + 1, bytes(data), head, h))
                if self._fault == "before_commit":
                    self._fault = None
                    raise SimulatedCrash("crash before ledger commit")
                return pos + 1, h
        except pgerr.UniqueViolation:
            raise Conflict("concurrent append") from None

    def read(self, ctx, segment, from_position=0, limit=1000):
        rows = self.pg.conn.execute("SELECT pos, data, prev, hash FROM led_records WHERE tenant=%s AND sov=%s AND seg=%s AND pos>=%s "
                                    "ORDER BY pos LIMIT %s", (ctx.tenant, ctx.sovereign, segment, from_position, limit)).fetchall()
        return [LedgerRecord(p, bytes(d), bytes(pr), bytes(h)) for p, d, pr, h in rows]

    def seal(self, ctx, segment, up_to_position, seal_bytes):
        if up_to_position > self.head(ctx, segment)[0]:
            raise Invalid("seal beyond head")
        ref = f"seal-{uuid.uuid4()}"
        self.pg.conn.execute("INSERT INTO led_seals VALUES(%s,%s,%s,%s,%s,%s)", (ref, ctx.tenant, ctx.sovereign, segment, up_to_position, bytes(seal_bytes)))
        return ref

    def retention_lock(self, ctx, segment, until_ns):
        self.pg.conn.execute("INSERT INTO led_locks VALUES(%s,%s,%s,%s) ON CONFLICT (tenant, sov, seg) "
                             "DO UPDATE SET until_ns=GREATEST(led_locks.until_ns, EXCLUDED.until_ns)", (ctx.tenant, ctx.sovereign, segment, until_ns))

    def delete_segment(self, ctx, segment, now_ns):
        conn = self.pg.conn
        with conn.transaction():
            r = conn.execute("SELECT until_ns FROM led_locks WHERE tenant=%s AND sov=%s AND seg=%s FOR UPDATE",
                             (ctx.tenant, ctx.sovereign, segment)).fetchone()
            if r and r[0] > now_ns:
                raise Permission("segment is under retention lock")
            conn.execute("SET LOCAL ucp.ledger_delete = 'on'")
            for t in ("led_records", "led_terms", "led_indexed"):
                conn.execute(f"DELETE FROM {t} WHERE tenant=%s AND sov=%s AND seg=%s", (ctx.tenant, ctx.sovereign, segment))

    def indexed_to(self, ctx, segment):
        r = self.pg.conn.execute("SELECT upto FROM led_indexed WHERE tenant=%s AND sov=%s AND seg=%s", (ctx.tenant, ctx.sovereign, segment)).fetchone()
        return r[0] if r else 0

    def index(self, ctx, segment, from_position, to_position, entries):
        k, conn = (ctx.tenant, ctx.sovereign, segment), self.pg.conn
        with conn.transaction():
            conn.execute("INSERT INTO led_indexed VALUES(%s,%s,%s,0) ON CONFLICT DO NOTHING", k)
            if conn.execute("UPDATE led_indexed SET upto=%s WHERE tenant=%s AND sov=%s AND seg=%s AND upto=%s", (to_position, *k, from_position)).rowcount != 1:
                return False
            if entries:
                conn.execute("INSERT INTO led_terms SELECT %s, %s, %s, t.term, t.pos FROM unnest(%s::text[], %s::bigint[]) t(term, pos) ON CONFLICT DO NOTHING",
                             (*k, [t for t, _ in entries], [p for _, p in entries]))
            return True

    def find(self, ctx, segment, term, before=None, limit=1000):
        return [r[0] for r in self.pg.conn.execute("SELECT pos FROM led_terms WHERE tenant=%s AND sov=%s AND seg=%s AND term=%s AND pos<%s ORDER BY pos DESC LIMIT %s",
                                                   (ctx.tenant, ctx.sovereign, segment, term, 2**62 if before is None else before, limit)).fetchall()]

    def read_at(self, ctx, segment, positions):
        rows = self.pg.conn.execute("SELECT pos, data, prev, hash FROM led_records WHERE tenant=%s AND sov=%s AND seg=%s AND pos = ANY(%s) ORDER BY pos",
                                    (ctx.tenant, ctx.sovereign, segment, list(positions))).fetchall()
        return [LedgerRecord(p, bytes(d), bytes(pr), bytes(h)) for p, d, pr, h in rows]

    def put_payload(self, ctx, data):
        ref = f"payload-{uuid.uuid4()}"
        self.pg.conn.execute("INSERT INTO led_payloads VALUES(%s,%s,%s)", (ctx.tenant, ref, bytes(data)))
        return ref

    def get_payload(self, ctx, ref):
        r = self.pg.conn.execute("SELECT data FROM led_payloads WHERE tenant=%s AND ref=%s", (ctx.tenant, ref)).fetchone()
        return bytes(r[0]) if r else None

    def shred_payload(self, ctx, ref):
        self.pg.conn.execute("DELETE FROM led_payloads WHERE tenant=%s AND ref=%s", (ctx.tenant, ref))

    def _tamper(self, ctx, segment, position, data):
        # An attacker with superuser access disables the guard and rewrites a record.
        conn = self.pg.conn
        conn.execute("ALTER TABLE led_records DISABLE TRIGGER led_immutable")
        try:
            conn.execute("UPDATE led_records SET data=%s WHERE tenant=%s AND sov=%s AND seg=%s AND pos=%s",
                         (bytes(data), ctx.tenant, ctx.sovereign, segment, position))
        finally:
            conn.execute("ALTER TABLE led_records ENABLE TRIGGER led_immutable")


# ---- Graph Store ----------------------------------------------------------------------------------------
NEGATIVE = ("BLOCKED", "CONFLICTS_WITH", "EXCLUDED_FROM")


class PostgresGraphStore(GraphStore):
    """Edge versions are valid between the write token that added them and the one that replaced or removed
    them, so a consistent view at any token is a single indexed query."""
    DDL = """
        CREATE TABLE IF NOT EXISTS grf_writes(tok BIGSERIAL PRIMARY KEY, tenant TEXT, sov TEXT, op TEXT, edge_id TEXT);
        CREATE TABLE IF NOT EXISTS grf_edges(tenant TEXT, sov TEXT, edge_id TEXT, added BIGINT, removed BIGINT, type TEXT, src TEXT,
            dst TEXT, valid_from BIGINT, valid_until BIGINT, verified BOOLEAN);
        CREATE INDEX IF NOT EXISTS grf_src ON grf_edges(tenant, sov, src, type);
        CREATE INDEX IF NOT EXISTS grf_id ON grf_edges(tenant, sov, edge_id) WHERE removed IS NULL;
    """
    STEPS = [Step((DDL,))]

    def __init__(self, dsn: str, schema: str = "ucp", lag: int = 0, max_fanout: int = 10_000, max_depth: int = 6, share: _Pg | None = None):
        self.pg = _Pg(dsn, schema, "graph", self.STEPS, share)
        self._lag, self._max_fanout, self._max_depth = lag, max_fanout, max_depth

    def _write(self, conn, ctx, op, edge_id):
        conn.execute("SELECT pg_advisory_xact_lock(hashtext('ucp-graph-writes'))")    # tokens commit in order
        tok = conn.execute("INSERT INTO grf_writes(tenant, sov, op, edge_id) VALUES(%s,%s,%s,%s) RETURNING tok",
                           (ctx.tenant, ctx.sovereign, op, edge_id)).fetchone()[0]
        conn.execute("UPDATE grf_edges SET removed=%s WHERE tenant=%s AND sov=%s AND edge_id=%s AND removed IS NULL",
                     (tok, ctx.tenant, ctx.sovereign, edge_id))
        return tok

    def upsert_edge(self, ctx, edge):
        conn = self.pg.conn
        with conn.transaction():
            tok = self._write(conn, ctx, "upsert", edge.edge_id)
            conn.execute("INSERT INTO grf_edges VALUES(%s,%s,%s,%s,NULL,%s,%s,%s,%s,%s,%s)",
                         (ctx.tenant, ctx.sovereign, edge.edge_id, tok, edge.edge_type, edge.src, edge.dst, edge.valid_from,
                          edge.valid_until, edge.verified))
            return tok

    def remove_edge(self, ctx, edge_id):
        conn = self.pg.conn
        with conn.transaction():
            return self._write(conn, ctx, "remove", edge_id)

    def _edges(self, conn, ctx, upto, where, args, as_of):
        rows = conn.execute("SELECT edge_id, type, src, dst, valid_from, valid_until, verified FROM grf_edges WHERE tenant=%s AND sov=%s "
                            "AND added<=%s AND (removed IS NULL OR removed>%s) AND " + where,
                            (ctx.tenant, ctx.sovereign, upto, upto, *args)).fetchall()
        return [Edge(*r) for r in rows if as_of is None or ((r[4] is None or as_of >= r[4]) and (r[5] is None or as_of < r[5]))]

    def check(self, ctx, src, edge_types, dst, max_depth, as_of=None, token=None):
        if not 1 <= max_depth <= self._max_depth:
            raise Invalid(f"max_depth must be 1..{self._max_depth}")
        conn = self.pg.conn
        latest = conn.execute("SELECT COALESCE(MAX(tok), 0) FROM grf_writes").fetchone()[0]
        upto = max(0, latest - self._lag)
        if token is not None:
            if token > latest:
                raise Invalid("token from the future")
            upto = max(upto, token)
        if self._edges(conn, ctx, upto, "type = ANY(%s) AND ((src=%s AND dst=%s) OR (src=%s AND dst=%s))",
                       (list(NEGATIVE), src, dst, dst, src), as_of):
            return False, upto
        types = sorted(set(edge_types) - set(NEGATIVE))
        seen, frontier, visited = {src}, deque([(src, 0)]), 0
        while frontier and types:
            n, d = frontier.popleft()
            if d >= max_depth:
                continue
            for e in self._edges(conn, ctx, upto, "src=%s AND verified AND type = ANY(%s)", (n, types), as_of):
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
class PostgresWorkflowEngine(WorkflowEngine):
    """Durable execution with competing workers: an engine claims an instance with a session advisory lock
    (released automatically if the worker dies), commits after every step, and skips instances another
    worker holds. Activities run at least once and must honour their idempotency key."""
    MAX_ATTEMPTS = 3
    DDL = """
        CREATE TABLE IF NOT EXISTS wf_definitions(id TEXT, version INT, body JSONB, PRIMARY KEY(id, version));
        CREATE TABLE IF NOT EXISTS wf_instances(id TEXT PRIMARY KEY, state TEXT, body JSONB);
        CREATE INDEX IF NOT EXISTS wf_runnable ON wf_instances(state) WHERE state IN ('RUNNING', 'WAITING');
    """
    STEPS = [Step((DDL,))]

    def __init__(self, dsn: str, activities: dict, schema: str = "ucp", share: _Pg | None = None):
        self.pg = _Pg(dsn, schema, "workflow", self.STEPS, share)
        self.activities = activities
        self.crash_after_activity = None

    def register(self, definition):
        for s in definition["steps"]:
            if s.get("type", "activity") == "activity" and s["activity"] not in self.activities:
                raise Invalid(f"unknown activity {s['activity']}")
        try:
            self.pg.conn.execute("INSERT INTO wf_definitions VALUES(%s,%s,%s)", (definition["id"], int(definition["version"]), json.dumps(definition)))
        except pgerr.UniqueViolation:
            raise Conflict("definition version already registered") from None

    def start(self, ctx, definition_id, instance_id, input):
        conn = self.pg.conn
        r = conn.execute("SELECT MAX(version) FROM wf_definitions WHERE id=%s", (definition_id,)).fetchone()
        if r[0] is None:
            raise NotFound(definition_id)
        inst = {"tenant": ctx.tenant, "definition_id": definition_id, "definition_version": r[0], "step": 0, "state": "RUNNING",
                "input": input, "outputs": {}, "history": [], "completed": [], "compensated": [], "attempts": 0,
                "wait_until": None, "signals": {}, "cancel": None}
        conn.execute("INSERT INTO wf_instances VALUES(%s,'RUNNING',%s) ON CONFLICT (id) DO NOTHING", (instance_id, json.dumps(inst)))
        return instance_id

    def _lock_key(self, iid):
        return f"{self.pg.schema}/wf/{iid}"

    def tick(self, now_ns):
        conn = self.pg.conn
        for (iid,) in conn.execute("SELECT id FROM wf_instances WHERE state IN ('RUNNING','WAITING') ORDER BY id").fetchall():
            if not conn.execute("SELECT pg_try_advisory_lock(hashtext(%s))", (self._lock_key(iid),)).fetchone()[0]:
                continue                                  # another worker is advancing it
            try:
                self._advance(conn, iid, now_ns)
            finally:
                conn.execute("SELECT pg_advisory_unlock(hashtext(%s))", (self._lock_key(iid),))

    def _load(self, conn, iid):
        r = conn.execute("SELECT body FROM wf_instances WHERE id=%s", (iid,)).fetchone()
        if r is None:
            raise NotFound(iid)
        return r[0]

    def _save(self, conn, iid, inst):
        # signals and cancellation are written by other connections; never overwrite them with a stale copy
        conn.execute("UPDATE wf_instances SET state=%s, body = %s::jsonb || jsonb_build_object('signals', body->'signals', "
                     "'cancel', body->'cancel') WHERE id=%s", (inst["state"], json.dumps(inst), iid))

    def _advance(self, conn, iid, now_ns):
        inst = self._load(conn, iid)
        steps = conn.execute("SELECT body FROM wf_definitions WHERE id=%s AND version=%s",
                             (inst["definition_id"], inst["definition_version"])).fetchone()[0]["steps"]
        while inst["state"] in ("RUNNING", "WAITING"):
            fresh = self._load(conn, iid)                 # signals and cancellation arrive from other connections
            inst["signals"], inst["cancel"] = fresh["signals"], fresh["cancel"]
            if inst["cancel"]:
                return self._compensate(conn, iid, inst, steps, "CANCELLED")
            if inst["step"] >= len(steps):
                inst["state"] = "COMPLETED"
                inst["history"].append({"event": "completed"})
                return self._save(conn, iid, inst)
            s = steps[inst["step"]]
            kind = s.get("type", "activity")
            if kind == "timer":
                if inst["wait_until"] is None:
                    inst["wait_until"] = now_ns + int(s["duration_ns"])
                if now_ns < inst["wait_until"]:
                    inst["state"] = "WAITING"
                    return self._save(conn, iid, inst)
                inst["wait_until"] = None
                self._done(conn, iid, inst, s, None)
                continue
            if kind == "signal":
                if s["signal"] not in inst["signals"]:
                    inst["state"] = "WAITING"
                    return self._save(conn, iid, inst)
                self._done(conn, iid, inst, s, inst["signals"][s["signal"]])
                continue
            try:
                out = self.activities[s["activity"]]({"idempotency_key": f"{iid}:{s['name']}", "input": inst["input"], "outputs": inst["outputs"]})
            except ActivityRetryable as ex:
                inst["attempts"] += 1
                inst["history"].append({"event": "retry", "step": s["name"], "error": str(ex)})
                if inst["attempts"] >= self.MAX_ATTEMPTS:
                    return self._compensate(conn, iid, inst, steps, "FAILED")
                return self._save(conn, iid, inst)
            except ActivityFatal as ex:
                inst["history"].append({"event": "fatal", "step": s["name"], "error": str(ex)})
                return self._compensate(conn, iid, inst, steps, "FAILED")
            if self.crash_after_activity == (iid, s["name"]):
                self.crash_after_activity = None
                raise SimulatedCrash("crash after activity, before recording completion")
            self._done(conn, iid, inst, s, out)

    def _done(self, conn, iid, inst, s, out):
        inst["outputs"][s["name"]] = out
        inst["completed"].append(s["name"])
        inst["history"].append({"event": "step_completed", "step": s["name"]})
        inst["step"] += 1
        inst["attempts"] = 0
        inst["state"] = "RUNNING"
        self._save(conn, iid, inst)

    def _compensate(self, conn, iid, inst, steps, final_state):
        by_name = {s["name"]: s for s in steps}
        for name in reversed(inst["completed"]):
            comp = by_name[name].get("compensation")
            if comp and name not in inst["compensated"]:
                self.activities[comp]({"idempotency_key": f"{iid}:{name}:compensate", "input": inst["input"], "outputs": inst["outputs"]})
                inst["compensated"].append(name)
                inst["history"].append({"event": "compensated", "step": name})
                self._save(conn, iid, inst)
        inst["state"] = "CANCELLED" if final_state == "CANCELLED" else ("COMPENSATED" if inst["compensated"] else final_state)
        self._save(conn, iid, inst)

    def _patch(self, iid, path, value):
        r = self.pg.conn.execute("UPDATE wf_instances SET body = jsonb_set(body, %s, %s) WHERE id=%s RETURNING id",
                                 (path, json.dumps(value), iid)).fetchone()
        if r is None:
            raise NotFound(iid)

    def signal(self, instance_id, name, payload):
        self._patch(instance_id, ["signals", name], payload)

    def cancel(self, instance_id, reason):
        self._patch(instance_id, ["cancel"], reason)

    def query(self, instance_id):
        return self._load(self.pg.conn, instance_id)


# ---- Search Index -----------------------------------------------------------------------------------------------------
class PostgresSearchIndex(SearchIndex):
    """Inverted index in PostgreSQL: tokens in "C" collation so prefix terms are B-tree range scans."""
    DDL = """
        CREATE TABLE IF NOT EXISTS search_docs(tenant TEXT, sov TEXT, coll TEXT, doc TEXT, purposes TEXT[], PRIMARY KEY(tenant, sov, coll, doc));
        CREATE TABLE IF NOT EXISTS search_tokens(tenant TEXT, sov TEXT, coll TEXT, token TEXT COLLATE "C", doc TEXT,
            PRIMARY KEY(tenant, sov, coll, token, doc));
    """
    STEPS = [Step((DDL,))]

    def __init__(self, dsn: str, schema: str = "ucp", share: _Pg | None = None):
        self.pg = _Pg(dsn, schema, "search", self.STEPS, share)

    def index(self, ctx, collection, doc_id, fields, classification, purposes):
        if classification == "SECRET":
            raise Invalid("secrets must not be indexed")
        toks = sorted({t for v in fields.values() for t in normalize_tokens(str(v))})
        k = (ctx.tenant, ctx.sovereign, collection)
        conn = self.pg.conn
        with conn.transaction():
            conn.execute("DELETE FROM search_tokens WHERE tenant=%s AND sov=%s AND coll=%s AND doc=%s", (*k, doc_id))
            conn.execute("INSERT INTO search_docs VALUES(%s,%s,%s,%s,%s) ON CONFLICT (tenant, sov, coll, doc) DO UPDATE SET purposes=EXCLUDED.purposes",
                         (*k, doc_id, sorted(purposes)))
            if toks:
                with conn.cursor() as cur:
                    cur.executemany("INSERT INTO search_tokens VALUES(%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING", [(*k, t, doc_id) for t in toks])

    def delete(self, ctx, collection, doc_id):
        k = (ctx.tenant, ctx.sovereign, collection, doc_id)
        conn = self.pg.conn
        with conn.transaction():
            conn.execute("DELETE FROM search_tokens WHERE tenant=%s AND sov=%s AND coll=%s AND doc=%s", k)
            conn.execute("DELETE FROM search_docs WHERE tenant=%s AND sov=%s AND coll=%s AND doc=%s", k)

    def search(self, ctx, collection, text, purpose, limit=None):
        if not purpose:
            raise Invalid("purpose required")
        terms = sorted(set(normalize_tokens(text)), key=len, reverse=True)
        if not terms:
            return []
        k = (ctx.tenant, ctx.sovereign, collection)
        sql = ("SELECT d.doc FROM search_docs d WHERE d.tenant=%s AND d.sov=%s AND d.coll=%s AND %s = ANY(d.purposes) AND " +
               " AND ".join(["EXISTS (SELECT 1 FROM search_tokens t WHERE t.tenant=d.tenant AND t.sov=d.sov AND t.coll=d.coll AND t.doc=d.doc "
                             "AND t.token >= %s AND t.token < %s)"] * len(terms)) + " ORDER BY d.doc" + (" LIMIT %s" if limit else ""))
        args = [*k, purpose] + [x for w in terms for x in (w, w + "\x7f")] + ([limit] if limit else [])
        return [r[0] for r in self.pg.conn.execute(sql, args).fetchall()]
