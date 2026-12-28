"""SQLite reference providers for AggregateStore, LedgerStore and EventStream (architecture §25).

A second, independently written implementation of three contracts, using an embedded SQL database
(Python's standard-library sqlite3). Atomicity comes from database transactions rather than from
in-process staging, so it exercises the contracts differently from the memory providers.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import sqlite3
import threading
import time
import uuid

from ucp_contracts import (GENESIS, AggregateStore, Conflict, EventStream, Invalid, LedgerRecord, LedgerStore, NotFound,
                           Permission, QuotaExceeded, SimulatedCrash, StreamRecord)
from ucp_contracts import RateLimiter, SearchIndex, has_nul
from ucp_kernel.text import normalize_tokens


def _connect(path):
    """Autocommit connection that waits for locks (several server processes share the files) and uses WAL. Switching to
    WAL needs a moment of exclusive access, so concurrent first starts retry it."""
    db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=30)
    db.execute("PRAGMA busy_timeout=30000")
    if path == ":memory:":
        db.execute("PRAGMA journal_mode=MEMORY")
        return db
    for attempt in range(60):
        try:
            db.execute("PRAGMA journal_mode=WAL")
            return db
        except sqlite3.OperationalError:
            time.sleep(0.05 * (attempt + 1))
    raise sqlite3.OperationalError(f"could not switch {path} to WAL")


class SqliteAggregateStore(AggregateStore):
    def __init__(self, path=":memory:", placements=None, clock=None):
        self.db = _connect(path)
        self._lock = threading.Lock()
        self._fault = None
        self._placements = placements or {"eu": "eu-west-a", "us": "us-east-a", "in": "in-south-a"}
        c = itertools.count(1_700_000_000_000_000_000, 1_000)
        self._clock = clock or (lambda: next(c))
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS versions(tenant TEXT, sov TEXT, kind TEXT, uid TEXT, version INTEGER,
                doc TEXT, tx_ns INTEGER, deleted INTEGER, PRIMARY KEY(tenant, sov, kind, uid, version));
            CREATE TABLE IF NOT EXISTS outbox(id TEXT PRIMARY KEY, tenant TEXT, sov TEXT, seq INTEGER, entry TEXT);
            CREATE TABLE IF NOT EXISTS fields(tenant TEXT, sov TEXT, kind TEXT, field TEXT, value TEXT, uid TEXT,
                PRIMARY KEY(tenant, sov, kind, field, value, uid));
            CREATE TABLE IF NOT EXISTS index_meta(name TEXT PRIMARY KEY, done INTEGER);
        """)
        if not self.db.execute("SELECT done FROM index_meta WHERE name='fields'").fetchone():
            self._rebuild_index()           # databases written before the index existed

    def inject_fault(self, point):
        self._fault = point

    def _latest(self, ctx, kind, uid):
        return self.db.execute("SELECT version, doc, deleted FROM versions WHERE tenant=? AND sov=? AND kind=? AND uid=? "
                               "ORDER BY version DESC LIMIT 1", (ctx.tenant, ctx.sovereign, kind, uid)).fetchone()

    @staticmethod
    def _ikey(value):
        if isinstance(value, bool) or value is None or isinstance(value, str):
            return json.dumps(value)
        if isinstance(value, (int, float)):
            return "n:" + repr(float(value))
        return None

    def _index_doc(self, ctx, kind, uid, doc):
        self.db.execute("DELETE FROM fields WHERE tenant=? AND sov=? AND kind=? AND uid=?", (ctx.tenant, ctx.sovereign, kind, uid))
        if doc is not None:
            rows = [(ctx.tenant, ctx.sovereign, kind, f, k, uid) for f, v in doc.items() if (k := self._ikey(v)) is not None]
            rows.append((ctx.tenant, ctx.sovereign, kind, "\x00live", "1", uid))
            self.db.executemany("INSERT OR IGNORE INTO fields VALUES(?,?,?,?,?,?)", rows)

    def _rebuild_index(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("DELETE FROM fields")
            rows = self.db.execute("""SELECT v.tenant, v.sov, v.kind, v.uid, v.doc FROM versions v WHERE v.deleted=0 AND v.version =
                (SELECT MAX(version) FROM versions w WHERE w.tenant=v.tenant AND w.sov=v.sov AND w.kind=v.kind AND w.uid=v.uid)""").fetchall()
            for t, sv, k, u, d in rows:
                self._index_doc(type("C", (), {"tenant": t, "sovereign": sv})(), k, u, json.loads(d))
            self.db.execute("INSERT OR REPLACE INTO index_meta VALUES('fields', 1)")
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def load(self, ctx, kind, uid):
        if not isinstance(uid, str) or has_nul(kind, uid):
            raise NotFound(repr(uid))
        with self._lock:
            r = self._latest(ctx, kind, uid)
            if r is None or r[2]:
                raise NotFound(uid)
            return json.loads(r[1]), r[0]

    def load_as_of(self, ctx, kind, uid, tx_time_ns):
        if not isinstance(uid, str) or has_nul(kind, uid):
            raise NotFound(repr(uid))
        with self._lock:
            r = self.db.execute("SELECT doc, deleted FROM versions WHERE tenant=? AND sov=? AND kind=? AND uid=? AND tx_ns<=? "
                                "ORDER BY version DESC LIMIT 1", (ctx.tenant, ctx.sovereign, kind, uid, tx_time_ns)).fetchone()
            if r is None or r[1]:
                raise NotFound(uid)
            return json.loads(r[0])

    def save(self, ctx, kind, uid, expected_version, document, outbox):
        if has_nul(kind, uid, document):
            raise Invalid("NUL characters are not allowed")
        if not ctx.tenant:
            raise Invalid("tenant required")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                r = self._latest(ctx, kind, uid)
                current = r[0] if r else 0
                live = r is not None and not r[2]
                if expected_version == 0 and live:
                    raise Conflict("already exists")
                if expected_version != 0 and (not live or current != expected_version):
                    raise Conflict(f"version {current} != expected {expected_version}")
                self.db.execute("INSERT INTO versions VALUES(?,?,?,?,?,?,?,0)",
                                (ctx.tenant, ctx.sovereign, kind, uid, current + 1, json.dumps(document, sort_keys=True), self._clock()))
                self._index_doc(ctx, kind, uid, document)
                if self._fault == "after_document_write":
                    self._fault = None
                    raise SimulatedCrash("crash between document and outbox write")
                seq = self.db.execute("SELECT COALESCE(MAX(seq),0) FROM outbox").fetchone()[0]
                for i, o in enumerate(outbox):
                    self.db.execute("INSERT INTO outbox VALUES(?,?,?,?,?)", (str(uuid.uuid4()), ctx.tenant, ctx.sovereign, seq + i + 1, json.dumps(o, sort_keys=True)))
                self.db.execute("COMMIT")
                return current + 1
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def delete(self, ctx, kind, uid, expected_version, mode="TOMBSTONE"):
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                r = self._latest(ctx, kind, uid)
                if r is None or r[2]:
                    raise NotFound(uid)
                if r[0] != expected_version:
                    raise Conflict("version mismatch")
                if mode == "HARD":
                    self.db.execute("DELETE FROM versions WHERE tenant=? AND sov=? AND kind=? AND uid=?", (ctx.tenant, ctx.sovereign, kind, uid))
                self.db.execute("INSERT INTO versions VALUES(?,?,?,?,?,NULL,?,1)", (ctx.tenant, ctx.sovereign, kind, uid, expected_version + 1, self._clock()))
                self._index_doc(ctx, kind, uid, None)
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def query(self, ctx, kind, field_name, value):
        if has_nul(kind, field_name, value):
            return []
        with self._lock:
            k = self._ikey(value)
            if k is not None:                   # indexed: scalar equality on the latest version
                rows = self.db.execute("SELECT uid FROM fields WHERE tenant=? AND sov=? AND kind=? AND field=? AND value=?",
                                       (ctx.tenant, ctx.sovereign, kind, field_name, k)).fetchall()
                return sorted(r[0] for r in rows)
            rows = self.db.execute("SELECT uid FROM fields WHERE tenant=? AND sov=? AND kind=? AND field=?",
                                   (ctx.tenant, ctx.sovereign, kind, "\x00live")).fetchall()
            out = []
            for (uid,) in rows:
                r = self._latest(ctx, kind, uid)
                if r and not r[2] and json.loads(r[1]).get(field_name) == value:
                    out.append(uid)
            return sorted(out)

    def read_outbox(self, ctx):
        with self._lock:
            rows = self.db.execute("SELECT id, entry FROM outbox WHERE tenant=? AND sov=? ORDER BY seq", (ctx.tenant, ctx.sovereign)).fetchall()
            return [{"id": i, "entry": json.loads(e)} for i, e in rows]

    def ack_outbox(self, ctx, entry_ids):
        with self._lock:
            self.db.executemany("DELETE FROM outbox WHERE id=? AND tenant=? AND sov=?", [(i, ctx.tenant, ctx.sovereign) for i in entry_ids])

    def _drop(self, sql, args, delete):
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                rows = self.db.execute(sql, args).fetchall()
                for d in delete:
                    self.db.executemany(d, rows)
                self.db.execute("COMMIT")
                return len(rows)
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def prune_versions(self, ctx, before_ns, limit=5000):
        return self._drop("SELECT o.tenant, o.sov, o.kind, o.uid, o.version FROM versions o JOIN versions n ON n.tenant=o.tenant AND n.sov=o.sov AND "
                          "n.kind=o.kind AND n.uid=o.uid AND n.version=o.version+1 WHERE o.tenant=? AND o.sov=? AND o.tx_ns<? AND n.tx_ns<=? LIMIT ?",
                          (ctx.tenant, ctx.sovereign, before_ns, before_ns, limit),
                          ["DELETE FROM versions WHERE tenant=? AND sov=? AND kind=? AND uid=? AND version=?"])

    def purge(self, ctx, kind, before_ns, limit=5000):
        which, args = ("v.deleted=1", ()) if kind is None else ("v.kind=?", (kind,))
        return self._drop(f"SELECT v.tenant, v.sov, v.kind, v.uid FROM versions v WHERE v.tenant=? AND v.sov=? AND {which} AND v.tx_ns<? AND NOT EXISTS "
                          "(SELECT 1 FROM versions n WHERE n.tenant=v.tenant AND n.sov=v.sov AND n.kind=v.kind AND n.uid=v.uid AND n.version>v.version) LIMIT ?",
                          (ctx.tenant, ctx.sovereign, *args, before_ns, limit),
                          [f"DELETE FROM {t} WHERE tenant=? AND sov=? AND kind=? AND uid=?" for t in ("versions", "fields")])

    def placement(self, ctx):
        return self._placements[ctx.sovereign]


class SqliteLedgerStore(LedgerStore):
    def __init__(self, path=":memory:"):
        self.db = _connect(path)
        self._lock = threading.Lock()
        self._fault = None
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS records(tenant TEXT, sov TEXT, seg TEXT, pos INTEGER, data BLOB, prev BLOB, hash BLOB,
                PRIMARY KEY(tenant, sov, seg, pos));
            CREATE TABLE IF NOT EXISTS locks(tenant TEXT, sov TEXT, seg TEXT PRIMARY KEY, until INTEGER);
            CREATE TABLE IF NOT EXISTS seals(ref TEXT PRIMARY KEY, tenant TEXT, sov TEXT, seg TEXT, upto INTEGER, body BLOB);
            CREATE TABLE IF NOT EXISTS payloads(tenant TEXT, ref TEXT, data BLOB, PRIMARY KEY(tenant, ref));
            CREATE TABLE IF NOT EXISTS terms(tenant TEXT, sov TEXT, seg TEXT, term TEXT, pos INTEGER, PRIMARY KEY(tenant, sov, seg, term, pos)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS indexed(tenant TEXT, sov TEXT, seg TEXT, upto INTEGER, PRIMARY KEY(tenant, sov, seg));
            CREATE TRIGGER IF NOT EXISTS no_update BEFORE UPDATE ON records BEGIN SELECT RAISE(ABORT, 'ledger records are immutable'); END;
        """)

    def inject_fault(self, point):
        self._fault = point

    def head(self, ctx, segment):
        with self._lock:
            return self._head(ctx, segment)

    def _head(self, ctx, segment):
        r = self.db.execute("SELECT pos, hash FROM records WHERE tenant=? AND sov=? AND seg=? ORDER BY pos DESC LIMIT 1",
                            (ctx.tenant, ctx.sovereign, segment)).fetchone()
        return (r[0], bytes(r[1])) if r else (-1, GENESIS)

    def append(self, ctx, segment, data, expected_prev_hash):
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                pos, head = self._head(ctx, segment)
                if expected_prev_hash is not None and expected_prev_hash != head:
                    raise Conflict("expected_prev_hash does not match head")
                h = hashlib.sha256(head + data).digest()
                self.db.execute("INSERT INTO records VALUES(?,?,?,?,?,?,?)", (ctx.tenant, ctx.sovereign, segment, pos + 1, bytes(data), head, h))
                if self._fault == "before_commit":
                    self._fault = None
                    raise SimulatedCrash("crash before ledger commit")
                self.db.execute("COMMIT")
                return pos + 1, h
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def read(self, ctx, segment, from_position=0, limit=1000):
        with self._lock:
            rows = self.db.execute("SELECT pos, data, prev, hash FROM records WHERE tenant=? AND sov=? AND seg=? AND pos>=? ORDER BY pos LIMIT ?",
                                   (ctx.tenant, ctx.sovereign, segment, from_position, limit)).fetchall()
            return [LedgerRecord(p, bytes(d), bytes(pr), bytes(h)) for p, d, pr, h in rows]

    def seal(self, ctx, segment, up_to_position, seal_bytes):
        with self._lock:
            pos, _ = self._head(ctx, segment)
            if up_to_position > pos:
                raise Invalid("seal beyond head")
            ref = f"seal-{uuid.uuid4()}"
            self.db.execute("INSERT INTO seals VALUES(?,?,?,?,?,?)", (ref, ctx.tenant, ctx.sovereign, segment, up_to_position, bytes(seal_bytes)))
            return ref

    def retention_lock(self, ctx, segment, until_ns):
        with self._lock:
            key = f"{ctx.tenant}/{ctx.sovereign}/{segment}"
            r = self.db.execute("SELECT until FROM locks WHERE seg=?", (key,)).fetchone()
            self.db.execute("INSERT OR REPLACE INTO locks VALUES(?,?,?,?)", (ctx.tenant, ctx.sovereign, key, max(until_ns, r[0] if r else 0)))

    def delete_segment(self, ctx, segment, now_ns):
        with self._lock:
            r = self.db.execute("SELECT until FROM locks WHERE seg=?", (f"{ctx.tenant}/{ctx.sovereign}/{segment}",)).fetchone()
            if r and r[0] > now_ns:
                raise Permission("segment is under retention lock")
            for t in ("records", "terms", "indexed"):
                self.db.execute(f"DELETE FROM {t} WHERE tenant=? AND sov=? AND seg=?", (ctx.tenant, ctx.sovereign, segment))

    def _indexed_to(self, k):
        r = self.db.execute("SELECT upto FROM indexed WHERE tenant=? AND sov=? AND seg=?", k).fetchone()
        return r[0] if r else 0

    def indexed_to(self, ctx, segment):
        with self._lock:
            return self._indexed_to((ctx.tenant, ctx.sovereign, segment))

    def index(self, ctx, segment, from_position, to_position, entries):
        k = (ctx.tenant, ctx.sovereign, segment)
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                ok = self._indexed_to(k) == from_position
                if ok:
                    self.db.executemany("INSERT OR IGNORE INTO terms VALUES(?,?,?,?,?)", [(*k, t, p) for t, p in entries])
                    self.db.execute("INSERT OR REPLACE INTO indexed VALUES(?,?,?,?)", (*k, to_position))
                self.db.execute("COMMIT")
                return ok
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def find(self, ctx, segment, term, before=None, limit=1000):
        with self._lock:
            return [r[0] for r in self.db.execute("SELECT pos FROM terms WHERE tenant=? AND sov=? AND seg=? AND term=? AND pos<? ORDER BY pos DESC LIMIT ?",
                                                  (ctx.tenant, ctx.sovereign, segment, term, 2**62 if before is None else before, limit))]

    def read_at(self, ctx, segment, positions):
        out, want = [], sorted(set(positions))
        with self._lock:
            for i in range(0, len(want), 500):
                part = want[i:i + 500]
                out += self.db.execute(f"SELECT pos, data, prev, hash FROM records WHERE tenant=? AND sov=? AND seg=? AND pos IN ({','.join('?' * len(part))}) ORDER BY pos",
                                       (ctx.tenant, ctx.sovereign, segment, *part)).fetchall()
        return [LedgerRecord(p, bytes(d), bytes(pr), bytes(h)) for p, d, pr, h in out]

    def put_payload(self, ctx, data):
        with self._lock:
            ref = f"payload-{uuid.uuid4()}"
            self.db.execute("INSERT INTO payloads VALUES(?,?,?)", (ctx.tenant, ref, bytes(data)))
            return ref

    def get_payload(self, ctx, ref):
        with self._lock:
            r = self.db.execute("SELECT data FROM payloads WHERE tenant=? AND ref=?", (ctx.tenant, ref)).fetchone()
            return bytes(r[0]) if r else None

    def shred_payload(self, ctx, ref):
        with self._lock:
            self.db.execute("DELETE FROM payloads WHERE tenant=? AND ref=?", (ctx.tenant, ref))

    def _tamper(self, ctx, segment, position, data):
        # An attacker with raw storage access drops the trigger and rewrites a record.
        self.db.execute("DROP TRIGGER no_update")
        self.db.execute("UPDATE records SET data=? WHERE tenant=? AND sov=? AND seg=? AND pos=?", (bytes(data), ctx.tenant, ctx.sovereign, segment, position))


class SqliteEventStream(EventStream):
    """Two database files act as primary and synchronous replica; failover switches to the replica."""

    def __init__(self, primary=":memory:", replica=":memory:"):
        self.dbs = [_connect(primary), _connect(replica)]
        self.active = 0
        self._lock = threading.Lock()
        for db in self.dbs:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS streams(name TEXT PRIMARY KEY, partitions INTEGER, capacity INTEGER);
                CREATE TABLE IF NOT EXISTS log(name TEXT, part INTEGER, off INTEGER, key TEXT, event_id TEXT, payload BLOB,
                    PRIMARY KEY(name, part, off));
                CREATE UNIQUE INDEX IF NOT EXISTS ev ON log(name, event_id);
                CREATE TABLE IF NOT EXISTS groups(name TEXT, grp TEXT, part INTEGER, committed INTEGER, delivered INTEGER,
                    PRIMARY KEY(name, grp, part));
            """)

    @staticmethod
    def _n(ctx, stream):
        return f"{ctx.tenant}/{ctx.sovereign}/{stream}"

    @property
    def db(self):
        return self.dbs[self.active]

    def _meta(self, name):
        r = self.db.execute("SELECT partitions, capacity FROM streams WHERE name=?", (name,)).fetchone()
        if r is None:
            raise NotFound(name)
        return r

    def create_stream(self, ctx, stream, partitions, priority_lane=False, capacity=None):
        if partitions < 1:
            raise Invalid("partitions must be ≥ 1")
        with self._lock:
            name = self._n(ctx, stream)
            if self.db.execute("SELECT 1 FROM streams WHERE name=?", (name,)).fetchone():
                raise Conflict("stream exists")
            for db in self.dbs:
                db.execute("INSERT INTO streams VALUES(?,?,?)", (name, partitions, capacity))

    def publish(self, ctx, stream, key, event_id, payload):
        """Check-and-append under the primary's write lock, so publishers in several processes neither duplicate an event
        nor share an offset; republishing an event id returns where it already is."""
        with self._lock:
            name = self._n(ctx, stream)
            parts, cap = self._meta(name)
            primary = self.dbs[0]
            primary.execute("BEGIN IMMEDIATE")
            try:
                r = primary.execute("SELECT part, off FROM log WHERE name=? AND event_id=?", (name, event_id)).fetchone()
                if r:
                    primary.execute("COMMIT")
                    return r[0], r[1]
                if cap is not None:
                    total = primary.execute("SELECT COALESCE(SUM(n),0) FROM (SELECT MAX(off)+1 AS n FROM log WHERE name=? GROUP BY part)", (name,)).fetchone()[0]
                    slowest = primary.execute("SELECT MIN(t) FROM (SELECT SUM(committed) AS t FROM groups WHERE name=? GROUP BY grp)",
                                              (name,)).fetchone()[0]
                    if total - (slowest or 0) >= cap:
                        raise QuotaExceeded("lane at capacity")
                p = int.from_bytes(hashlib.sha256(key.encode()).digest()[:8], "big") % parts
                off = primary.execute("SELECT COALESCE(MAX(off)+1,0) FROM log WHERE name=? AND part=?", (name, p)).fetchone()[0]
                row = (name, p, off, key, event_id, bytes(payload))
                for db in self.dbs[1:]:        # synchronous replication before acknowledging
                    db.execute("INSERT OR REPLACE INTO log VALUES(?,?,?,?,?,?)", row)
                primary.execute("INSERT INTO log VALUES(?,?,?,?,?,?)", row)
                primary.execute("COMMIT")
                return p, off
            except BaseException:
                primary.execute("ROLLBACK")
                raise

    def trim(self, ctx, stream, keep):
        name, n = self._n(ctx, stream), 0
        with self._lock:
            for p in range(self._meta(name)[0]):
                for db in self.dbs:
                    n += db.execute("DELETE FROM log WHERE name=? AND part=? AND off <= (SELECT MAX(off) FROM log WHERE name=? AND part=?) - ?",
                                    (name, p, name, p, max(1, keep))).rowcount
        return n // len(self.dbs)

    def _group(self, name, group):
        parts, _ = self._meta(name)
        for p in range(parts):
            for db in self.dbs:
                db.execute("INSERT OR IGNORE INTO groups VALUES(?,?,?,0,0)", (name, group, p))
        return parts

    def poll(self, ctx, stream, group, max_records=100):
        with self._lock:
            name = self._n(ctx, stream)
            parts = self._group(name, group)
            out = []
            for p in range(parts):
                if len(out) >= max_records:
                    break
                delivered = self.db.execute("SELECT delivered FROM groups WHERE name=? AND grp=? AND part=?", (name, group, p)).fetchone()[0]
                rows = self.db.execute("SELECT off, key, event_id, payload FROM log WHERE name=? AND part=? AND off>=? ORDER BY off LIMIT ?",
                                       (name, p, delivered, max_records - len(out))).fetchall()
                for off, k, e, pl in rows:
                    out.append(StreamRecord(p, off, k, e, bytes(pl)))
                if rows:
                    for db in self.dbs:
                        db.execute("UPDATE groups SET delivered=? WHERE name=? AND grp=? AND part=?", (rows[-1][0] + 1, name, group, p))
            return out

    def ack(self, ctx, stream, group, partition, offset):
        with self._lock:
            name = self._n(ctx, stream)
            self._group(name, group)
            d, c = self.db.execute("SELECT delivered, committed FROM groups WHERE name=? AND grp=? AND part=?", (name, group, partition)).fetchone()
            if offset >= d:
                raise Invalid("cannot acknowledge an undelivered offset")
            for db in self.dbs:
                db.execute("UPDATE groups SET committed=? WHERE name=? AND grp=? AND part=?", (max(c, offset + 1), name, group, partition))

    def restart_consumer(self, ctx, stream, group):
        with self._lock:
            name = self._n(ctx, stream)
            self._group(name, group)
            for db in self.dbs:
                db.execute("UPDATE groups SET delivered=committed WHERE name=? AND grp=?", (name, group))

    def failover(self, ctx, stream):
        with self._lock:
            self.active = 1 - self.active


class SqliteRateLimiter(RateLimiter):
    """Token buckets in a SQLite file, so several server processes on one host share them."""

    def __init__(self, path=":memory:"):
        self.db = _connect(path)
        self._lock = threading.Lock()
        self.db.execute("CREATE TABLE IF NOT EXISTS buckets(key TEXT PRIMARY KEY, tokens REAL, last INTEGER)")

    def take(self, key, rate, burst, now_ns, cost=1.0):
        if rate <= 0 or burst <= 0 or cost <= 0 or cost > burst:
            raise Invalid("rate, burst and cost must be positive, cost ≤ burst")
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                r = self.db.execute("SELECT tokens, last FROM buckets WHERE key=?", (key,)).fetchone()
                tokens, last = r if r else (burst, now_ns)
                tokens = min(burst, tokens + max(0, now_ns - last) / 1e9 * rate)
                ok = tokens >= cost
                retry = 0.0 if ok else (cost - tokens) / rate
                self.db.execute("INSERT OR REPLACE INTO buckets VALUES(?,?,?)", (key, tokens - cost if ok else tokens, max(last, now_ns)))
                self.db.execute("COMMIT")
                return ok, retry
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def available(self, key, rate, burst, now_ns):
        with self._lock:
            r = self.db.execute("SELECT tokens, last FROM buckets WHERE key=?", (key,)).fetchone()
            tokens, last = r if r else (burst, now_ns)
            return min(burst, tokens + max(0, now_ns - last) / 1e9 * rate)


class SqliteSearchIndex(SearchIndex):
    """Inverted index in SQLite: one row per (document, token); prefix terms are range scans on the token index."""

    def __init__(self, path=":memory:"):
        self.db = _connect(path)
        self._lock = threading.Lock()
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS search_docs(tenant TEXT, sov TEXT, coll TEXT, doc TEXT, purposes TEXT, PRIMARY KEY(tenant, sov, coll, doc));
            CREATE TABLE IF NOT EXISTS search_tokens(tenant TEXT, sov TEXT, coll TEXT, token TEXT, doc TEXT, PRIMARY KEY(tenant, sov, coll, token, doc));
        """)

    def index(self, ctx, collection, doc_id, fields, classification, purposes):
        if classification == "SECRET":
            raise Invalid("secrets must not be indexed")
        toks = {t for v in fields.values() for t in normalize_tokens(str(v))}
        k = (ctx.tenant, ctx.sovereign, collection)
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("DELETE FROM search_tokens WHERE tenant=? AND sov=? AND coll=? AND doc=?", (*k, doc_id))
                self.db.execute("INSERT OR REPLACE INTO search_docs VALUES(?,?,?,?,?)", (*k, doc_id, json.dumps(sorted(purposes))))
                self.db.executemany("INSERT INTO search_tokens VALUES(?,?,?,?,?)", [(*k, t, doc_id) for t in toks])
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def delete(self, ctx, collection, doc_id):
        k = (ctx.tenant, ctx.sovereign, collection, doc_id)
        with self._lock:
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("DELETE FROM search_tokens WHERE tenant=? AND sov=? AND coll=? AND doc=?", k)
            self.db.execute("DELETE FROM search_docs WHERE tenant=? AND sov=? AND coll=? AND doc=?", k)
            self.db.execute("COMMIT")

    def search(self, ctx, collection, text, purpose, limit=None):
        if not purpose:
            raise Invalid("purpose required")
        terms = sorted(set(normalize_tokens(text)), key=len, reverse=True)
        if not terms:
            return []
        k = (ctx.tenant, ctx.sovereign, collection)
        with self._lock:
            hits = None
            for w in terms:
                rows = self.db.execute("SELECT DISTINCT doc FROM search_tokens WHERE tenant=? AND sov=? AND coll=? AND token>=? AND token<?",
                                       (*k, w, w + "\x7f")).fetchall()
                docs = {r[0] for r in rows}
                hits = docs if hits is None else hits & docs
                if not hits:
                    return []
            out = []
            for d in sorted(hits):
                r = self.db.execute("SELECT purposes FROM search_docs WHERE tenant=? AND sov=? AND coll=? AND doc=?", (*k, d)).fetchone()
                if r and purpose in json.loads(r[0]):
                    out.append(d)
                    if limit and len(out) >= limit:
                        break
            return out
