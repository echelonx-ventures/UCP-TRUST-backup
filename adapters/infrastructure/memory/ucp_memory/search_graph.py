"""In-memory reference providers: SearchIndex (§25.4) and GraphStore (§25.5)."""
from __future__ import annotations

import bisect
import threading
from collections import deque

from ucp_contracts import Ctx, Edge, GraphStore, Invalid, NotFound, SearchIndex

from ucp_kernel.text import normalize_tokens  # noqa: F401  (re-exported: other modules import it from here)


class MemorySearchIndex(SearchIndex):
    """Inverted index: per collection a sorted token list (prefix ranges by bisection) and token → documents."""

    def __init__(self):
        self._lock = threading.Lock()
        self._docs: dict = {}            # (tenant, sov, coll, doc) -> {"tokens", "purposes"}
        self._post: dict = {}            # (tenant, sov, coll) -> {token: {doc}}
        self._sorted: dict = {}          # (tenant, sov, coll) -> sorted tokens (rebuilt lazily)

    def index(self, ctx, collection, doc_id, fields, classification, purposes):
        if classification == "SECRET":
            raise Invalid("secrets must not be indexed")
        toks = set()
        for v in fields.values():
            toks.update(normalize_tokens(str(v)))
        with self._lock:
            self._remove(ctx, collection, doc_id)
            c = (ctx.tenant, ctx.sovereign, collection)
            self._docs[(*c, doc_id)] = {"tokens": toks, "purposes": set(purposes)}
            post = self._post.setdefault(c, {})
            for t in toks:
                post.setdefault(t, set()).add(doc_id)
            self._sorted.pop(c, None)

    def _remove(self, ctx, collection, doc_id):
        c = (ctx.tenant, ctx.sovereign, collection)
        old = self._docs.pop((*c, doc_id), None)
        if old:
            post = self._post.get(c, {})
            for t in old["tokens"]:
                post.get(t, set()).discard(doc_id)
                if t in post and not post[t]:
                    del post[t]
            self._sorted.pop(c, None)

    def delete(self, ctx, collection, doc_id):
        with self._lock:
            self._remove(ctx, collection, doc_id)

    def search(self, ctx, collection, text, purpose, limit=None):
        if not purpose:
            raise Invalid("purpose required")
        q = normalize_tokens(text)
        c = (ctx.tenant, ctx.sovereign, collection)
        with self._lock:
            post = self._post.get(c, {})
            toks = self._sorted.get(c)
            if toks is None:
                toks = self._sorted[c] = sorted(post)
            hits = None
            for w in sorted(set(q), key=len, reverse=True):
                lo = bisect.bisect_left(toks, w)
                docs = set()
                for t in toks[lo:]:
                    if not t.startswith(w):
                        break
                    docs |= post[t]
                hits = docs if hits is None else hits & docs
                if not hits:
                    return []
            if hits is None:
                return []
            out = sorted(d for d in hits if purpose in self._docs[(*c, d)]["purposes"])
            return out[:limit] if limit else out


NEGATIVE = {"BLOCKED", "EXCLUDED_FROM", "CONFLICTS_WITH"}


class MemoryGraphStore(GraphStore):
    """Writes go to a log; reads without a token may be served by a replica lagging `lag` writes behind.
    A read carrying a token is served from a view that includes every write up to that token."""

    def __init__(self, lag: int = 2, max_fanout: int = 10_000, max_depth: int = 6):
        self._lock = threading.Lock()
        self._log: list = []          # (token, tenant, sov, op, payload)
        self._lag = lag
        self._max_fanout = max_fanout
        self._max_depth = max_depth

    def upsert_edge(self, ctx, edge):
        with self._lock:
            tok = len(self._log) + 1
            self._log.append((tok, ctx.tenant, ctx.sovereign, "upsert", edge))
            return tok

    def remove_edge(self, ctx, edge_id):
        with self._lock:
            tok = len(self._log) + 1
            self._log.append((tok, ctx.tenant, ctx.sovereign, "remove", edge_id))
            return tok

    def _view(self, ctx, upto):
        edges = {}
        for tok, t, s, op, payload in self._log[:upto]:
            if (t, s) != (ctx.tenant, ctx.sovereign):
                continue
            if op == "upsert":
                edges[payload.edge_id] = payload
            else:
                edges.pop(payload, None)
        return list(edges.values())

    def check(self, ctx, src, edge_types, dst, max_depth, as_of=None, token=None):
        if not 1 <= max_depth <= self._max_depth:
            raise Invalid(f"max_depth must be 1..{self._max_depth}")
        with self._lock:
            latest = len(self._log)
            upto = max(0, latest - self._lag)
            if token is not None:
                if token > latest:
                    raise Invalid("token from the future")
                upto = max(upto, token)
            edges = [e for e in self._view(ctx, upto) if _valid(e, as_of)]
        for e in edges:
            if e.edge_type in NEGATIVE and {e.src, e.dst} == {src, dst}:
                return False, upto
        adj = {}
        for e in edges:
            if e.edge_type in edge_types and e.verified and e.edge_type not in NEGATIVE:
                adj.setdefault(e.src, []).append(e.dst)
        seen, frontier, visited = {src}, deque([(src, 0)]), 0
        while frontier:
            n, d = frontier.popleft()
            if d >= max_depth:
                continue
            for nx in adj.get(n, ()):
                visited += 1
                if visited > self._max_fanout:
                    return None, upto
                if nx == dst:
                    return True, upto
                if nx not in seen:
                    seen.add(nx)
                    frontier.append((nx, d + 1))
        return False, upto


def _valid(e: Edge, at):
    if at is None:
        return True
    if e.valid_from is not None and at < e.valid_from:
        return False
    if e.valid_until is not None and at >= e.valid_until:
        return False
    return True
